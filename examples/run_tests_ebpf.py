#!/usr/bin/env python3
"""Loopback startup and packet checks. Use --kernel --metrics on a BPF-capable host."""

import argparse
import contextlib
import http.client
from pathlib import Path
import socket
import subprocess
import tempfile
import time

HOST = "127.0.0.1"
BINDING = bytes.fromhex("0001 0000 2112a442") + b"test-request"
ALLOCATE = bytes.fromhex("0003 0008 2112a442") + b"test-udp-req" + bytes.fromhex("0019 0004 11000000")
CLASSIC = BINDING[:4] + b"test" + BINDING[8:]


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def socket_on_loopback(kind=socket.SOCK_DGRAM):
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind((HOST, 0))
    sock.settimeout(0.4)
    return sock


def binding(sock, address, request=BINDING):
    sock.sendto(request, address)
    try:
        data, sender = sock.recvfrom(2048)
    except socket.timeout:
        return False
    check(sender == address and data[:2] == b"\x01\x01" and data[4:20] == request[4:],
          f"Unexpected Binding response from {sender}: {data.hex()}")
    return True


@contextlib.contextmanager
def server(args, flags, failure=None, config=()):
    with socket_on_loopback() as udp, socket_on_loopback(socket.SOCK_STREAM) as tcp:
        address = udp.getsockname()
        port = tcp.getsockname()[1]
    cmd = [args.server, "-L", HOST, "-E", HOST, "-p", str(address[1]), "-m", "2",
           "--no-tcp", "--no-tls", "--no-auth", "--cli=false", "--log-file=stdout",
           "--pidfile="] + flags
    if args.metrics:
        cmd.extend(["--prometheus", "--prometheus-address=" + HOST, f"--prometheus-port={port}"])
    with tempfile.NamedTemporaryFile(mode="w") as conf, tempfile.NamedTemporaryFile() as log, socket_on_loopback() as probe:
        if config:
            conf.write("\n".join(config) + "\n")
            conf.flush()
            cmd.extend(["-c", conf.name])
        else:
            cmd.append("-n")
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        try:
            if failure:
                status = proc.wait(timeout=30)
                check(status > 0 and failure in Path(log.name).read_text(), f"Expected failure {failure}")
                yield
                return
            deadline = time.monotonic() + 30
            while proc.poll() is None and time.monotonic() < deadline:
                if binding(probe, address):
                    break
            else:
                raise AssertionError("Server failed to answer Binding")
            if args.metrics:
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        if "turn_ebpf_enabled" in metrics(port):
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.05)
                else:
                    raise AssertionError("Prometheus exporter did not become ready")
            yield address, port, Path(log.name).read_text()
            check(proc.poll() is None, "Server stopped unexpectedly")
        except Exception:
            print(Path(log.name).read_text())
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def metrics(port):
    with contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=3)) as conn:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        check(response.status == 200, "Cannot scrape metrics")
        return {line.split()[0]: float(line.split()[1]) for line in response.read().decode().splitlines()
                if line.startswith("turn_ebpf_")}


def check_inactive_metrics(port):
    values = metrics(port)
    for key in ("enabled", "observe_only", "attached_sockets"):
        check(values[f"turn_ebpf_{key}"] == 0, values)
    packets = [v for k, v in values.items() if k.startswith("turn_ebpf_packets_total")]
    check(len(packets) == 13 and all(v == 0 for v in packets), values)
    return values


def exercise(args, denied, flags, mode, config=()):
    observe = mode == "observe"
    with server(args, flags, config=config) as (address, port, log), socket_on_loopback() as allowed:
        check(f"eBPF: configured mode={mode}" in log, "Wrong configured mode")
        check("eBPF: runtime initialized successfully, attached to" in log, "Missing filter attachment")
        for sock in denied:
            check(binding(sock, address) == observe, "Source port decision mismatch")
        with socket_on_loopback() as client:
            client.sendto(ALLOCATE, address)
            data, sender = client.recvfrom(2048)
            check(sender == address and data[:2] == b"\x01\x03" and data[4:20] == ALLOCATE[4:20],
                  f"Unexpected Allocate response from {sender}: {data.hex()}")
        # Unpadded and padded ChannelData, then one fixture per rejection reason.
        for packet in ("4000 0001 61", "4000 0001 61000000", "00", "0001 0004", "4000 0002 61", "8000 0000"):
            allowed.sendto(bytes.fromhex(packet), address)
        allowed.sendto(CLASSIC, address)
        check(binding(allowed, address), "Allowed source port failed")
        if args.metrics:
            action = "would_drop" if observe else "drop"
            for _ in range(2):
                values = metrics(port)
                check(values["turn_ebpf_build_supported"] == 1 and values["turn_ebpf_enabled"] == 1 and values["turn_ebpf_attached_sockets"] >= 1
                      and values["turn_ebpf_observe_only"] == observe, values)
                for reason, count in (("source_port", 2), ("short_packet", 1), ("invalid_stun", 2),
                                      ("invalid_channel_data", 1), ("unknown_protocol", 1), ("channel_data", 2)):
                    decision = "pass" if reason == "channel_data" else action
                    key = f'turn_ebpf_packets_total{{action="{decision}",reason="{reason}"}}'
                    check(values.get(key) == count, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1]
    default = root / "bin/turnserver"
    parser.add_argument("--server", default=default if default.is_file() else root / "build/bin/turnserver")
    parser.add_argument("--kernel", action="store_true", help="fail if kernel filtering is unavailable")
    parser.add_argument("--metrics", action="store_true", help="require Prometheus support")
    args = parser.parse_args()
    for invalid_mode in ("true", "false", "unknown"):
        with server(args, [f"--ebpf-filter={invalid_mode}"], failure="enabled, required, or observe"):
            pass
    for invalid in ("", "0", "65536", "53,", ",53", "53,,123", "123-53", "53-", "53-123-124", "53x"):
        with server(args, [f"--ebpf-deny-source-port={invalid}"], failure="1-65535"):
            pass
    with socket_on_loopback() as first, socket_on_loopback() as second:
        denied = [first, second]
        first_port, second_port = (sock.getsockname()[1] for sock in denied)
        policy = [f"--ebpf-deny-source-port=1,2-3,{first_port}",
                  f"--ebpf-deny-source-port={second_port - 1}-{second_port},65535-65535"]
        with server(args, policy) as (address, port, log):
            check("eBPF: configured mode=disabled" in log and
                  "eBPF: runtime initialization skipped (disabled)" in log and binding(first, address),
                  "Filter enabled by default")
            if args.metrics:
                check_inactive_metrics(port)
        with server(args, policy + ["--ebpf-filter=enabled", "--rfc3489-compatibility"]) as (address, port, log):
            with socket_on_loopback() as classic:
                check(binding(classic, address, CLASSIC), "Legacy Binding failed")
            unavailable = "lacks Linux eBPF support" in log
            fallback = "Continuing without filtering" in log
            if unavailable or fallback:
                stages = ("build support check",) if unavailable else (
                    "program open", "kernel program load", "SO_ATTACH_BPF", "UDP listener discovery")
                check(any(f"eBPF: runtime initialization failed at {stage}:" in log for stage in stages),
                      "Missing failure stage")
                check(binding(first, address), "Fallback lost traffic")
                if args.metrics:
                    values = check_inactive_metrics(port)
                    check(values["turn_ebpf_build_supported"] == int(not unavailable), values)
                    errors = [v for k, v in values.items() if k.startswith("turn_ebpf_errors_total")]
                    check(len(errors) == 3 and sum(errors) == int(not unavailable), values)
        if unavailable or fallback:
            with server(args, policy + ["--ebpf-filter=observe"]) as (address, _, _):
                check(binding(first, address), "Observe fallback lost traffic")
            failure = "lacks Linux eBPF support" if unavailable else "Filter required, exiting"
            with server(args, ["--ebpf-filter=required"], failure=failure):
                pass
            check(not args.kernel, "Kernel filtering unavailable")
            print("PASS disabled, fallback and required startup. SKIP kernel packet tests")
            return
        exercise(args, denied, policy + ["--ebpf-filter"], "enabled")
        exercise(args, denied, policy + ["--ebpf-filter=observe"], "observe")
        exercise(args, denied, policy[:1], "required", config=[policy[1][2:], "ebpf-filter=required"])
        print("PASS eBPF enforcement and observe-only")


if __name__ == "__main__":
    main()
