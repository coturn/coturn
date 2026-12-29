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
def server(args, flags, failure=None):
    with socket_on_loopback() as udp, socket_on_loopback(socket.SOCK_STREAM) as tcp:
        address = udp.getsockname()
        port = tcp.getsockname()[1]
    cmd = [args.server, "-n", "-L", HOST, "-E", HOST, "-p", str(address[1]), "-m", "2",
           "--no-tcp", "--no-tls", "--no-auth", "--cli=false", "--log-file=stdout",
           "--pidfile="] + flags
    if args.metrics:
        cmd.extend(["--prometheus", "--prometheus-address=" + HOST, f"--prometheus-port={port}"])
    with tempfile.NamedTemporaryFile() as log, socket_on_loopback() as probe:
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


def exercise(args, denied, flags, observe):
    with server(args, flags) as (address, port, log), socket_on_loopback() as allowed:
        check("eBPF: attached" in log, "Missing filter attachment")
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
                check(values["turn_ebpf_enabled"] == 1 and values["turn_ebpf_attached_sockets"] >= 1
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
    with server(args, ["--ebpf-deny-source-port=0"], failure="1-65535"):
        pass
    with socket_on_loopback() as first, socket_on_loopback() as second:
        denied = [first, second]
        policy = [f"--ebpf-deny-source-port={s.getsockname()[1]}" for s in denied]
        with server(args, policy) as (address, _, log):
            check("eBPF: attached" not in log and binding(first, address), "Filter enabled by default")
        with server(args, policy + ["--ebpf-filter", "--rfc3489-compatibility"]) as (address, port, log):
            with socket_on_loopback() as classic:
                check(binding(classic, address, CLASSIC), "Legacy Binding failed")
            unavailable = "lacks Linux eBPF support" in log
            fallback = "Continuing without filtering" in log
            if unavailable or fallback:
                check(binding(first, address), "Fallback lost traffic")
                if args.metrics and fallback:
                    values = metrics(port)
                    check(values["turn_ebpf_enabled"] == 0 and values["turn_ebpf_attached_sockets"] == 0, values)
                    check(sum(v for k, v in values.items() if k.startswith("turn_ebpf_errors_total")) == 1, values)
        if unavailable or fallback:
            failure = "lacks Linux eBPF support" if unavailable else "Filter required, exiting"
            with server(args, ["--ebpf-required"], failure=failure):
                pass
            check(not args.kernel, "Kernel filtering unavailable")
            print("PASS disabled, fallback and required startup. SKIP kernel packet tests")
            return
        exercise(args, denied, policy + ["--ebpf-required", "--ebpf-observe-only"], True)
        exercise(args, denied, policy + ["--ebpf-required"], False)
        print("PASS eBPF enforcement and observe-only")


if __name__ == "__main__":
    main()
