#!/usr/bin/env python3
"""Require live eBPF attachment and verify packet counters on Linux."""

import argparse
from pathlib import Path
import time

from run_tests_ebpf import binding, check, metrics, server, socket_on_loopback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path)
    args = parser.parse_args()
    args.server = str(args.server.resolve())
    args.metrics = True
    passed = 'turn_ebpf_packets_total{action="pass",reason="stun"}'
    dropped = 'turn_ebpf_packets_total{action="drop",reason="short_packet"}'
    with server(args, ["--ebpf-filter=required"]) as (address, port, log):
        check("eBPF: configured mode=required" in log, "Required mode missing from log")
        check("eBPF: runtime initialized successfully, attached to" in log,
              "Successful attachment missing from log")
        before = metrics(port)
        for key in ("build_supported", "enabled"):
            check(before[f"turn_ebpf_{key}"] == 1, before)
        check(before["turn_ebpf_attached_sockets"] >= 1, before)
        check(before["turn_ebpf_observe_only"] == 0, before)
        with socket_on_loopback() as client:
            for _ in range(3):
                check(binding(client, address), "Binding request failed")
            client.sendto(b"\0", address)
        deadline = time.monotonic() + 3
        while True:
            after = metrics(port)
            if (after.get(passed, 0) >= before.get(passed, 0) + 3 and
                    after.get(dropped, 0) >= before.get(dropped, 0) + 1):
                break
            check(time.monotonic() < deadline, f"Packet counters did not advance: {before} -> {after}")
            time.sleep(0.05)
        errors = [value for key, value in after.items() if key.startswith("turn_ebpf_errors_total")]
        check(len(errors) == 3 and all(value == 0 for value in errors), after)
        print("PASS: required eBPF initialized and attached; Binding pass and malformed-packet drop counters advanced")


if __name__ == "__main__":
    main()
