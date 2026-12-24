#!/usr/bin/env python3
"""Check that suppressed stateless Binding errors are absent from sent-error metrics."""

import os
import re
import socket
import struct
import time
from urllib.request import urlopen


def error_count():
    with urlopen("http://127.0.0.1:8081/metrics", timeout=2) as response:
        body = response.read().decode("utf-8")
    match = re.search(r"^stun_binding_error(?:_total)? ([0-9]+(?:\.[0-9]+)?)$", body, re.MULTILINE)
    if not match:
        if "# TYPE stun_binding_error counter" in body:
            return 0.0
        raise AssertionError("missing stun_binding_error metric")
    return float(match.group(1))


def main():
    before = error_count()
    packet = struct.pack("!HHI12sHH", 0x0001, 4, 0x2112A442, os.urandom(12), 0x000F, 0)
    received = 0
    suppressed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.05)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            client.sendto(packet, ("127.0.0.1", 3479))
            try:
                response = client.recv(4096)
            except socket.timeout:
                suppressed += 1
                continue
            if len(response) < 20 or struct.unpack_from("!H", response)[0] != 0x0111:
                raise AssertionError("unexpected Binding response")
            received += 1
    after = error_count()
    if not received or not suppressed or after - before != received:
        raise AssertionError(f"Binding errors: sent={received}, suppressed={suppressed}, metric={after - before}")
    print("OK: Binding error metric counts sent replies only")


if __name__ == "__main__":
    main()
