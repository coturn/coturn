#!/usr/bin/env python3
"""Check the wire responses to a burst of RFC 5780 padded Binding requests."""

import os
import socket
import struct
import sys
import time

from stateless_binding_probe import A_CHANGE_REQUEST, A_PADDING, BINDING_SUCCESS, get, make, parse


def main(host, port, mode):
    count = 40
    change_origin = mode.endswith("change-origin")
    legacy = mode.startswith("legacy-")
    legacy_cookie = 0x12345678
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    request_ids = {os.urandom(12) for _ in range(count)}
    if len(request_ids) != count:
        raise RuntimeError("duplicate transaction ID")
    attrs = [(A_PADDING, b"")]
    if change_origin:
        attrs.append((A_CHANGE_REQUEST, b"\0\0\0\x04"))
    request = make(attrs)
    for tid in request_ids:
        request = make(attrs, tid=tid)
        if legacy:
            request = request[:4] + struct.pack("!I", legacy_cookie) + request[8:]
        sock.sendto(request, (host, port))

    replies = set()
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        try:
            data, source = sock.recvfrom(4096)
        except socket.timeout:
            break
        typ, tid, attrs = parse(data)
        if legacy and struct.unpack_from("!I", data, 4)[0] != legacy_cookie:
            print("FAIL: legacy Binding reply has the wrong cookie")
            return 2
        if tid not in request_ids or tid in replies or typ != BINDING_SUCCESS:
            print(f"FAIL: unexpected Binding reply: type={typ:#x} tid={tid.hex()}")
            return 2
        if get(attrs, A_PADDING) is None or len(data) <= len(request):
            print(f"FAIL: Binding reply was not amplified and padded: {len(data)} bytes")
            return 2
        if change_origin and source[0] == host and source[1] == port:
            print(f"FAIL: CHANGE-REQUEST reply came from the primary listener: {source}")
            return 2
        replies.add(tid)

    if not 1 <= len(replies) < count:
        print(f"FAIL: padded Binding replies={len(replies)}/{count}, expected some suppression")
        return 2
    print(f"OK: padded Binding replies={len(replies)}/{count}; remaining replies suppressed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2]), sys.argv[3]))
