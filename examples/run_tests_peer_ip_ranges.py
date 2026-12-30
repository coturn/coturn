#!/usr/bin/env python3
"""Check which peers the allowed-peer-ip and denied-peer-ip ranges cover."""

import ipaddress
import os
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = next(
    (path for path in (ROOT / "bin/turnserver", ROOT / "build/bin/turnserver") if path.is_file()),
    None,
)
if SERVER is None:
    raise SystemExit("FAIL: turnserver binary not found")

COOKIE = 0x2112A442
DENY_10 = "--denied-peer-ip=10.0.0.0-10.255.255.255"


def request(client, method, attrs, transaction):
    """Send one request, return 0 on success or the STUN error code."""
    client.send(struct.pack("!HHI12s", method, len(attrs), COOKIE, transaction) + attrs)
    response = client.recv(2048)
    message_type, _, cookie, response_id = struct.unpack_from("!HHI12s", response)
    assert (cookie, response_id) == (COOKIE, transaction)
    if message_type == method | 0x0100:
        return 0
    assert message_type == method | 0x0110, hex(message_type)
    offset = 20
    while offset < len(response):
        attr, size = struct.unpack_from("!HH", response, offset)
        if attr == 0x0009:
            return response[offset + 6] * 100 + response[offset + 7]
        offset += 4 + ((size + 3) & ~3)
    raise AssertionError("error response is missing ERROR-CODE")


def permission(port, peer):
    peer = ipaddress.ip_address(peer)
    family = 1 if peer.version == 4 else 2
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(("127.0.0.1", port))
        attrs = struct.pack("!HHBxxx", 0x0019, 4, socket.IPPROTO_UDP)
        attrs += struct.pack("!HHBxxx", 0x0017, 4, family)
        assert request(client, 0x0003, attrs, os.urandom(12)) == 0, "Allocate failed"
        transaction = os.urandom(12)
        mask = struct.pack("!I", COOKIE) + transaction
        value = bytes(a ^ b for a, b in zip(peer.packed, mask))
        attrs = struct.pack("!HHxBH", 0x0012, 4 + len(value), family, COOKIE >> 16) + value
        return request(client, 0x0008, attrs, transaction)


def start(options, log):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen(
        [
            str(SERVER), "-n", *options, "--no-auth", "--no-tls", "--cli=false",
            "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", "--relay-ip=::1",
            f"--listening-port={port}", "--relay-threads=1", "--log-file=stdout",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        if server.poll() is not None:
            return None, port
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return server, port
        except OSError:
            time.sleep(0.1)
    server.kill()
    raise AssertionError("turnserver listener did not start")


def check(label, options, peers):
    """peers maps a peer to the expected status, None means that startup must fail."""
    with tempfile.TemporaryFile() as log:
        server, port = start(options, log)
        try:
            if peers is None:
                assert server is None, "turnserver accepted the option"
                log.seek(0)
                assert b"Aborting: invalid " in log.read(), "turnserver exited for another reason"
            else:
                assert server is not None, "turnserver exited during startup"
                for peer, expected in peers.items():
                    actual = permission(port, peer)
                    assert actual == expected, f"{peer}: expected {expected}, got {actual}"
            print(f"OK: {label}")
            return True
        except (AssertionError, OSError) as error:
            print(f"FAIL: {label}: {error}")
            return False
        finally:
            if server:
                server.kill()
                server.wait()


results = [
    check("denied range", [DENY_10], {"10.1.2.3": 403, "192.0.2.1": 0, "2001:db8::1": 0}),
    check(
        "allowed address inside a denied range",
        [DENY_10, "--allowed-peer-ip=10.1.2.3"],
        {"10.1.2.3": 0, "10.1.2.4": 403},
    ),
    check("range without an upper bound", ["--denied-peer-ip=10.0.0.0-0.0.0.0"], {"192.0.2.1": 403, "9.1.2.3": 0}),
    check("0.0.0.0 denies everything", ["--denied-peer-ip=0.0.0.0"], {"192.0.2.1": 403, "2001:db8::1": 403}),
    check("empty allowed value", [DENY_10, "--allowed-peer-ip="], None),
    check("open ended range", ["--allowed-peer-ip=10.0.0.0-"], None),
    check("external-ip without a private part", [DENY_10, "--external-ip=192.0.2.9/"], {"10.1.2.3": 403}),
    check("reversed range", ["--denied-peer-ip=10.255.255.255-10.0.0.0"], None),
    check("mixed range", ["--denied-peer-ip=10.0.0.0-2001:db8::1"], None),
]
raise SystemExit(0 if all(results) else 1)
