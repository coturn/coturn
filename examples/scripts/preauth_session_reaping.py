#!/usr/bin/env python3
"""Regression for unauthenticated UDP replies that once retained full sessions."""

import argparse
import hashlib
import hmac
import os
import socket
import struct
import subprocess
import tempfile
import time

COOKIE = 0x2112A442
PORT = 3699
USERNAME = 0x0006
MESSAGE_INTEGRITY = 0x0008
ERROR_CODE = 0x0009
REALM = 0x0014
NONCE = 0x0015
REQUESTED_TRANSPORT = 0x0019


def attribute(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def request(method, attrs=()):
    body = b"".join(attribute(kind, value) for kind, value in attrs)
    return struct.pack("!HHI12s", method, len(body), COOKIE, os.urandom(12)) + body


def authenticated_request(method, attrs, key):
    body = b"".join(attribute(kind, value) for kind, value in attrs)
    header = struct.pack("!HHI12s", method, len(body) + 24, COOKIE, os.urandom(12))
    integrity = hmac.new(key, header + body, hashlib.sha1).digest()
    return header + body + attribute(MESSAGE_INTEGRITY, integrity)


def exchange(sock, packet):
    sock.sendto(packet, ("127.0.0.1", PORT))
    response = sock.recvfrom(4096)[0]
    kind, length, cookie = struct.unpack_from("!HHI", response)
    if cookie != COOKIE or length + 20 > len(response):
        raise AssertionError("invalid STUN response")
    attrs = {}
    offset = 20
    while offset + 4 <= length + 20:
        attr_type, attr_length = struct.unpack_from("!HH", response, offset)
        attrs[attr_type] = response[offset + 4 : offset + 4 + attr_length]
        offset += 4 + attr_length + (-attr_length % 4)
    error = attrs.get(ERROR_CODE)
    code = (error[2] & 7) * 100 + error[3] if error and len(error) >= 4 else 0
    return kind, code, attrs


def expect_rate_limited(sock, packet, expected_code, expected_cookie=COOKIE):
    deadline = time.monotonic() + 3
    received = 0
    while time.monotonic() < deadline:
        sock.sendto(packet, ("127.0.0.1", PORT))
        try:
            response = sock.recvfrom(4096)[0]
        except socket.timeout:
            if received:
                return
            continue
        kind, length, cookie = struct.unpack_from("!HHI", response)
        attrs = {}
        offset = 20
        while offset + 4 <= length + 20:
            attr_type, attr_length = struct.unpack_from("!HH", response, offset)
            attrs[attr_type] = response[offset + 4 : offset + 4 + attr_length]
            offset += 4 + attr_length + (-attr_length % 4)
        error = attrs.get(ERROR_CODE)
        code = (error[2] & 7) * 100 + error[3] if error and len(error) >= 4 else 0
        if ((expected_cookie is not None and cookie != expected_cookie) or
                length + 20 > len(response) or code != expected_code):
            raise AssertionError(f"expected {expected_code}, got {code}")
        received += 1
    raise AssertionError("rate limit did not suppress a response within 3 seconds")


def socket_pair():
    clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
    for client in clients:
        client.bind(("127.0.0.1", 0))
        client.settimeout(2)
    return clients


def expect_repeated(packet, expected_code):
    clients = socket_pair()
    try:
        for client in clients:
            _, code, _ = exchange(client, packet)
            if code != expected_code:
                raise AssertionError(f"expected {expected_code}, got {code}")
    finally:
        for client in clients:
            client.close()


def start_server(binary, log, alternate=False, secure_stun=False, rate_limit=False, stateful_nonce=False):
    log.seek(0)
    log.truncate(0)
    command = [
        binary,
        "--lt-cred-mech",
        "--user=testuser:testpass",
        "--realm=example.org",
        "--listening-ip=127.0.0.1",
        "--relay-ip=127.0.0.1",
        f"--listening-port={PORT}",
        "--udp-pending-session-limit=1",
        "--udp-pending-session-per-source=1",
        "--no-tls",
        "--cli=false",
        "--log-file=stdout",
        "-f",
    ]
    if alternate:
        command.append("--alternate-server=127.0.0.2:3700")
    if secure_stun:
        command.append("--secure-stun")
    if rate_limit:
        command.extend(["--unauthorized-ratelimit", "--unauthorized-ratelimit-rps=1"])
    if stateful_nonce:
        command.append("--stateless-nonce=false")
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(100):
        if process.poll() is not None:
            raise AssertionError(f"turnserver exited during startup: {process.returncode}")
        log.flush()
        with open(log.name, encoding="utf-8", errors="replace") as reader:
            if "Total auth threads:" in reader.read():
                return process
        time.sleep(0.05)
    process.terminate()
    process.wait(timeout=5)
    raise AssertionError("turnserver did not become ready")


def run(binary, log):
    server = start_server(binary, log)
    try:
        binding_shapes = [
            ("RESPONSE-PORT", [(0x0027, b"\x30\x39\0\0")], 0),
            ("PADDING", [(0x0026, b"")], 0),
            ("CHANGE-REQUEST", [(0x0003, b"\0\0\0\x04")], 420),
        ]
        for name, attrs, code in binding_shapes:
            expect_repeated(request(0x0001, attrs), code)
            print(f"OK: {name} releases admission after response")

        clients = socket_pair()
        try:
            for client in clients:
                _, code, challenge = exchange(client, request(0x0003, [(REQUESTED_TRANSPORT, b"\x11\0\0\0")]))
                if code != 401 or NONCE not in challenge or REALM not in challenge:
                    raise AssertionError("missing stateless challenge")
                long_nonce = challenge[NONCE] + b"\0" + b"A" * (763 - len(challenge[NONCE]))
                if len(long_nonce) != 764:
                    raise AssertionError("unexpected nonce length")
                packet = request(0x0003, [(USERNAME, b"nonexistent"), (REALM, challenge[REALM]),
                                          (NONCE, long_nonce), (REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                                          (MESSAGE_INTEGRITY, b"\0" * 20)])
                _, code, _ = exchange(client, packet)
                if code != 400:
                    raise AssertionError(f"oversized NONCE expected 400, got {code}")
            print("OK: oversized NONCE releases admission after 400")
        finally:
            for client in clients:
                client.close()

        clients = socket_pair()
        try:
            for client in clients:
                _, code, challenge = exchange(client, request(0x0003, [(REQUESTED_TRANSPORT, b"\x11\0\0\0")]))
                if code != 401 or NONCE not in challenge or REALM not in challenge:
                    raise AssertionError("missing stateless challenge")
                packet = request(0x0003, [(REQUESTED_TRANSPORT, b"\x11\0\0\0"),
                                          (USERNAME, b"A" * 509), (REALM, challenge[REALM]),
                                          (NONCE, challenge[NONCE]), (MESSAGE_INTEGRITY, b"\0" * 20)])
                _, code, _ = exchange(client, packet)
                if code != 400:
                    raise AssertionError(f"oversized USERNAME expected 400, got {code}")
            print("OK: oversized USERNAME releases admission after 400")
        finally:
            for client in clients:
                client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)

    server = start_server(binary, log, rate_limit=True)
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.5)
        try:
            transport = (REQUESTED_TRANSPORT, b"\x11\0\0\0")
            _, code, challenge = exchange(client, request(0x0003, [transport]))
            if code != 401 or REALM not in challenge or NONCE not in challenge:
                raise AssertionError("missing allocation challenge")
            key = hashlib.md5(b"testuser:" + challenge[REALM] + b":testpass").digest()
            attrs = [(USERNAME, b"testuser"), (REALM, challenge[REALM]),
                     (NONCE, challenge[NONCE]), transport]
            kind, code, _ = exchange(client, authenticated_request(0x0003, attrs, key))
            if kind != 0x0103 or code:
                raise AssertionError(f"allocation failed: type={kind:#x}, code={code}")
            expect_rate_limited(client, request(0x0004), 401)
            print("OK: allocated-session 401 shares the response budget")
        finally:
            client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)

    server = start_server(binary, log, secure_stun=True, rate_limit=True, stateful_nonce=True)
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.5)
        try:
            packet = request(0x0003, [(MESSAGE_INTEGRITY, b"\0" * 20)])
            expect_rate_limited(client, packet, 400)
            print("OK: session-path unauthenticated 400 shares the response budget")
        finally:
            client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)

    server = start_server(binary, log, secure_stun=True)
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(1)
        try:
            _, code, challenge = exchange(client, request(0x0001))
            if code != 401 or REALM not in challenge or NONCE not in challenge:
                raise AssertionError("missing secure Binding challenge")
            key = hashlib.md5(b"testuser:" + challenge[REALM] + b":testpass").digest()
            attrs = [(USERNAME, b"testuser"), (REALM, challenge[REALM]),
                     (NONCE, challenge[NONCE]), (0x0024, struct.pack("!I", 1)),
                     (0x0007, b"ignored")]
            kind, code, _ = exchange(client, authenticated_request(0x0001, attrs, key))
            if kind != 0x0101 or code:
                raise AssertionError(f"secure Binding failed: type={kind:#x}, code={code}")
            print("OK: authenticated secure Binding accepts modern attributes")
        finally:
            client.close()
        expect_repeated(request(0x0001, [(MESSAGE_INTEGRITY, b"\0" * 20)]), 400)
        print("OK: secure-stun Binding without REALM releases admission after 400")
    finally:
        server.terminate()
        server.wait(timeout=5)

    server = start_server(binary, log, alternate=True)
    try:
        expect_repeated(request(0x0003), 300)
        print("OK: alternate-server redirect releases admission after 300")
    finally:
        server.terminate()
        server.wait(timeout=5)

    server = start_server(binary, log, rate_limit=True)
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.bind(("127.0.0.1", 0))
        client.settimeout(0.5)
        try:
            packet = request(0x0001, [(0x000F, b"")])
            expect_rate_limited(client, packet, 420)
            print("OK: unauthenticated 420 shares the response budget")
        finally:
            client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("turnserver")
    args = parser.parse_args()
    with tempfile.NamedTemporaryFile(mode="w+", prefix="preauth-reaping-", suffix=".log") as log:
        try:
            run(args.turnserver, log)
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read()[-6000:])
            raise
    print("OK: all pre-authentication paths release temporary admission")


if __name__ == "__main__":
    main()
