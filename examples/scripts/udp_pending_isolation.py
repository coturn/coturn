#!/usr/bin/env python3
"""Exercise an established UDP allocation while temporary admission is full."""

import hashlib
import hmac
import os
import socket
import struct
import sys

MAGIC = 0x2112A442
ALLOCATE, REFRESH, CREATE_PERMISSION, CHANNEL_BIND = 0x0003, 0x0004, 0x0008, 0x0009
SEND_INDICATION, DATA_INDICATION = 0x0016, 0x0017
USERNAME, MI, ERROR, CHANNEL_NUMBER = 0x0006, 0x0008, 0x0009, 0x000C
LIFETIME, XOR_PEER, DATA, REALM, NONCE = 0x000D, 0x0012, 0x0013, 0x0014, 0x0015
XOR_RELAYED, REQUESTED_TRANSPORT = 0x0016, 0x0019
USER, PASSWORD = b"user", b"pass"


def attr(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * ((-len(value)) & 3)


def message(kind, attrs, key=None):
    tid = os.urandom(12)
    body = b"".join(attr(k, v) for k, v in attrs)
    if key is not None:
        header = struct.pack("!HHI12s", kind, len(body) + 24, MAGIC, tid)
        body += attr(MI, hmac.new(key, header + body, hashlib.sha1).digest())
    return struct.pack("!HHI12s", kind, len(body), MAGIC, tid) + body


def parse(data):
    if len(data) < 20:
        raise AssertionError("short STUN response")
    kind, length, magic, _ = struct.unpack("!HHI12s", data[:20])
    if magic != MAGIC or len(data) < 20 + length:
        raise AssertionError("invalid STUN response")
    attrs = {}
    pos = 20
    while pos + 4 <= 20 + length:
        atype, size = struct.unpack("!HH", data[pos : pos + 4])
        attrs.setdefault(atype, data[pos + 4 : pos + 4 + size])
        pos += 4 + size + ((-size) & 3)
    return kind, attrs


def transact(sock, kind, attrs, key=None):
    sock.send(message(kind, attrs, key))
    return parse(sock.recv(4096))


def error_code(attrs):
    value = attrs.get(ERROR, b"")
    return (value[2] & 7) * 100 + value[3] if len(value) >= 4 else None


def expect_success(reply, request):
    kind, attrs = reply
    if kind != request + 0x0100:
        raise AssertionError(f"request {request:#x}: response {kind:#x}, error {error_code(attrs)}")
    return attrs


def credentials(sock):
    kind, attrs = transact(sock, ALLOCATE, [(REQUESTED_TRANSPORT, b"\x11\0\0\0")])
    if kind != 0x0113 or error_code(attrs) != 401:
        raise AssertionError(f"expected allocation challenge, got {kind:#x} {error_code(attrs)}")
    realm, nonce = attrs[REALM], attrs[NONCE]
    key = hashlib.md5(USER + b":" + realm + b":" + PASSWORD).digest()
    return realm, nonce, key


def auth_attrs(realm, nonce):
    return [(USERNAME, USER), (REALM, realm), (NONCE, nonce)]


def allocate(sock, creds):
    realm, nonce, key = creds
    attrs = auth_attrs(realm, nonce) + [(REQUESTED_TRANSPORT, b"\x11\0\0\0")]
    return expect_success(transact(sock, ALLOCATE, attrs, key), ALLOCATE)


def xor_address(ip, port):
    address = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC
    return struct.pack("!BBHI", 0, 1, port ^ (MAGIC >> 16), address)


def decode_xor_address(value):
    _, family, port, address = struct.unpack("!BBHI", value[:8])
    if family != 1:
        raise AssertionError("expected IPv4 relay")
    return socket.inet_ntoa(struct.pack("!I", address ^ MAGIC)), port ^ (MAGIC >> 16)


def refresh(sock, creds, lifetime):
    realm, nonce, key = creds
    attrs = auth_attrs(realm, nonce) + [(LIFETIME, struct.pack("!I", lifetime))]
    expect_success(transact(sock, REFRESH, attrs, key), REFRESH)


def run(port):
    server = ("127.0.0.1", port)
    sockets = []
    try:
        for _ in range(3):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            sock.connect(server)
            sock.settimeout(2)
            sockets.append(sock)
        established, pending, rejected = sockets
        creds = credentials(established)
        relay = decode_xor_address(allocate(established, creds)[XOR_RELAYED])
        pending_creds = credentials(pending)  # occupies the only temporary slot
        rejected.send(message(ALLOCATE, [(REQUESTED_TRANSPORT, b"\x11\0\0\0")]))
        try:
            rejected.recv(4096)
            raise AssertionError("new tuple admitted while temporary capacity was full")
        except socket.timeout:
            pass

        peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer.bind(("127.0.0.1", 0))
        peer.settimeout(2)
        sockets.append(peer)
        peer_addr = xor_address(*peer.getsockname())
        realm, nonce, key = creds
        auth = auth_attrs(realm, nonce)
        expect_success(transact(established, CREATE_PERMISSION, auth + [(XOR_PEER, peer_addr)], key), CREATE_PERMISSION)

        established.send(message(SEND_INDICATION, [(XOR_PEER, peer_addr), (DATA, b"send-ok")]))
        if peer.recv(4096) != b"send-ok":
            raise AssertionError("Send indication did not reach peer")
        peer.sendto(b"data-ok", relay)
        kind, attrs = parse(established.recv(4096))
        if kind != DATA_INDICATION or attrs.get(DATA) != b"data-ok":
            raise AssertionError("peer data did not reach allocation")

        channel = 0x4000
        bind_attrs = auth + [(CHANNEL_NUMBER, struct.pack("!HH", channel, 0)), (XOR_PEER, peer_addr)]
        expect_success(transact(established, CHANNEL_BIND, bind_attrs, key), CHANNEL_BIND)
        established.send(struct.pack("!HH", channel, 10) + b"channel-ok")
        if peer.recv(4096) != b"channel-ok":
            raise AssertionError("ChannelData did not reach peer")
        peer.sendto(b"return-ok", relay)
        received = established.recv(4096)
        if received[:4] != struct.pack("!HH", channel, 9) or received[4:13] != b"return-ok":
            raise AssertionError("peer ChannelData did not reach allocation")

        refresh(established, creds, 600)
        allocate(pending, pending_creds)  # releases the temporary reservation
        kind, attrs = transact(rejected, ALLOCATE, [(REQUESTED_TRANSPORT, b"\x11\0\0\0")])
        if kind != 0x0113 or error_code(attrs) != 401:
            raise AssertionError("temporary capacity was not recovered")
        refresh(established, creds, 0)
        refresh(pending, pending_creds, 0)
        print("RESULT established_allocation=OK pending_admission=BLOCKED capacity_recovered=OK")
    finally:
        for sock in sockets:
            sock.close()


if __name__ == "__main__":
    run(int(sys.argv[1]) if len(sys.argv) > 1 else 3478)
