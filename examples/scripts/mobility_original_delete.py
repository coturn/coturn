#!/usr/bin/env python3
"""Delete an allocation while a mobility transition is pending."""

import hashlib
import socket
import struct

import mobility_quota_flood as stun


def authenticated(sock, method, attrs, user, key, realm, nonce):
    return stun.parse(stun.xact(sock, stun.make(method, [
        (stun.A_USERNAME, user), (stun.A_REALM, realm), (stun.A_NONCE, nonce),
    ] + attrs, key)))


def main():
    host, port = "127.0.0.1", 3502
    user, password = b"user", b"pass"
    first = socket.create_connection((host, port), timeout=3)
    first.settimeout(3)
    pending = None
    try:
        realm, nonce = stun.challenge(first, stun.M_ALLOCATE,
                                      [(stun.A_REQ_TRANSPORT, stun.UDP_RELAY), (stun.A_MOBILITY, b"")])
        if not realm or not nonce:
            raise AssertionError("missing Allocate challenge")
        key = hashlib.md5(user + b":" + realm + b":" + password).digest()
        typ, attrs = authenticated(first, stun.M_ALLOCATE,
                                   [(stun.A_REQ_TRANSPORT, stun.UDP_RELAY), (stun.A_MOBILITY, b"")],
                                   user, key, realm, nonce)
        if typ != stun.ALLOCATE_OK:
            raise AssertionError(f"Allocate failed: {stun.errcode(attrs)}")
        ticket = stun.get(attrs, stun.A_MOBILITY)
        if not ticket:
            raise AssertionError("missing mobility ticket")

        pending = socket.create_connection((host, port), timeout=3)
        pending.settimeout(3)
        extra = [(stun.A_MOBILITY, ticket), (stun.A_LIFETIME, struct.pack("!I", 600))]
        r2, n2 = stun.challenge(pending, stun.M_REFRESH, extra)
        if r2 != realm or not n2:
            raise AssertionError("missing pending Refresh challenge")
        typ, attrs = authenticated(pending, stun.M_REFRESH, extra, user, key, r2, n2)
        if typ != stun.REFRESH_OK:
            raise AssertionError(f"mobility Refresh failed: {stun.errcode(attrs)}")

        # No Send/ChannelData on the new path: the transition remains pending.
        typ, attrs = authenticated(first, stun.M_REFRESH,
                                   [(stun.A_LIFETIME, struct.pack("!I", 0))],
                                   user, key, realm, nonce)
        if typ != stun.REFRESH_OK:
            raise AssertionError(f"deleting Refresh failed: {stun.errcode(attrs)}")
        pending.settimeout(2)
        try:
            received = pending.recv(1)
        except ConnectionResetError:
            received = b""  # Linux may reset a TCP socket with unread data.
        if received != b"":
            raise AssertionError("pending mobility socket remained open after allocation deletion")
        print("RESULT original_delete=OK pending_closed=OK")
    finally:
        first.close()
        if pending:
            pending.close()


if __name__ == "__main__":
    main()
