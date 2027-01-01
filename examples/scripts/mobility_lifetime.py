#!/usr/bin/env python3
"""Check that a mobility Refresh applies its LIFETIME to the resumed allocation."""

import hashlib
import socket
import struct
import sys
import time

import mobility_quota_flood as stun

LIFETIME = 6  # --max-allocate-lifetime of the server under test


class Client:
    """One client address: a TCP connection and the challenge it was given."""

    def __init__(self, host, port, user, password):
        self.user = user
        self.password = password
        self.realm = self.nonce = self.key = None
        self.sock = socket.create_connection((host, port), timeout=3)

    def request(self, method, attrs):
        if self.key is None:
            _typ, reply = stun.parse(stun.xact(self.sock, stun.make(method, attrs)))
            self.realm, self.nonce = stun.get(reply, stun.A_REALM), stun.get(reply, stun.A_NONCE)
            if not self.realm or not self.nonce:
                raise AssertionError(f"error {stun.errcode(reply)} instead of a challenge")
            self.key = hashlib.md5(self.user + b":" + self.realm + b":" + self.password).digest()
        typ, reply = stun.parse(stun.xact(self.sock, stun.make(method, [
            (stun.A_USERNAME, self.user), (stun.A_REALM, self.realm), (stun.A_NONCE, self.nonce),
        ] + attrs, self.key)))
        return None if typ == method | 0x0100 else stun.errcode(reply), reply

    def allocate(self):
        err, reply = self.request(stun.M_ALLOCATE, [
            (stun.A_REQ_TRANSPORT, stun.UDP_RELAY), (stun.A_LIFETIME, struct.pack("!I", 3600)),
            (stun.A_MOBILITY, b"")])
        return err, stun.get(reply, stun.A_MOBILITY)

    def refresh(self, lifetime, extra=()):
        err, reply = self.request(stun.M_REFRESH, [(stun.A_LIFETIME, struct.pack("!I", lifetime)), *extra])
        granted = stun.get(reply, stun.A_LIFETIME)
        return err, struct.unpack("!I", granted)[0] if granted else None


def check_extended(connect):
    """The allocation must live for the LIFETIME granted on the new path."""
    old, new = connect(b"extend"), connect(b"extend")
    err, ticket = old.allocate()
    if err or not ticket:
        return f"FAIL (Allocate error {err})"
    time.sleep(LIFETIME - 2)
    err, granted = new.refresh(3600, [(stun.A_MOBILITY, ticket)])
    if err or granted != LIFETIME:
        return f"FAIL (mobility Refresh error {err}, lifetime {granted})"
    # Two seconds past the original expiry, two seconds before the granted one.
    time.sleep(LIFETIME - 2)
    try:
        err, _ = new.refresh(3600)
    except (OSError, RuntimeError) as e:
        return f"FAIL (allocation expired {LIFETIME - 2}s into a granted lifetime of {granted}s: {e})"
    return f"FAIL (next Refresh error {err})" if err else "OK"


def check_deleted(connect):
    """LIFETIME 0 on the new path must delete the allocation and free its quota."""
    old, new = connect(b"delete"), connect(b"delete")
    err, ticket = old.allocate()
    if err or not ticket:
        return f"FAIL (Allocate error {err})"
    err, granted = new.refresh(0, [(stun.A_MOBILITY, ticket)])
    if err or granted != 0:
        return f"FAIL (mobility Refresh error {err}, lifetime {granted})"
    time.sleep(2.5)  # deletion is a one second timer
    err, _ = connect(b"delete").allocate()
    return f"FAIL (allocation still held: new Allocate error {err})" if err else "OK"


def main():
    host, port = "127.0.0.1", int(sys.argv[1])
    clients = []

    def connect(user):
        clients.append(Client(host, port, user, b"pass"))
        return clients[-1]

    failed = False
    for check in (check_extended, check_deleted):
        try:
            result = check(connect)
        except AssertionError as e:
            result = f"FAIL ({e})"
        failed |= result != "OK"
        print(f"{check.__name__}: {result}", flush=True)
    for client in clients:
        client.sock.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
