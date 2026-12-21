#!/usr/bin/env python3
"""Resume a UDP allocation from a source port routed to another relay worker."""

import hashlib
import re
import socket
import struct
import sys
import time

import mobility_resume_flood as stun


def worker_in_log(path, port):
    marker = re.compile(rf"New UDP endpoint: .*remote addr 127\.0\.0\.1:{port}, worker (\d+)")
    for _ in range(40):
        try:
            with open(path, encoding="utf-8") as log:
                match = marker.search(log.read())
        except FileNotFoundError:
            match = None
        if match:
            return int(match.group(1))
        time.sleep(0.05)
    raise AssertionError(f"no worker log for source port {port}")


def main():
    host, port, log_path = "127.0.0.1", 3503, sys.argv[1]
    user, password = b"user", b"pass"
    first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    first.bind((host, 0))
    first.settimeout(3)
    second = None
    try:
        typ, attrs = stun.parse(stun.xact(first, stun.make(stun.M_ALLOCATE, [
            (stun.A_REQ_TRANSPORT, b"\x11\0\0\0"), (stun.A_MOBILITY, b"")]), host, port))
        realm, nonce = stun.get(attrs, stun.A_REALM), stun.get(attrs, stun.A_NONCE)
        if not realm or not nonce:
            raise AssertionError(f"Allocate challenge failed: {typ:#x}")
        key = hashlib.md5(user + b":" + realm + b":" + password).digest()
        typ, attrs = stun.parse(stun.xact(first, stun.make(stun.M_ALLOCATE, [
            (stun.A_USERNAME, user), (stun.A_REALM, realm), (stun.A_NONCE, nonce),
            (stun.A_REQ_TRANSPORT, b"\x11\0\0\0"), (stun.A_MOBILITY, b"")], key), host, port))
        ticket = stun.get(attrs, stun.A_MOBILITY)
        if typ != stun.ALLOCATE_OK or not ticket:
            raise AssertionError(f"Allocate failed: {typ:#x}, error {stun.errcode(attrs)}")

        original_worker = worker_in_log(log_path, first.getsockname()[1])
        for _ in range(24):
            candidate = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            candidate.bind((host, 0))
            candidate.settimeout(3)
            # A stateful challenge creates a temporary endpoint on the worker
            # chosen by Linux SO_REUSEPORT, which is observable in the server log.
            stun.xact(candidate, stun.make(stun.M_ALLOCATE,
                      [(stun.A_REQ_TRANSPORT, b"\x11\0\0\0")]), host, port)
            candidate_worker = worker_in_log(log_path, candidate.getsockname()[1])
            if candidate_worker != original_worker:
                second = candidate
                break
            candidate.close()
        if second is None:
            raise AssertionError("could not select a different ingress worker")

        typ, attrs = stun.parse(stun.xact(second, stun.make(stun.M_REFRESH, [
            (stun.A_USERNAME, user), (stun.A_REALM, realm), (stun.A_NONCE, nonce),
            (stun.A_LIFETIME, struct.pack("!I", 600)), (stun.A_MOBILITY, ticket)], key), host, port))
        if typ != stun.REFRESH_OK:
            raise AssertionError(f"cross-worker Refresh failed: {typ:#x}, error {stun.errcode(attrs)}, "
                                 f"workers={original_worker},{candidate_worker}")
        # The next request on the new path promotes the allocation from its
        # original owner worker and must receive a normal success response.
        typ, attrs = stun.parse(stun.xact(second, stun.make(stun.M_REFRESH, [
            (stun.A_USERNAME, user), (stun.A_REALM, realm), (stun.A_NONCE, nonce),
            (stun.A_LIFETIME, struct.pack("!I", 600))], key), host, port))
        if typ != stun.REFRESH_OK:
            raise AssertionError(f"cross-worker promotion failed: {typ:#x}, error {stun.errcode(attrs)}")
        print(f"RESULT original_worker={original_worker} resume_worker={candidate_worker} "
              "refresh=OK promotion=OK")
    finally:
        first.close()
        if second:
            second.close()


if __name__ == "__main__":
    main()
