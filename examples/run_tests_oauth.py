#!/usr/bin/env python3
"""Exercise OAuth Allocate/Refresh against a local turnserver (standard library only)."""

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time


SERVER_NAME = "oauth-test.example"
KID = b"oauth-test"
KID2 = b"oauth-test-2"
AS_RS_KEY = b"0123456789abcdef0123456789abcdef"
AS_RS_KEY2 = b"abcdef0123456789abcdef0123456789"
MAC_KEY = b"0123456789abcdefghij"
MAC_KEY2 = b"abcdefghij0123456789"
COOKIE = 0x2112A442
ACCESS_TOKEN = 0x001B
USERNAME = 0x0006
REALM = 0x0014
NONCE = 0x0015
MESSAGE_INTEGRITY = 0x0008
LIFETIME = 0x000D
MOBILITY_TICKET = 0x8030
UDP_RELAY = b"\x11\0\0\0"


def attribute(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * ((-len(value)) % 4)


def request(method, attributes, key=None):
    tid = os.urandom(12)
    body = b"".join(attribute(kind, value) for kind, value in attributes)
    if key is not None:
        header = struct.pack("!HHI12s", method, len(body) + 24, COOKIE, tid)
        mac = hmac.new(key, header + body, hashlib.sha1).digest()
        body += attribute(MESSAGE_INTEGRITY, mac)
    return struct.pack("!HHI12s", method, len(body), COOKIE, tid) + body, tid


def response(sock, method, attributes, key=None):
    packet, tid = request(method, attributes, key)
    sock.send(packet)
    data = sock.recv(2048)
    if len(data) < 20 or data[8:20] != tid:
        raise AssertionError("invalid STUN response or transaction ID")
    found = {}
    end = 20 + struct.unpack_from("!H", data, 2)[0]
    offset = 20
    while offset + 4 <= end:
        kind, length = struct.unpack_from("!HH", data, offset)
        found[kind] = data[offset + 4:offset + 4 + length]
        if kind == MESSAGE_INTEGRITY and key is not None:
            header = data[:2] + struct.pack("!H", offset + 24 - 20) + data[4:20]
            if not hmac.compare_digest(found[kind], hmac.new(key, header + data[20:offset], hashlib.sha1).digest()):
                raise AssertionError("invalid response MESSAGE-INTEGRITY")
        offset += 4 + ((length + 3) & ~3)
    error = found.get(0x0009)
    if error is not None:
        return error[2] * 100 + error[3], found
    return 0, found


def token(oauth_bin, key, lifetime, timestamp=None, kid=KID, mac_key=MAC_KEY):
    if timestamp is None:
        timestamp = int(time.time())
    command = [str(oauth_bin), "-e", "--server-name", SERVER_NAME,
               "--auth-key-id", kid.decode(), "--auth-key", base64.b64encode(key).decode(),
               "--auth-key-timestamp", "1", "--auth-key-lifetime", "4000000000",
               "--token-mac-key", base64.b64encode(mac_key).decode(),
               "--token-lifetime", str(lifetime), "--token-timestamp", str(timestamp << 16)]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return base64.b64decode(json.loads(result.stdout)["access_token"])


def challenge(address, method=0x0003, extra=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.connect(address)
    sock.settimeout(2)
    attributes = [(0x0019, b"\x11\0\0\0")] if extra is None else list(extra)
    for _ in range(20):
        try:
            code, attrs = response(sock, method, attributes)
            if code != 401:
                raise AssertionError(f"expected auth challenge, got {code}")
            return sock, attrs[REALM], attrs[NONCE]
        except (socket.timeout, ConnectionRefusedError):
            time.sleep(0.1)
    raise AssertionError("turnserver did not start")


def authenticated(sock, method, realm, nonce, access_token, extra=(), kid=KID, mac_key=MAC_KEY):
    attrs = list(extra) + [(USERNAME, kid), (REALM, realm), (NONCE, nonce)]
    if access_token is not None:
        attrs.append((ACCESS_TOKEN, access_token))
    # RFC 7635 keys MESSAGE-INTEGRITY with the whole token mac_key.
    return response(sock, method, attrs, mac_key)


def expect(code, actual, description):
    if actual != code:
        raise AssertionError(f"{description}: expected {code}, got {actual}")


def check_realm_binding(bindir, address, sockets, first, realm, nonce, access_token, ticket):
    other_token = token(bindir / "turnutils_oauth", AS_RS_KEY2, 300, kid=KID2, mac_key=MAC_KEY2)

    def reject_refresh(sock, extra, description):
        code, attrs = authenticated(sock, 0x0004, realm, nonce, other_token, extra, kid=KID2, mac_key=MAC_KEY2)
        expect(441, code, description)
        if MESSAGE_INTEGRITY not in attrs:
            raise AssertionError(f"unsigned response to {description}")

    # Realm binding applies even when the other realm is empty.
    reject_refresh(first, [], "wrong-realm Refresh")
    reject_refresh(first, [(LIFETIME, struct.pack("!I", 0))], "wrong-realm deletion")
    # A different Allocate transaction is rejected before authentication.
    code, _ = authenticated(first, 0x0003, realm, nonce, other_token, [(0x0019, UDP_RELAY)],
                            kid=KID2, mac_key=MAC_KEY2)
    expect(437, code, "second Allocate on the original socket")
    resume_attrs = [(MOBILITY_TICKET, ticket)]
    resume, _, _ = challenge(address, method=0x0004, extra=resume_attrs)
    sockets.append(resume)
    reject_refresh(resume, resume_attrs, "wrong-realm mobility resume")

    # CreatePermission uses the original cached key without a new token lookup.
    peer = (0x0012, struct.pack("!HHI", 1, 5000 ^ (COOKIE >> 16), 0xc0000201 ^ COOKIE))
    expect(0, authenticated(first, 0x0008, realm, nonce, None, [peer])[0], "original key after refusal")
    second, realm2, nonce2 = challenge(address)
    sockets.append(second)
    code, _ = authenticated(second, 0x0003, realm2, nonce2, other_token, [(0x0019, UDP_RELAY)],
                            kid=KID2, mac_key=MAC_KEY2)
    expect(0, code, "independent allocation in the other realm")
    third, realm3, nonce3 = challenge(address)
    sockets.append(third)
    code, _ = authenticated(third, 0x0003, realm3, nonce3, access_token, [(0x0019, UDP_RELAY)])
    expect(486, code, "original realm still charged")
    code, _ = authenticated(first, 0x0004, realm, nonce, access_token, [(LIFETIME, struct.pack("!I", 0))])
    expect(0, code, "original owner can still delete its allocation")
    print("OAuth allocation realm binding checks passed")


def test_user_quota(bindir, repo, cross_realm=False):
    """OAuth allocations must be counted against --user-quota by key id."""
    with tempfile.TemporaryDirectory(prefix="coturn-oauth-quota-") as tmp:
        tmp = Path(tmp)
        db = tmp / "turn.db"
        with sqlite3.connect(db) as conn:
            conn.executescript((repo / "turndb/schema.sql").read_text())
            conn.execute("INSERT INTO oauth_key VALUES (?, ?, 1, 4000000000, 'A256GCM', ?)",
                         (KID.decode(), base64.b64encode(AS_RS_KEY).decode(), SERVER_NAME))
            conn.execute("INSERT INTO oauth_key VALUES (?, ?, 1, 4000000000, 'A256GCM', ?)",
                         (KID2.decode(), base64.b64encode(AS_RS_KEY2).decode(), "other.example" if cross_realm else SERVER_NAME))

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        command = [str(bindir / "turnserver"), "--oauth", "--lt-cred-mech",
                   f"--server-name={SERVER_NAME}", f"--realm={SERVER_NAME}", f"--db={db}",
                   "--user-quota=1", f"--total-quota={int(cross_realm)}",
                   "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", f"--listening-port={port}",
                   "--no-tls", "--cli=false", "--stateless-nonce=false", "--log-file=stdout", "-f", "-v"]
        if cross_realm:
            command.append("--mobility")
        with (tmp / "turnserver.log").open("w+") as log:
            server = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            sockets = []
            try:
                access_token = token(bindir / "turnutils_oauth", AS_RS_KEY, 300)
                first, realm, nonce = challenge(("127.0.0.1", port))
                sockets.append(first)
                extra = [(0x0019, UDP_RELAY)]
                if cross_realm:
                    # This IPv4-only server must keep a charge on partial dual-stack success.
                    extra.extend([(0x8000, bytes([2, 0, 0, 0])), (MOBILITY_TICKET, b"")])
                else:
                    missing = (0x0022, struct.pack("!Q", 1))
                    code, _ = authenticated(first, 0x0003, realm, nonce, access_token, extra + [missing])
                    expect(508, code, "unknown reservation token")
                code, attrs = authenticated(first, 0x0003, realm, nonce, access_token, extra)
                expect(0, code, "first OAuth Allocate")
                if not cross_realm and attrs[0x0016][4:] != struct.pack("!I", 0x7f000001 ^ COOKIE):
                    raise AssertionError("wrong XOR-RELAYED-ADDRESS on retry")
                if cross_realm:
                    if 0x8001 not in attrs:
                        raise AssertionError("expected ADDRESS-ERROR-CODE for unavailable IPv6 relay")
                    check_realm_binding(bindir, ("127.0.0.1", port), sockets, first, realm, nonce,
                                        access_token, attrs[MOBILITY_TICKET])
                    return

                second, second_realm, second_nonce = challenge(("127.0.0.1", port))
                sockets.append(second)
                code, _ = authenticated(second, 0x0003, second_realm, second_nonce, access_token,
                                        [(0x0019, b"\x11\0\0\0")])
                expect(486, code, "second OAuth Allocate under user-quota=1")

                # The session's auth identity may rotate on Refresh; the quota
                # charge must still be released under the identity that took it.
                rotated_token = token(bindir / "turnutils_oauth", AS_RS_KEY2, 300, kid=KID2, mac_key=MAC_KEY2)
                code, _ = authenticated(first, 0x0004, realm, nonce, rotated_token, kid=KID2, mac_key=MAC_KEY2)
                expect(0, code, "OAuth Refresh with a rotated key id")

                code, _ = authenticated(first, 0x0004, realm, nonce, rotated_token,
                                        [(LIFETIME, struct.pack("!I", 0))], kid=KID2, mac_key=MAC_KEY2)
                expect(0, code, "releasing OAuth allocation after key rotation")

                # Reallocation can race the session teardown, so retry briefly.
                deadline = time.time() + 5
                while True:
                    code, _ = authenticated(second, 0x0003, second_realm, second_nonce, access_token,
                                            [(0x0019, b"\x11\0\0\0")])
                    if code == 0:
                        break
                    if code != 486 or time.time() >= deadline:
                        expect(0, code, "OAuth Allocate after quota release")
                    time.sleep(0.1)
                print("OAuth user-quota regression checks passed")
            except Exception:
                log.flush()
                output = (tmp / "turnserver.log").read_text()
                print(output[:2000] + output[-2000:])
                raise
            finally:
                for sock in sockets:
                    sock.close()
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def test_mobility_quota_rotation(bindir, repo):
    """A mobility handoff must not release the charge taken by the allocation.

    The resumed session may present a newer token whose key id is already at its
    quota; re-charging it during the handoff used to drop the original charge and
    leave the live allocation uncounted.
    """
    with tempfile.TemporaryDirectory(prefix="coturn-oauth-mobility-") as tmp:
        tmp = Path(tmp)
        db = tmp / "turn.db"
        with sqlite3.connect(db) as conn:
            conn.executescript((repo / "turndb/schema.sql").read_text())
            conn.execute("INSERT INTO oauth_key VALUES (?, ?, 1, 4000000000, 'A256GCM', ?)",
                         (KID.decode(), base64.b64encode(AS_RS_KEY).decode(), SERVER_NAME))
            conn.execute("INSERT INTO oauth_key VALUES (?, ?, 1, 4000000000, 'A256GCM', ?)",
                         (KID2.decode(), base64.b64encode(AS_RS_KEY2).decode(), SERVER_NAME))

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        command = [str(bindir / "turnserver"), "--oauth", "--lt-cred-mech", "--mobility",
                   f"--server-name={SERVER_NAME}", f"--realm={SERVER_NAME}", f"--db={db}",
                   "--user-quota=1", "--total-quota=0",
                   "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", f"--listening-port={port}",
                   "--no-tls", "--cli=false", "--stateless-nonce=false", "--log-file=stdout", "-f", "-v"]
        log_path = tmp / "turnserver.log"
        with log_path.open("w+") as log:
            server = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            sockets = []
            try:
                token_a = token(bindir / "turnutils_oauth", AS_RS_KEY, 300)
                token_b = token(bindir / "turnutils_oauth", AS_RS_KEY2, 300, kid=KID2, mac_key=MAC_KEY2)

                first, realm, nonce = challenge(("127.0.0.1", port))
                sockets.append(first)
                code, attrs = authenticated(first, 0x0003, realm, nonce, token_a,
                                            [(0x0019, UDP_RELAY), (MOBILITY_TICKET, b"")])
                expect(0, code, "mobility OAuth Allocate under key id A")
                ticket = attrs.get(MOBILITY_TICKET)
                if not ticket:
                    raise AssertionError("no MOBILITY-TICKET on the mobility Allocate")

                # Fill key id B's bucket so the handoff cannot re-charge it.
                second, second_realm, second_nonce = challenge(("127.0.0.1", port))
                sockets.append(second)
                code, _ = authenticated(second, 0x0003, second_realm, second_nonce, token_b,
                                        [(0x0019, UDP_RELAY)], kid=KID2, mac_key=MAC_KEY2)
                expect(0, code, "OAuth Allocate under key id B")

                # Resume the allocation from a fresh 5-tuple with B's token. The
                # server adopts the allocation's nonce and key before verifying
                # the request, so it has to present the allocation's nonce.
                resume_sock, _, _ = challenge(("127.0.0.1", port), method=0x0004,
                                              extra=[(MOBILITY_TICKET, ticket)])
                sockets.append(resume_sock)
                code, _ = authenticated(resume_sock, 0x0004, realm, nonce, token_b,
                                        [(MOBILITY_TICKET, ticket), (LIFETIME, struct.pack("!I", 600))],
                                        kid=KID2, mac_key=MAC_KEY2)
                expect(0, code, "mobility resume with a rotated key id")

                # The first packet on the new path promotes the allocation onto
                # it; a non-promoted pending session cannot answer a plain Refresh.
                code, _ = authenticated(resume_sock, 0x0004, realm, nonce, token_b,
                                        [(LIFETIME, struct.pack("!I", 600))], kid=KID2, mac_key=MAC_KEY2)
                expect(0, code, "Refresh after the mobility handoff")

                # The allocation was charged under A and must stay charged there.
                third, third_realm, third_nonce = challenge(("127.0.0.1", port))
                sockets.append(third)
                code, _ = authenticated(third, 0x0003, third_realm, third_nonce, token_a,
                                        [(0x0019, UDP_RELAY)])
                expect(486, code, "second OAuth Allocate under key id A after the handoff")
                print("OAuth mobility user-quota regression checks passed")
            except Exception:
                log.flush()
                output = log_path.read_text()
                print(output[:2000] + output[-2000:])
                raise
            finally:
                for sock in sockets:
                    sock.close()
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bindir", type=Path, default=Path(__file__).resolve().parents[1] / "build/bin")
    parser.add_argument("--quota-only", action="store_true", help="run only the --user-quota regression checks")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    if args.quota_only:
        test_user_quota(args.bindir, repo)
        test_user_quota(args.bindir, repo, cross_realm=True)
        test_mobility_quota_rotation(args.bindir, repo)
        return
    with tempfile.TemporaryDirectory(prefix="coturn-oauth-") as tmp:
        tmp = Path(tmp)
        db = tmp / "turn.db"
        with sqlite3.connect(db) as conn:
            conn.executescript((repo / "turndb/schema.sql").read_text())
            conn.execute("INSERT INTO oauth_key VALUES (?, ?, 1, 4000000000, 'A256GCM', ?)",
                         (KID.decode(), base64.b64encode(AS_RS_KEY).decode(), SERVER_NAME))

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        command = [str(args.bindir / "turnserver"), "--oauth", "--lt-cred-mech",
                   f"--server-name={SERVER_NAME}", f"--realm={SERVER_NAME}", f"--db={db}",
                   "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", f"--listening-port={port}",
                   "--no-tls", "--cli=false", "--stateless-nonce=false", "--log-file=stdout", "-f", "-v"]
        with (tmp / "turnserver.log").open("w+") as log:
            server = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            sockets = []
            try:
                sock, realm, nonce = challenge(("127.0.0.1", port))
                sockets.append(sock)
                first_token = token(args.bindir / "turnutils_oauth", AS_RS_KEY, 30)
                code, attrs = authenticated(sock, 0x0003, realm, nonce, first_token,
                                            [(0x0019, b"\x11\0\0\0")])
                expect(0, code, "valid Allocate")
                first_lifetime = struct.unpack("!I", attrs[LIFETIME])[0]
                if not 0 < first_lifetime <= 35:
                    raise AssertionError(f"Allocate lifetime {first_lifetime} exceeds token")

                time.sleep(2)
                code, attrs = authenticated(sock, 0x0004, realm, nonce, first_token)
                expect(0, code, "same-token Refresh")
                refreshed_lifetime = struct.unpack("!I", attrs[LIFETIME])[0]
                if refreshed_lifetime >= first_lifetime:
                    raise AssertionError("Refresh reset the token's original lifetime")

                replacement = token(args.bindir / "turnutils_oauth", AS_RS_KEY, 60)
                code, attrs = authenticated(sock, 0x0004, realm, nonce, replacement)
                expect(0, code, "replacement-token Refresh")
                if struct.unpack("!I", attrs[LIFETIME])[0] <= refreshed_lifetime:
                    raise AssertionError("replacement token did not extend the allocation")

                code, _ = authenticated(sock, 0x0004, realm, nonce, None)
                expect(401, code, "Refresh without ACCESS-TOKEN")

                for description, lifetime, timestamp in [
                    ("future timestamp", 60, int(time.time()) + 10 * 86400),
                    ("zero lifetime", 0, int(time.time()) - 30 * 86400),
                ]:
                    other, other_realm, other_nonce = challenge(("127.0.0.1", port))
                    sockets.append(other)
                    bad_token = token(args.bindir / "turnutils_oauth", AS_RS_KEY, lifetime, timestamp)
                    code, _ = authenticated(other, 0x0003, other_realm, other_nonce, bad_token,
                                            [(0x0019, b"\x11\0\0\0")])
                    expect(401, code, description)

                with sqlite3.connect(db) as conn:
                    conn.execute("DELETE FROM oauth_key WHERE kid=?", (KID.decode(),))
                code, _ = authenticated(sock, 0x0004, realm, nonce, replacement)
                expect(401, code, "Refresh after AS-RS key removal")

                with sqlite3.connect(db) as conn:
                    conn.execute("INSERT INTO oauth_key VALUES (?, '', 1, 4000000000, 'A256GCM', ?)",
                                 (KID.decode(), SERVER_NAME))
                other, other_realm, other_nonce = challenge(("127.0.0.1", port))
                sockets.append(other)
                zero_key_token = token(args.bindir / "turnutils_oauth", bytes(32), 60)
                code, _ = authenticated(other, 0x0003, other_realm, other_nonce, zero_key_token,
                                        [(0x0019, b"\x11\0\0\0")])
                expect(401, code, "empty configured key with zero-key token")

                with sqlite3.connect(db) as conn:
                    conn.execute("UPDATE oauth_key SET ikm_key=? WHERE kid=?",
                                 (base64.b64encode(AS_RS_KEY).decode(), KID.decode()))
                expiring_sock, expiring_realm, expiring_nonce = challenge(("127.0.0.1", port))
                sockets.append(expiring_sock)
                expiring = token(args.bindir / "turnutils_oauth", AS_RS_KEY, 24, int(time.time()) - 20)
                code, _ = authenticated(expiring_sock, 0x0003, expiring_realm, expiring_nonce, expiring,
                                        [(0x0019, b"\x11\0\0\0")])
                expect(0, code, "short-lived Allocate")
                time.sleep(3)
                code, _ = authenticated(expiring_sock, 0x0004, expiring_realm, expiring_nonce, expiring)
                expect(0, code, "short-lived Refresh before expiration")
                time.sleep(6)
                code, _ = authenticated(expiring_sock, 0x0004, expiring_realm, expiring_nonce, expiring)
                if code == 0:
                    raise AssertionError("Refresh succeeded after the token expired")
                print("OAuth Allocate/Refresh regression checks passed")
            except Exception:
                log.flush()
                output = (tmp / "turnserver.log").read_text()
                print(output[:2000] + output[-2000:])
                raise
            finally:
                for sock in sockets:
                    sock.close()
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

    test_user_quota(args.bindir, repo)
    test_user_quota(args.bindir, repo, cross_realm=True)
    test_mobility_quota_rotation(args.bindir, repo)


if __name__ == "__main__":
    main()
