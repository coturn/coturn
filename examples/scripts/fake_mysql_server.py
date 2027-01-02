#!/usr/bin/env python3
"""Just enough of a MySQL server to check the password a client logs in with.

Usage: fake_mysql_server.py USER PASSWORD

Listens on a free port of 127.0.0.1 and prints "listening on PORT". A login with
another user or password gets error 1045, as from a real server. After a login
only COM_INIT_DB and COM_PING succeed; every query gets an error.

mysql_native_password is offered first. MySQL 9 clients no longer have it built
in and answer with an empty packet; they are switched to caching_sha2_password.
Neither sends the password itself, so no TLS or RSA key is needed.
"""

import hashlib
import socketserver
import struct
import sys

NONCE = b"0123456789abcdefghij"
# LONG_PASSWORD, CONNECT_WITH_DB, PROTOCOL_41, TRANSACTIONS, SECURE_CONNECTION, PLUGIN_AUTH
CAPABILITIES = 0x00000001 | 0x00000008 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00080000
AUTOCOMMIT = 2

OK = b"\x00\x00\x00" + struct.pack("<HH", AUTOCOMMIT, 0)
COM_QUIT, COM_INIT_DB, COM_PING = 0x01, 0x02, 0x0E


def error(code, state, message):
    return b"\xff" + struct.pack("<H", code) + b"#" + state + message


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def native_password(password):
    stage1 = hashlib.sha1(password).digest()
    return xor(stage1, hashlib.sha1(NONCE + hashlib.sha1(stage1).digest()).digest())


def caching_sha2_password(password):
    stage1 = hashlib.sha256(password).digest()
    return xor(stage1, hashlib.sha256(hashlib.sha256(stage1).digest() + NONCE).digest())


def handshake():
    return (
        b"\x0a8.0.0-fake\x00"
        + struct.pack("<I", 1)  # connection id
        + NONCE[:8]
        + b"\x00"
        + struct.pack("<HBHH", CAPABILITIES & 0xFFFF, 33, AUTOCOMMIT, CAPABILITIES >> 16)
        + bytes([len(NONCE) + 1])
        + bytes(10)
        + NONCE[8:]
        + b"\x00mysql_native_password\x00"
    )


class Handler(socketserver.StreamRequestHandler):
    timeout = 30
    sequence = 0

    def send(self, payload):
        self.wfile.write(struct.pack("<I", len(payload))[:3] + bytes([self.sequence]) + payload)
        self.sequence = (self.sequence + 1) % 256

    def receive(self):
        header = self.rfile.read(4)
        if len(header) < 4:
            raise EOFError
        self.sequence = (header[3] + 1) % 256
        return self.rfile.read(int.from_bytes(header[:3], "little"))

    def login(self):
        self.send(handshake())
        # 4 bytes of capabilities, 4 of packet size, 1 of charset, 23 reserved
        user, _, rest = self.receive()[32:].partition(b"\x00")
        response = rest[1 : 1 + rest[0]]
        plugin, expected = "mysql_native_password", native_password(self.server.password)
        if not response:
            plugin, expected = "caching_sha2_password", caching_sha2_password(self.server.password)
            self.send(b"\xfe" + plugin.encode() + b"\x00" + NONCE + b"\x00")
            response = self.receive()
        accepted = user == self.server.user and response == expected
        print("login with %s: %s" % (plugin, "accepted" if accepted else "denied"), flush=True)
        if not accepted:
            self.send(error(1045, b"28000", b"Access denied"))
            return False
        if plugin == "caching_sha2_password":
            self.send(b"\x01\x03")  # fast authentication succeeded
        self.send(OK)
        return True

    def handle(self):
        try:
            if not self.login():
                return
            while True:
                command = self.receive()[0]
                if command == COM_QUIT:
                    return
                if command in (COM_INIT_DB, COM_PING):
                    self.send(OK)
                else:
                    self.send(error(1064, b"42000", b"Not supported by the fake server"))
        except (EOFError, OSError):
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def main():
    with Server(("127.0.0.1", 0), Handler) as server:
        server.user, server.password = (arg.encode() for arg in sys.argv[1:3])
        print("listening on %d" % server.server_address[1], flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
