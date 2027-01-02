#!/usr/bin/env python3
"""Check that a TCP relay (RFC 6062) delivers everything the peer sent before it closed."""

import os
import socket
import ssl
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
ALLOCATE, REFRESH, CREATE_PERMISSION, CONNECT, CONNECTION_BIND = 0x0003, 0x0004, 0x0008, 0x000A, 0x000B
CONNECTION_ATTEMPT_INDICATION = 0x001C
LIFETIME, XOR_PEER_ADDRESS, XOR_RELAYED_ADDRESS, CONNECTION_ID = 0x000D, 0x0012, 0x0016, 0x002A
PAYLOAD = os.urandom(1024) * 1024


def attribute(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + bytes(-len(value) % 4)


def xor_address(address):
    host = struct.unpack("!I", socket.inet_aton(address[0]))[0]
    return struct.pack("!xBHI", 1, address[1] ^ (COOKIE >> 16), host ^ COOKIE)


def read_exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "connection closed inside a STUN message"
        data += chunk
    return data


def read_message(sock):
    kind, length = struct.unpack("!HH", read_exactly(sock, 4))
    body = read_exactly(sock, 16 + length)[16:]
    attributes = {}
    while body:
        attr, size = struct.unpack_from("!HH", body)
        attributes[attr] = body[4 : 4 + size]
        body = body[4 + ((size + 3) & ~3) :]
    return kind, attributes


def request(sock, method, *attributes):
    body = b"".join(attributes)
    sock.sendall(struct.pack("!HHI12s", method, len(body), COOKIE, os.urandom(12)) + body)
    kind, reply = read_message(sock)
    assert kind == method | 0x0100, f"request {method:#06x} got {kind:#06x} {reply}"
    return reply


def read_to_end(sock, pause=0.0):
    data = bytearray()
    while chunk := sock.recv(65536):
        data += chunk
        time.sleep(pause)
    return bytes(data)


class TlsSocket:
    """ssl.SSLSocket cannot send close_notify and go on reading, so drive the TLS state by hand."""

    def __init__(self, sock):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        self.sock, self.incoming, self.outgoing = sock, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing)
        self.run(self.tls.do_handshake)

    def flush(self):
        if data := self.outgoing.read():
            self.sock.sendall(data)

    def run(self, operation, *args):
        while True:
            try:
                result = operation(*args)
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
            if chunk := self.sock.recv(65536):
                self.incoming.write(chunk)
            else:
                self.incoming.write_eof()

    def sendall(self, data):
        self.run(self.tls.write, data)

    def recv(self, size):
        try:
            return self.run(self.tls.read, size)
        except ssl.SSLZeroReturnError:
            return b""

    def shutdown(self, _how):
        try:
            self.tls.unwrap()
        except ssl.SSLWantReadError:
            pass  # there is no close_notify from the server yet
        self.flush()
        self.sock.shutdown(socket.SHUT_WR)

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Client:
    def __init__(self, port, tls):
        self.port, self.tls = port, tls
        self.control = self.connect()
        reply = request(self.control, ALLOCATE, attribute(0x0019, bytes([socket.IPPROTO_TCP, 0, 0, 0])))
        self.relay = ("127.0.0.1", struct.unpack_from("!H", reply[XOR_RELAYED_ADDRESS], 2)[0] ^ (COOKIE >> 16))

    def connect(self, receive_buffer=None):
        sock = socket.socket()
        sock.settimeout(20)
        if receive_buffer:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
        sock.connect(("127.0.0.1", self.port))
        if self.tls:
            return TlsSocket(sock)
        return sock

    def bind(self, connection_id, receive_buffer=None):
        data = self.connect(receive_buffer)
        request(data, CONNECTION_BIND, attribute(CONNECTION_ID, connection_id))
        return data

    def open(self, receive_buffer=None):
        """Connect to a new peer; return the client data connection and the peer socket."""
        with socket.create_server(("127.0.0.1", 0)) as listener:
            address = attribute(XOR_PEER_ADDRESS, xor_address(listener.getsockname()))
            reply = request(self.control, CONNECT, address)
            peer, _ = listener.accept()
        peer.settimeout(20)
        return self.bind(reply[CONNECTION_ID], receive_buffer), peer

    def close(self):
        self.control.close()


def check_peer_closes_first(client):
    data, peer = client.open(receive_buffer=8192)
    with data, peer:
        peer.sendall(PAYLOAD)
        peer.close()
        received = read_to_end(data, pause=0.001)
    assert received == PAYLOAD, f"client received {len(received)} of {len(PAYLOAD)} bytes"


def check_peer_closes_while_client_sends(client):
    data, peer = client.open(receive_buffer=8192)
    with data, peer:
        peer.sendall(PAYLOAD)
        peer.shutdown(socket.SHUT_WR)
        received = bytearray()
        while chunk := data.recv(65536):
            received += chunk
            if len(received) < len(PAYLOAD) // 2:
                data.sendall(b"request")
    assert received == PAYLOAD, f"client received {len(received)} of {len(PAYLOAD)} bytes"


def check_half_closed_client(client, size, peer_closes, pause=0):
    data, peer = client.open(receive_buffer=8192)
    with data, peer:
        peer.sendall(PAYLOAD[:size])
        if peer_closes:
            peer.close()
        time.sleep(0.2)
        data.shutdown(socket.SHUT_WR)
        received = read_to_end(data, pause)
    assert received == PAYLOAD[:size], f"client received {len(received)} of {size} bytes"


def check_client_half_closes_while_draining(client):
    check_half_closed_client(client, len(PAYLOAD), peer_closes=True, pause=0.001)


def check_client_half_closes_after_the_peer(client):
    # Small enough for the server to see the peer's close first.
    check_half_closed_client(client, 128 * 1024, peer_closes=True)


def check_half_closed_client_with_an_idle_peer(client):
    check_half_closed_client(client, len(PAYLOAD), peer_closes=False)


def check_half_closed_client_with_a_small_answer(client):
    # Fits in the kernel's send buffer, but not in the client's receive buffer.
    check_half_closed_client(client, 30000, peer_closes=False)


def check_reconnect_while_draining(client):
    # Small enough for the server to read all of it, and so to see the close, before the client reads anything.
    payload = PAYLOAD[: 128 * 1024]
    with socket.create_server(("127.0.0.1", 0)) as listener:
        address = attribute(XOR_PEER_ADDRESS, xor_address(listener.getsockname()))
        connections = []
        for _ in range(2):
            reply = request(client.control, CONNECT, address)
            with listener.accept()[0] as peer:
                connections.append(client.bind(reply[CONNECTION_ID], receive_buffer=8192))
                peer.sendall(payload)
            time.sleep(0.3)
        for data in connections:
            with data:
                received = read_to_end(data)
            assert received == payload, f"client received {len(received)} of {len(payload)} bytes"


def check_client_leaves_while_draining(client):
    data, peer = client.open(receive_buffer=8192)
    with peer:
        peer.sendall(PAYLOAD)
    data.close()
    reply = request(client.control, REFRESH)
    assert LIFETIME in reply, reply


def check_peer_closes_before_bind(client):
    request(client.control, CREATE_PERMISSION, attribute(XOR_PEER_ADDRESS, xor_address(("127.0.0.1", 0))))
    with socket.create_connection(client.relay, timeout=20) as peer:
        kind, indication = read_message(client.control)
        assert kind == CONNECTION_ATTEMPT_INDICATION, hex(kind)
        peer.sendall(b"greeting")
    time.sleep(0.3)
    with client.bind(indication[CONNECTION_ID]) as data:
        received = read_to_end(data)
    assert received == b"greeting", f"client received {received!r}"


def main():
    failures = 0
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [
                str(SERVER), "-n", "--no-auth", "--cli=false", "--allow-loopback-peers",
                "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1",
                f"--listening-port={port}", "--relay-threads=1", "--log-file=stdout",
                "--min-port=49152", "--max-port=49252",
                f"--cert={ROOT}/examples/ca/turn_server_cert.pem",
                f"--pkey={ROOT}/examples/ca/turn_server_pkey.pem",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise SystemExit("FAIL: turnserver exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise SystemExit("FAIL: turnserver listener did not start")

            for transport in ("TCP", "TLS"):
                for check in (
                    check_peer_closes_first,
                    check_peer_closes_while_client_sends,
                    check_client_half_closes_while_draining,
                    check_client_half_closes_after_the_peer,
                    check_half_closed_client_with_an_idle_peer,
                    check_half_closed_client_with_a_small_answer,
                    check_reconnect_while_draining,
                    check_client_leaves_while_draining,
                    check_peer_closes_before_bind,
                ):
                    label = f"{transport}: {check.__name__.removeprefix('check_').replace('_', ' ')}"
                    try:
                        client = Client(port, transport == "TLS")
                        check(client)
                        client.close()
                        print(f"OK: {label}")
                    except (AssertionError, OSError) as error:
                        failures += 1
                        print(f"FAIL: {label}: {error}")
            if server.poll() is not None:
                failures += 1
                print(f"FAIL: turnserver exited with {server.returncode}")
        finally:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        if failures:
            log.seek(0)
            print(log.read().decode(errors="replace")[-4000:])
            raise SystemExit(1)


main()
