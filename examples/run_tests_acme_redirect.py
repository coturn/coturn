#!/usr/bin/env python3
"""Check that the whole --acme-redirect answer arrives and the connection is closed without a reset."""

import socket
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

TOKEN = "0123456789-abcdefghijklmnopqrstuvwxyz_ABCDE"
URL = "http://acme.example/.well-known/acme-challenge/"

with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

with tempfile.TemporaryFile() as log:
    server = subprocess.Popen(
        [
            str(SERVER), "-n", "--no-auth", "--allow-loopback-peers", "--listening-ip=127.0.0.1",
            "--relay-ip=127.0.0.1", f"--listening-port={port}", "--no-tls", "--cli=false",
            f"--acme-redirect={URL}", "--log-file=stdout",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise AssertionError("turnserver exited before the TCP listener started")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("TCP listener did not start")

        for _ in range(10):
            with socket.create_connection(("127.0.0.1", port)) as client:
                client.settimeout(5)
                client.sendall(
                    f"GET /.well-known/acme-challenge/{TOKEN} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
                )
                response = bytearray()
                while chunk := client.recv(4096):
                    response.extend(chunk)
                head, _, body = bytes(response).partition(b"\r\n\r\n")
                assert head.startswith(b"HTTP/1.1 301 Moved Permanently\r\n"), response
                assert f"\r\nLocation: {URL}{TOKEN}".encode() in head, response
                assert f"\r\nContent-Length: {len(body)}\r\n".encode() in head, response
        print("OK: ACME redirect arrived and the connection was closed")
    except (AssertionError, OSError) as error:
        log.seek(0)
        print(log.read().decode(errors="replace")[-4000:])
        raise SystemExit(f"FAIL: {error}") from error
    finally:
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
