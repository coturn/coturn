#!/usr/bin/env python3
"""Check that the TLS HTTP 400 response actually closes its connection."""

import socket
import ssl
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

with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

with tempfile.TemporaryFile() as log:
    server = subprocess.Popen(
        [
            str(SERVER), "-n", "--lt-cred-mech", "--user=alice:alicepass", "--realm=test",
            "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", "--listening-port=0",
            f"--tls-listening-port={port}", "--max-allocate-timeout=2",
            "--respond-http-unsupported", "--cli=false",
            f"--cert={ROOT / 'examples/ca/turn_server_cert.pem'}",
            f"--pkey={ROOT / 'examples/ca/turn_server_pkey.pem'}",
            "--log-file=stdout",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise AssertionError("turnserver exited before the TLS listener started")
            try:
                raw = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                raw.close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("TLS listener did not start")

        context = ssl._create_unverified_context()
        with context.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="localhost") as client:
            client.settimeout(5)
            client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            response = bytearray()
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
                if len(response) > 4096:
                    raise AssertionError("unexpectedly large HTTP response")
            assert response.startswith(b"HTTP/1.1 400 HTTPS Not supported\r\n"), response
            assert b"Connection: close\r\n" in response, response
        print("OK: TLS HTTP 400 response closed the connection")
    except (AssertionError, OSError, ssl.SSLError) as error:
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
