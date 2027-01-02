#!/usr/bin/env python3
"""Check that idle clients cannot take the connections of the metrics port."""

import select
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

LIMIT = 32  # PROM_CONNECTIONS_PER_IP
TIMEOUT = 10  # PROM_CONNECTION_TIMEOUT


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def scrape(source):
    with socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(source, 0)) as client:
        client.sendall(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        response = bytearray()
        while chunk := client.recv(65536):
            response.extend(chunk)
    return response.startswith(b"HTTP/1.1 200 ") and b"# TYPE " in response


def count_open(clients):
    """The server sends nothing to these clients, so one that can be read was closed."""
    return len(clients) - len(select.select(clients, [], [], 0)[0])


port = free_port()
idle = []
with tempfile.TemporaryFile() as log:
    server = subprocess.Popen(
        [
            str(SERVER), "-n", "--use-auth-secret", "--static-auth-secret=secret", "--realm=test",
            "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1", f"--listening-port={free_port()}",
            "--no-tls", "--cli=false", "--prometheus", f"--prometheus-port={port}", "--log-file=stdout",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise AssertionError("turnserver exited before the metrics port was open")
            try:
                if scrape("127.0.0.1"):
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise AssertionError("no metrics")

        # Half of them send nothing at all, the others stop in the middle of a request.
        for number in range(LIMIT + 8):
            client = socket.create_connection(("127.0.0.1", port), timeout=5)
            idle.append(client)
            if number % 2:
                client.sendall(b"GET /metrics HTTP/1.1\r\nHost: ")
        time.sleep(1)
        connections = count_open(idle)
        assert connections == LIMIT, f"{connections} connections from one address"
        assert scrape("127.0.0.2"), "no metrics for another address"

        time.sleep(TIMEOUT + 3)
        connections = count_open(idle)
        assert connections == 0, f"{connections} idle connections left"
        assert scrape("127.0.0.1"), "no metrics after the idle connections were closed"
        print("OK: idle connections to the metrics port are limited and closed")
    except (AssertionError, OSError) as error:
        log.seek(0)
        print(log.read().decode(errors="replace")[-4000:])
        raise SystemExit(f"FAIL: {error}") from error
    finally:
        for client in idle:
            client.close()
        server.kill()
        server.wait()
