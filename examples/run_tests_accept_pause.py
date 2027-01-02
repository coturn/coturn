#!/usr/bin/env python3
"""Check that turnserver pauses its TCP listener when it runs out of file descriptors."""

import os
import resource
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

if not hasattr(resource, "prlimit") or not Path("/proc/self/fd").is_dir():
    print("SKIP: needs prlimit and /proc")
    raise SystemExit(0)

ROOT = Path(__file__).resolve().parent.parent
SERVER = next(
    (path for path in (ROOT / "bin/turnserver", ROOT / "build/bin/turnserver") if path.is_file()),
    None,
)
if SERVER is None:
    raise SystemExit("FAIL: turnserver binary not found")

ERROR = b"Too many open files"


def binding(port):
    transaction = os.urandom(12)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, transaction))
        response = client.recv(2048)
    assert response[:2] == b"\x01\x01" and response[8:20] == transaction, response


def check(log, port):
    server = subprocess.Popen(
        [
            str(SERVER), "-n", "--no-auth", "--no-tls", "--cli=false",
            "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1",
            f"--listening-port={port}", "--relay-threads=1", "--log-file=stdout",
        ],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    clients = []
    try:
        for _ in range(100):
            assert server.poll() is None, "turnserver exited during startup"
            try:
                binding(port)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("turnserver listener did not start")

        limit = len(os.listdir(f"/proc/{server.pid}/fd")) + 10
        resource.prlimit(server.pid, resource.RLIMIT_NOFILE, (limit, limit))
        for _ in range(20):
            clients.append(socket.create_connection(("127.0.0.1", port), timeout=5))
        time.sleep(3)
        log.seek(0)
        errors = log.read().count(ERROR)
        assert errors, "the limit was not reached"
        assert errors < 20, f"{errors} errors in 3 seconds"

        while clients:
            clients.pop().close()
        binding(port)
    finally:
        for client in clients:
            client.close()
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
with tempfile.TemporaryFile() as server_log:
    try:
        check(server_log, free_port)
    except (AssertionError, OSError) as error:
        server_log.seek(0)
        print(server_log.read().decode(errors="replace")[-4000:])
        raise SystemExit(f"FAIL: {error}") from error
print("OK")
