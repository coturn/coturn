#!/usr/bin/env python3
"""Check TURN EVEN-PORT policy through the CLI and the config file."""

import os
import socket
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


def allocate(port, r_bit):
    attrs = struct.pack("!HHBxxx", 0x0019, 4, socket.IPPROTO_UDP)
    if r_bit is not None:
        attrs += struct.pack("!HHBxxx", 0x0018, 1, r_bit << 7)
    transaction = os.urandom(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(("127.0.0.1", port))
        client.send(struct.pack("!HHI12s", 0x0003, len(attrs), 0x2112A442, transaction) + attrs)
        response = client.recv(2048)

    message_type, length, cookie, response_id = struct.unpack_from("!HHI12s", response)
    assert (cookie, response_id, len(response)) == (0x2112A442, transaction, 20 + length)
    if message_type == 0x0103:
        return 0
    assert message_type == 0x0113, hex(message_type)
    offset = 20
    while offset < len(response):
        attr, size = struct.unpack_from("!HH", response, offset)
        if attr == 0x0009:
            return response[offset + 6] * 100 + response[offset + 7]
        offset += 4 + ((size + 3) & ~3)
    raise AssertionError("Allocate error response is missing ERROR-CODE")


def check(label, options, even_port_status):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [
                str(SERVER), *options, "--no-auth", "--no-tls", "--cli=false",
                "--listening-ip=127.0.0.1", "--relay-ip=127.0.0.1",
                f"--listening-port={port}", "--relay-threads=1", "--log-file=stdout",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise AssertionError("turnserver exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("turnserver listener did not start")

            for r_bit in (None, 0, 1):
                expected = 0 if r_bit is None else even_port_status
                actual = allocate(port, r_bit)
                assert actual == expected, f"R={r_bit}: expected {expected}, got {actual}"
            print(f"OK: {label}")
        except (AssertionError, OSError) as error:
            log.seek(0)
            print(log.read().decode(errors="replace")[-4000:])
            raise SystemExit(f"FAIL: {label}: {error}") from error
        finally:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


with tempfile.TemporaryDirectory() as directory:
    config = Path(directory) / "turnserver.conf"
    config.write_text("no-even-port\n", encoding="utf-8")
    check("default permits EVEN-PORT", ["-n"], 0)
    check("CLI rejects EVEN-PORT", ["-n", "--no-even-port"], 508)
    check("config file rejects EVEN-PORT", ["-c", str(config)], 508)
