#!/bin/bash

# Graceful shutdown must release live stateful-challenge UDP reservations.
set -u
BINDIR="${BINDIR:-../bin}"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

for threads in 0 1; do
    port=$((3498 + threads))
    server_log="/tmp/run_tests_pending_shutdown.$$.${threads}.log"
    "$BINDIR/turnserver" --realm=north.gov --user=user:pass --no-tls \
        --listening-port="$port" --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --relay-threads="$threads" --stateless-nonce=false \
        --udp-pending-session-limit=2 --udp-pending-session-per-source=2 \
        --log-file=stdout > "$server_log" 2>&1 &
    server_pid=$!
    ready=0
    for i in $(seq 1 40); do
        if grep -q 'Total auth threads:' "$server_log" 2>/dev/null; then ready=1; break; fi
        if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
        sleep 0.25
    done
    if [ "$ready" -ne 1 ]; then
        cat "$server_log"
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
        exit 1
    fi

    python3 - "$port" <<'PY'
import os, socket, struct, sys
port = int(sys.argv[1])
request = struct.pack('!HHI12s', 3, 8, 0x2112A442, os.urandom(12)) + struct.pack('!HH4s', 0x19, 4, b'\x11\0\0\0')
clients = []
try:
    for expected in (True, True, False):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.0.0.1', 0))
        s.settimeout(1)
        clients.append(s)
        s.sendto(request, ('127.0.0.1', port))
        try:
            response = s.recvfrom(4096)[0]
            if not expected or response[:2] != b'\x01\x13':
                raise AssertionError('unexpected admission response')
        except socket.timeout:
            if expected:
                raise AssertionError('pending session was not admitted')
finally:
    for s in clients: s.close()
PY
    client_result=$?
    kill "$server_pid" 2>/dev/null
    wait "$server_pid" 2>/dev/null
    if [ "$client_result" -ne 0 ] || ! grep -q 'Temporary UDP reservations after shutdown: 0' "$server_log"; then
        echo "FAIL: shutdown with relay-threads=$threads"
        tail -30 "$server_log"
        rm -f "$server_log"
        exit 1
    fi
    echo "OK: relay-threads=$threads drained pending UDP reservations"
    rm -f "$server_log"
done
