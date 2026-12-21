#!/bin/bash

# Established UDP allocations must keep working when temporary admission is full.
set -u

BINDIR="${BINDIR:-../bin}"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi
SERVER_LOG="/tmp/run_tests_udp_pending_isolation.$$.server.log"
CLIENT_LOG="/tmp/run_tests_udp_pending_isolation.$$.client.log"
PORT=3499

cleanup() {
    [ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null
    [ -n "${server_pid:-}" ] && wait "$server_pid" 2>/dev/null
    rm -f "$SERVER_LOG" "$CLIENT_LOG"
}
trap cleanup EXIT

"$BINDIR/turnserver" --realm=north.gov --user=user:pass \
    --listening-port="$PORT" --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
    --allow-loopback-peers --no-tls --relay-threads=1 \
    --udp-pending-session-limit=1 --udp-pending-session-per-source=1 \
    --stateless-nonce=false --log-file=stdout > "$SERVER_LOG" 2>&1 &
server_pid="$!"

for i in $(seq 1 40); do
    if grep -q "Total auth threads:" "$SERVER_LOG" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat "$SERVER_LOG"
        exit 1
    fi
    sleep 0.25
done

python3 scripts/udp_pending_isolation.py "$PORT" > "$CLIENT_LOG" 2>&1
result=$?
cat "$CLIENT_LOG"
if [ "$result" -ne 0 ]; then
    tail -30 "$SERVER_LOG"
fi
exit "$result"
