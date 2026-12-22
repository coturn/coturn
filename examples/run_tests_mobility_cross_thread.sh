#!/bin/bash
set -u

BINDIR="${BINDIR:-../bin}"
if [ ! -f "$BINDIR/turnserver" ]; then BINDIR="../build/bin"; fi
SERVER_LOG="/tmp/run_tests_mobility_cross_thread.$$.server.log"
cleanup() {
    [ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null
    [ -n "${server_pid:-}" ] && wait "$server_pid" 2>/dev/null
    rm -f "$SERVER_LOG"
}
trap cleanup EXIT

"$BINDIR/turnserver" --realm=north.gov --user=user:pass --mobility \
    --stateless-nonce=false --listening-port=3503 --listening-ip=127.0.0.1 \
    --relay-ip=127.0.0.1 --no-tls --relay-threads=2 --verbose --log-binding \
    --log-file=stdout > "$SERVER_LOG" 2>&1 &
server_pid="$!"
for i in $(seq 1 40); do
    if grep -q 'Total auth threads:' "$SERVER_LOG" 2>/dev/null; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat "$SERVER_LOG"; exit 1; fi
    sleep 0.25
done

python3 scripts/mobility_cross_thread.py "$SERVER_LOG"
result=$?
if [ "$result" -ne 0 ] || ! grep -q 'mobility handoff completed:' "$SERVER_LOG"; then
    tail -35 "$SERVER_LOG"
    exit 1
fi
exit 0
