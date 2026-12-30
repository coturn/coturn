#!/bin/bash
# A Refresh that resumes an allocation with a MOBILITY-TICKET must also refresh it.
# The short lifetime makes expiry observable; quota 1 tells a held allocation from a deleted one.
set -u

BINDIR="${BINDIR:-../bin}"
if [ ! -f "$BINDIR/turnserver" ]; then BINDIR="../build/bin"; fi
SERVER_LOG="/tmp/run_tests_mobility_lifetime.$$.server.log"
cleanup() {
    [ -n "${server_pid:-}" ] && kill "$server_pid" 2>/dev/null
    [ -n "${server_pid:-}" ] && wait "$server_pid" 2>/dev/null
    rm -f "$SERVER_LOG"
}
trap cleanup EXIT

"$BINDIR/turnserver" --realm=north.gov --user=extend:pass --user=delete:pass \
    --mobility --user-quota=1 --max-allocate-lifetime=6 \
    --listening-port=3504 --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
    --no-tls --relay-threads=1 --verbose --log-file=stdout > "$SERVER_LOG" 2>&1 &
server_pid="$!"
for i in $(seq 1 40); do
    if grep -q 'Total auth threads:' "$SERVER_LOG" 2>/dev/null; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat "$SERVER_LOG"; exit 1; fi
    sleep 0.25
done

python3 scripts/mobility_lifetime.py 3504
result=$?
if [ "$result" -ne 0 ]; then tail -35 "$SERVER_LOG"; fi
exit "$result"
