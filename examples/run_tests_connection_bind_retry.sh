#!/bin/bash
# RFC 6062: a client whose nonce expired before ConnectionBind gets 438, connects again with the new
# nonce and binds the same connection. In passive mode (-P) the client sends nothing between Allocate
# and ConnectionBind, and all sessions are allocated first, so the nonces of the early ones are old.
set -u

BINDIR="${BINDIR:-../bin}"
if [ ! -f "$BINDIR/turnserver" ]; then BINDIR="../build/bin"; fi
LOG="/tmp/run_tests_connection_bind_retry.$$"
CLIENTS=40 # half of them are the peers
cleanup() {
    for pid in ${client_pid:-} ${server_pid:-}; do kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; done
    rm -f "$LOG.server" "$LOG.client"
}
trap cleanup EXIT

"$BINDIR/turnserver" --lt-cred-mech --realm=north.gov --user=user:pass --stale-nonce=1 \
    --listening-port=3502 --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 --allow-loopback-peers \
    --no-tls --verbose --log-file=stdout > "$LOG.server" 2>&1 &
server_pid="$!"
for i in $(seq 1 40); do
    if grep -q 'Total auth threads:' "$LOG.server" 2>/dev/null; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat "$LOG.server"; exit 1; fi
    sleep 0.25
done

# The client does not stop by itself in this mode.
"$BINDIR/turnutils_uclient" -P -v -m "$CLIENTS" -n 5 -u user -w pass -p 3502 \
    -e 127.0.0.1 -L 127.0.0.1 127.0.0.1 > "$LOG.client" 2>&1 &
client_pid="$!"
count() { grep -c "$1" "$LOG.client"; }
for i in $(seq 1 120); do
    if [ "$(count 'TCP data network connected')" -ge $((CLIENTS / 2)) ]; then break; fi
    if ! kill -0 "$client_pid" 2>/dev/null; then break; fi
    sleep 0.25
done

bound=$(count 'TCP data network connected')
challenged=$(count 'connection bind challenged: 438')
echo "RESULT bound=$bound of $((CLIENTS / 2)), after a new nonce=$challenged"
if [ "$bound" -ne $((CLIENTS / 2)) ] || [ "$challenged" -eq 0 ]; then
    tail -20 "$LOG.client"
    exit 1
fi
