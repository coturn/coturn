#!/bin/bash

# With --CA-file the server asks for a client certificate. Check that a client
# without one is refused, that a client with one can resume its session, and
# that a saved session is worth nothing after the CA was replaced.

WORKDIR="$(mktemp -d)"
SERVER_LOG="$WORKDIR/turnserver.log"
CLIENT_LOG="$WORKDIR/s_client.log"
CA_FILE="$WORKDIR/ca.pem"
SERVER_PORT=3514
TLS_PORT=3515
server_pid=""

cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "SKIP: openssl command line tool not found"
    exit 0
fi

fail() {
    echo "FAIL: $1"
    tail -40 "$CLIENT_LOG" 2>/dev/null
    tail -40 "$SERVER_LOG" 2>/dev/null
    exit 1
}

# The pause leaves the server time to send the session ticket or an alert.
connect() {
    local version="$1"
    shift
    sleep 1 | openssl s_client -connect "127.0.0.1:$TLS_PORT" "-$version" "$@" > "$CLIENT_LOG" 2>&1
}

with_certificate() {
    connect "$@" -cert ca/turn_client_cert.pem -key ca/turn_client_pkey.pem
}

cp ca/CA/cacert.pem "$CA_FILE" || exit 1
"$BINDIR/turnserver" --use-auth-secret --static-auth-secret=secret --realm=north.gov \
    --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
    --listening-port="$SERVER_PORT" --tls-listening-port="$TLS_PORT" --dtls \
    --cert=ca/turn_server_cert.pem --pkey=ca/turn_server_pkey.pem \
    --CA-file="$CA_FILE" --log-file=stdout > "$SERVER_LOG" 2>&1 &
server_pid="$!"
for i in $(seq 1 40); do
    grep -q "Total auth threads:" "$SERVER_LOG" && break
    kill -0 "$server_pid" 2>/dev/null || fail "turnserver exited before initialization"
    sleep 0.5
done
grep -q "Total auth threads:" "$SERVER_LOG" || fail "turnserver did not initialize"

for version in tls1_2 tls1_3 dtls1_2; do
    echo "Running $version with client certificates"
    connect "$version"
    grep -q 'alert' "$CLIENT_LOG" || fail "$version: a client without a certificate was accepted"

    with_certificate "$version" -sess_out "$WORKDIR/$version.pem"
    grep -q '^New, ' "$CLIENT_LOG" || fail "$version: no connection with a certificate"
    grep -q 'alert' "$CLIENT_LOG" && fail "$version: a client with a certificate was refused"

    with_certificate "$version" -sess_in "$WORKDIR/$version.pem"
    grep -q '^Reused, ' "$CLIENT_LOG" || fail "$version: the session was not resumed"
done

echo "Running saved sessions after a change of the CA"
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Another CA" -days 2 \
    -keyout "$WORKDIR/another.key" -out "$CA_FILE" > /dev/null 2>&1 || fail "cannot create another CA"
kill -USR2 "$server_pid"
sleep 2
for version in tls1_2 tls1_3 dtls1_2; do
    with_certificate "$version" -sess_in "$WORKDIR/$version.pem"
    grep -q '^Reused, ' "$CLIENT_LOG" && fail "$version: a session of the old CA was resumed"
    grep -q 'alert' "$CLIENT_LOG" || fail "$version: a certificate of the old CA was accepted"
done
echo OK
