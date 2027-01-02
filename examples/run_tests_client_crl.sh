#!/bin/bash

# With --CRL-file, revoked client certificates are refused. Check that SIGUSR2
# loads a new list, that a saved session of a revoked client is worth nothing,
# and that a list that cannot be loaded does not replace the last one.

WORKDIR="$(mktemp -d)"
SERVER_LOG="$WORKDIR/turnserver.log"
CLIENT_LOG="$WORKDIR/s_client.log"
CRL_FILE="$WORKDIR/crl.pem"
SERVER_PORT=3516
TLS_PORT=3517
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

run_ca() {
    openssl ca -batch -config "$WORKDIR/ca.cnf" -cert "$WORKDIR/ca.pem" -keyfile "$WORKDIR/ca.key" "$@" \
        > "$WORKDIR/ca.log" 2>&1 || fail "openssl ca $*: $(cat "$WORKDIR/ca.log")"
}

new_certificate() {
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$WORKDIR/$1.key" -out "$WORKDIR/$1.csr" \
        > /dev/null 2>&1 || fail "cannot create a key for $1"
    run_ca -in "$WORKDIR/$1.csr" -out "$WORKDIR/$1.pem" -days 2
}

# The pause leaves the server time to send the session ticket or an alert.
connect() {
    local version="$1"
    local client="$2"
    shift 2
    sleep 1 | openssl s_client -connect "127.0.0.1:$TLS_PORT" "-$version" \
        -cert "$WORKDIR/$client.pem" -key "$WORKDIR/$client.key" "$@" > "$CLIENT_LOG" 2>&1
}

accepted() {
    connect "$@"
    grep -q '^New, ' "$CLIENT_LOG" || fail "no connection: $*"
    grep -q 'alert' "$CLIENT_LOG" && fail "client refused: $*"
}

refused() {
    connect "$@"
    grep -q '^Reused, ' "$CLIENT_LOG" && fail "session resumed: $*"
    grep -q 'alert' "$CLIENT_LOG" || fail "client accepted: $*"
}

reload() {
    kill -USR2 "$server_pid"
    sleep 2
}

cat > "$WORKDIR/ca.cnf" <<CONFIG
[ca]
default_ca = test_ca
[test_ca]
database = $WORKDIR/index.txt
new_certs_dir = $WORKDIR
rand_serial = yes
default_md = sha256
policy = any
[any]
commonName = supplied
CONFIG
touch "$WORKDIR/index.txt"
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=Test CA" -days 2 \
    -keyout "$WORKDIR/ca.key" -out "$WORKDIR/ca.pem" > /dev/null 2>&1 || fail "cannot create a CA"
new_certificate alice
new_certificate bob
run_ca -gencrl -crldays 2 -out "$CRL_FILE"

"$BINDIR/turnserver" --use-auth-secret --static-auth-secret=secret --realm=north.gov \
    --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
    --listening-port="$SERVER_PORT" --tls-listening-port="$TLS_PORT" --dtls \
    --cert=ca/turn_server_cert.pem --pkey=ca/turn_server_pkey.pem \
    --CA-file="$WORKDIR/ca.pem" --CRL-file="$CRL_FILE" --log-file=stdout > "$SERVER_LOG" 2>&1 &
server_pid="$!"
for i in $(seq 1 40); do
    grep -q "Total auth threads:" "$SERVER_LOG" && break
    kill -0 "$server_pid" 2>/dev/null || fail "turnserver exited before initialization"
    sleep 0.5
done
grep -q "Total auth threads:" "$SERVER_LOG" || fail "turnserver did not initialize"

echo "Running with an empty list"
for version in tls1_2 tls1_3 dtls1_2; do
    accepted "$version" alice
    accepted "$version" bob -sess_out "$WORKDIR/$version.pem"
done

echo "Running after bob was revoked"
run_ca -revoke "$WORKDIR/bob.pem"
run_ca -gencrl -crldays 2 -out "$CRL_FILE"
reload
for version in tls1_2 tls1_3 dtls1_2; do
    accepted "$version" alice
    refused "$version" bob
    refused "$version" bob -sess_in "$WORKDIR/$version.pem"
done

echo "Running after a list that cannot be loaded"
echo "not a list" > "$CRL_FILE"
reload
grep -q "Cannot load CRL" "$SERVER_LOG" || fail "the broken list was not reported"
accepted tls1_3 alice
refused tls1_3 bob

echo "Running with an expired list"
run_ca -gencrl -crlsec 1 -out "$CRL_FILE"
reload
refused tls1_3 alice
echo OK
