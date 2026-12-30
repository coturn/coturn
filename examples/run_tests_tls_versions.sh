#!/bin/bash

# Verify the negotiated TLS and DTLS version boundaries independently of the
# OpenSSL security level configured on the test host.

SERVER_LOG="/tmp/run_tests_tls_versions.$$.turnserver.log"
CLIENT_LOG="/tmp/run_tests_tls_versions.$$.s_client.log"
server_pid=""
SERVER_PORT=3510
TLS_PORT=3511

cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
    fi
    rm -f "$SERVER_LOG" "$CLIENT_LOG"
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
    tail -20 "$CLIENT_LOG" 2>/dev/null
    tail -40 "$SERVER_LOG" 2>/dev/null
    exit 1
}

start_server() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null
        wait "$server_pid" 2>/dev/null
    fi
    : > "$SERVER_LOG"
    "$BINDIR/turnserver" --use-auth-secret --static-auth-secret=secret --realm=north.gov \
        --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --listening-port="$SERVER_PORT" --tls-listening-port="$TLS_PORT" --dtls \
        --cert ../examples/ca/turn_server_cert.pem \
        --pkey ../examples/ca/turn_server_pkey.pem \
        --cipher-list='DEFAULT:@SECLEVEL=0' --log-file=stdout \
        "$@" > "$SERVER_LOG" 2>&1 &
    server_pid="$!"
    for i in $(seq 1 40); do
        if grep -q "Total auth threads:" "$SERVER_LOG"; then
            return 0
        fi
        if ! kill -0 "$server_pid" 2>/dev/null; then
            fail "turnserver exited before initialization"
        fi
        sleep 0.5
    done
    fail "turnserver did not initialize"
}

handshake() {
    local version="$1"
    openssl s_client -connect "127.0.0.1:$TLS_PORT" "-$version" \
        -cipher 'DEFAULT:@SECLEVEL=0' -brief < /dev/null > "$CLIENT_LOG" 2>&1 &
    local client_pid="$!"
    ( sleep 8; kill -TERM "$client_pid" 2>/dev/null ) &
    local watchdog_pid="$!"
    wait "$client_pid" 2>/dev/null
    local result=$?
    kill -TERM "$watchdog_pid" 2>/dev/null
    wait "$watchdog_pid" 2>/dev/null
    return "$result"
}

accepts() {
    local version="$1"
    handshake "$version" || fail "$version handshake failed"
    grep -q 'Protocol version:' "$CLIENT_LOG" || fail "$version did not negotiate"
}

rejects() {
    local version="$1"
    handshake "$version" || true
    if grep -q 'Protocol version:' "$CLIENT_LOG"; then
        fail "$version was accepted"
    fi
}

echo "Running default TLS/DTLS version policy"
start_server
accepts tls1_2
accepts dtls1_2
rejects tls1
rejects tls1_1
rejects dtls1

echo "Running --no-tlsv1_2 TLS/DTLS version policy"
start_server --no-tlsv1_2
accepts tls1_3
accepts dtls1_2
rejects tls1_2
rejects dtls1
echo OK
