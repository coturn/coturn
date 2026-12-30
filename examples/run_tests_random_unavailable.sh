#!/bin/bash

# Random bytes for nonces and keys, with and without a usable OpenSSL generator.
#
# Challenge nonces, mobility tickets, reservation tokens, the key written by
# turnadmin --key-path and the salt used by turnadmin --generate-encrypted-password
# all come from RAND_bytes(). When the OpenSSL configuration selects a generator
# that no provider supplies, RAND_bytes() fails, and a value from any other source
# would be predictable: turnserver must refuse to start and turnadmin must not
# write a key or print a password.
#
#   control:     normal OpenSSL configuration -> server starts, turnadmin writes
#                16-byte keys that are random over their whole width.
#   restricted:  OPENSSL_CONF selecting an unknown generator -> server and
#                turnadmin exit with a CONFIG error, and no key file is left.
#
# Needs OpenSSL 3+ (provider configuration); SKIPs otherwise. Ports are offset
# from the defaults so a concurrent run_tests.sh cannot be mistaken for this
# suite's server.

SERVER_LOG="/tmp/run_tests_random_unavailable.$$.turnserver.log"
ADMIN_LOG="/tmp/run_tests_random_unavailable.$$.turnadmin.log"
OSSL_CONF="/tmp/run_tests_random_unavailable.$$.openssl.cnf"
KEY_FILE="/tmp/run_tests_random_unavailable.$$.key"
SERVER_PORT=3496
turnserver_pid=""

cleanup() {
    if [ -n "$turnserver_pid" ]; then
        kill "$turnserver_pid" 2>/dev/null
        wait "$turnserver_pid" 2>/dev/null
    fi
    rm -f "$SERVER_LOG" "$ADMIN_LOG" "$OSSL_CONF" "$KEY_FILE"
}
trap cleanup EXIT

# Detect cmake build and adjust path.
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

# $1, when given, is the OpenSSL configuration file for this server only.
start_turnserver() {
    # Truncate in this process. The redirect below belongs to the background
    # command and has not run when wait_for_outcome greps the log, so the
    # previous server's "Total auth threads:" line would still be visible.
    : > "$SERVER_LOG"
    ${1:+env OPENSSL_CONF="$1"} "$BINDIR/turnserver" -n --lt-cred-mech --user=ninefingers:youhavetoberealistic \
        --realm=north.gov --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --listening-port=$SERVER_PORT --no-tls --log-file=stdout >> "$SERVER_LOG" 2>&1 &
    turnserver_pid=$!
}

# Echoes "started" or "exited" once the server has settled either way.
wait_for_outcome() {
    local i
    for i in $(seq 1 40); do
        if grep -q "Total auth threads:" "$SERVER_LOG" 2>/dev/null; then
            echo started
            return
        fi
        if ! kill -0 "$turnserver_pid" 2>/dev/null; then
            echo exited
            return
        fi
        sleep 0.5
    done
    echo timeout
}

stop_turnserver() {
    kill "$turnserver_pid" 2>/dev/null
    wait "$turnserver_pid" 2>/dev/null
    turnserver_pid=""
}

rc=0

echo 'Running turnserver (default OpenSSL configuration)'
start_turnserver
outcome=$(wait_for_outcome)
# Skip only on a positively identified pre-3 / non-OpenSSL build; a missing
# banner means the server never got that far, which is a failure.
if ! grep -q "OpenSSL compile-time version:" "$SERVER_LOG"; then
    echo "FAIL: server printed no OpenSSL version banner ($outcome)"
    cat "$SERVER_LOG"
    exit 1
fi
if ! grep -qE "OpenSSL compile-time version: OpenSSL ([3-9]|[1-9][0-9])\." "$SERVER_LOG"; then
    echo "SKIP: provider configuration needs OpenSSL 3+"
    exit 0
fi
if [ "$outcome" = "started" ]; then
    echo OK
else
    echo "FAIL: server did not start with a working random generator ($outcome)"
    tail -20 "$SERVER_LOG"
    rc=1
fi
stop_turnserver

echo 'Running turnadmin --key-path (default OpenSSL configuration)'
# Several keys, because a truncated or sign-extended draw is only visible in some:
# a negative 32-bit long widened to 64 bits fills four bytes with ff.
result=OK
for i in $(seq 1 8); do
    rm -f "$KEY_FILE"
    "$BINDIR/turnadmin" --key-path="$KEY_FILE" > "$ADMIN_LOG" 2>&1 ||
        result="FAIL: turnadmin failed with a working random generator"
    key=$(od -An -v -tx1 "$KEY_FILE" 2>/dev/null | tr -d ' \n')
    if [ ${#key} -ne 32 ]; then
        result="FAIL: turnadmin did not write a 16-byte key"
    elif [ "${key:8:8}" = "ffffffff" ] || [ "${key:24:8}" = "ffffffff" ]; then
        result="FAIL: turnadmin wrote a key with four constant bytes: $key"
    fi
    [ "$result" = "OK" ] || break
done
echo "$result"
if [ "$result" != "OK" ]; then
    tail -20 "$ADMIN_LOG"
    rc=1
fi

cat > "$OSSL_CONF" <<'CNF'
openssl_conf = openssl_init
[openssl_init]
random = random_sect
[random_sect]
random = NO-SUCH-GENERATOR
CNF

echo 'Running turnserver (random generator unavailable)'
start_turnserver "$OSSL_CONF"
outcome=$(wait_for_outcome)
if [ "$outcome" = "exited" ] && grep -q "CONFIG: OpenSSL cannot supply random bytes" "$SERVER_LOG"; then
    echo OK
else
    echo "FAIL: server did not refuse to start without a random generator ($outcome)"
    tail -20 "$SERVER_LOG"
    rc=1
fi
[ "$outcome" = "exited" ] && turnserver_pid="" || stop_turnserver

# "$@" is the turnadmin command line.
check_turnadmin_refuses() {
    rm -f "$KEY_FILE"
    if env OPENSSL_CONF="$OSSL_CONF" "$BINDIR/turnadmin" "$@" > "$ADMIN_LOG" 2>&1; then
        echo "FAIL: turnadmin reported success without a random generator"
        rc=1
    elif [ -e "$KEY_FILE" ]; then
        echo "FAIL: turnadmin left a key file without a random generator"
        rc=1
    elif ! grep -q "CONFIG: OpenSSL cannot supply random bytes" "$ADMIN_LOG"; then
        echo "FAIL: turnadmin did not report the missing random generator"
        tail -20 "$ADMIN_LOG"
        rc=1
    else
        echo OK
    fi
}

echo 'Running turnadmin --key-path (random generator unavailable)'
check_turnadmin_refuses --key-path="$KEY_FILE"

echo 'Running turnadmin --generate-encrypted-password (random generator unavailable)'
check_turnadmin_refuses --generate-encrypted-password --password=youhavetoberealistic

exit $rc
