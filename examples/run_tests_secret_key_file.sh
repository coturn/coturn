#!/bin/bash

# The AES key file behind turnadmin -E/-v and turnserver --secret-key-file.
#
# turnadmin must not print a ciphertext or a plaintext, and turnserver must not
# start, unless the whole 16-byte key was read: the result would depend on
# whatever the key buffer held.
#
# The port is offset from the default so a concurrent run_tests.sh cannot be
# mistaken for this suite's server.

WORKDIR=$(mktemp -d /tmp/run_tests_secret_key_file.XXXXXX) || exit 1
SERVER_LOG="$WORKDIR/turnserver.log"
SERVER_PORT=3506
PASSWORD=youhavetoberealistic
turnserver_pid=""

stop_turnserver() {
    if [ -n "$turnserver_pid" ]; then
        kill "$turnserver_pid" 2>/dev/null
        wait "$turnserver_pid" 2>/dev/null
        turnserver_pid=""
    fi
}

cleanup() {
    stop_turnserver
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# Detect cmake build and adjust path.
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

printf '0123456789abcdef' > "$WORKDIR/valid"
printf 'fedcba9876543210' > "$WORKDIR/other"
printf '0123456789abcde' > "$WORKDIR/short"
: > "$WORKDIR/empty"
# "$WORKDIR/missing" is never created.

rc=0

pass() {
    echo OK
}

fail() {
    echo "FAIL: $*"
    rc=1
}

# $1 is the expected error, the rest are turnadmin arguments.
check_turnadmin_refuses() {
    local expected="$1" output status
    shift
    output=$("$BINDIR/turnadmin" "$@" 2>&1)
    status=$?
    if [ $status -eq 0 ]; then
        fail "turnadmin exited with 0: $output"
    elif ! grep -q "$expected" <<< "$output"; then
        fail "no '$expected' error (status $status): $output"
    else
        pass
    fi
}

# Sets outcome to "started" or "exited" once the server has settled either way.
run_turnserver() {
    : > "$SERVER_LOG"
    "$BINDIR/turnserver" -n --lt-cred-mech --user=ninefingers:youhavetoberealistic \
        --realm=north.gov --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --listening-port=$SERVER_PORT --no-tls --pidfile="$WORKDIR/turnserver.pid" \
        --log-file=stdout "$@" >> "$SERVER_LOG" 2>&1 &
    turnserver_pid=$!
    outcome=timeout
    for _ in $(seq 1 40); do
        if grep -q "Total auth threads:" "$SERVER_LOG"; then
            outcome=started
            break
        fi
        if ! kill -0 "$turnserver_pid" 2>/dev/null; then
            outcome=exited
            break
        fi
        sleep 0.5
    done
}

echo 'Running turnadmin -E and -v (valid key file)'
encrypted=$("$BINDIR/turnadmin" -E -f "$WORKDIR/valid" -p "$PASSWORD") || fail "turnadmin -E failed"
decrypted=$("$BINDIR/turnadmin" -f "$WORKDIR/valid" -v "$encrypted") || fail "turnadmin -v failed"
with_other_key=$("$BINDIR/turnadmin" -E -f "$WORKDIR/other" -p "$PASSWORD") || fail "turnadmin -E failed"
if [ "$decrypted" != "$PASSWORD" ]; then
    fail "'$encrypted' decrypted to '$decrypted'"
elif [ "$encrypted" = "$with_other_key" ]; then
    fail "two different keys gave the same ciphertext"
else
    pass
fi

echo 'Running turnadmin -E and -v (no key file)'
check_turnadmin_refuses "No AES key" -E -p "$PASSWORD"
check_turnadmin_refuses "No AES key" -v "$encrypted"

echo 'Running turnadmin -E and -v (key file given too late)'
check_turnadmin_refuses "No AES key" -E -p "$PASSWORD" -f "$WORKDIR/valid"
check_turnadmin_refuses "No AES key" -v "$encrypted" -f "$WORKDIR/valid"

for key in missing empty short; do
    echo "Running turnadmin -E and -v ($key key file)"
    check_turnadmin_refuses "Secret-Key file" -E -f "$WORKDIR/$key" -p "$PASSWORD"
    check_turnadmin_refuses "Secret-Key file" -f "$WORKDIR/$key" -v "$encrypted"
done

echo 'Running turnserver (valid key file)'
run_turnserver --secret-key-file="$WORKDIR/valid"
if [ "$outcome" = started ]; then
    pass
else
    fail "server did not start ($outcome)"
    tail -20 "$SERVER_LOG"
fi
stop_turnserver

for key in missing empty short; do
    echo "Running turnserver ($key key file)"
    run_turnserver --secret-key-file="$WORKDIR/$key"
    if [ "$outcome" != exited ]; then
        fail "server did not refuse the key file ($outcome)"
    elif wait "$turnserver_pid"; then
        fail "server exited with 0"
    elif ! grep -q "CONFIG: --secret-key-file" "$SERVER_LOG"; then
        fail "no CONFIG error"
        tail -20 "$SERVER_LOG"
    else
        pass
    fi
    stop_turnserver
done

exit $rc
