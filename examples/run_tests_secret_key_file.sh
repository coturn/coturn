#!/bin/bash

# The AES key file behind turnadmin -E/-v and turnserver --secret-key-file.
#
# turnadmin must not print a ciphertext or a plaintext, and turnserver must not
# start, unless the whole 16-byte key was read: the result would depend on
# whatever the key buffer held.
#
# With a MySQL build, the key also has to decrypt the --mysql-userdb password
# when TLS is off. scripts/fake_mysql_server.py checks the login; this part
# SKIPs without MySQL support or python3.
#
# The port is offset from the default so a concurrent run_tests.sh cannot be
# mistaken for this suite's server.

WORKDIR=$(mktemp -d /tmp/run_tests_secret_key_file.XXXXXX) || exit 1
SERVER_LOG="$WORKDIR/turnserver.log"
SERVER_CONF="$WORKDIR/turnserver.conf"
MYSQL_LOG="$WORKDIR/mysql.log"
SERVER_PORT=3506
PASSWORD=youhavetoberealistic
turnserver_pid=""
mysql_pid=""

stop_turnserver() {
    if [ -n "$turnserver_pid" ]; then
        kill "$turnserver_pid" 2>/dev/null
        wait "$turnserver_pid" 2>/dev/null
        turnserver_pid=""
    fi
}

cleanup() {
    stop_turnserver
    if [ -n "$mysql_pid" ]; then
        kill "$mysql_pid" 2>/dev/null
        wait "$mysql_pid" 2>/dev/null
    fi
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
: > "$SERVER_CONF"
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
    "$BINDIR/turnserver" -c "$SERVER_CONF" --lt-cred-mech --user=ninefingers:youhavetoberealistic \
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

# The arguments are passed to turnserver.
check_turnserver_refuses() {
    run_turnserver "$@"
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
    check_turnserver_refuses --secret-key-file="$WORKDIR/$key"
done

echo 'Running turnserver (empty --secret-key-file value)'
check_turnserver_refuses --secret-key-file=
echo "secret-key-file=" > "$SERVER_CONF"
check_turnserver_refuses
echo "secret-key-file=$WORKDIR/valid" > "$SERVER_CONF"
check_turnserver_refuses --secret-key-file=
: > "$SERVER_CONF"

# $1 is the key file, $2 the expected turnserver log line.
check_mysql_login() {
    # MariaDB Connector/C 3.4+ refuses a server without TLS unless told otherwise.
    MARIADB_TLS_DISABLE_PEER_VERIFICATION=1 run_turnserver --secret-key-file="$1" \
        --mysql-userdb="host=127.0.0.1 port=$mysql_port dbname=coturn user=turn password=$encrypted connect_timeout=5 read_timeout=5"
    for _ in $(seq 1 40); do
        grep -q "MySQL DB connection" "$SERVER_LOG" && break
        sleep 0.5
    done
    if grep "MySQL DB connection" "$SERVER_LOG" | head -1 | grep -q "$2"; then
        pass
    else
        fail "no '$2' ($outcome)"
        tail -20 "$SERVER_LOG"
        cat "$MYSQL_LOG"
    fi
    stop_turnserver
}

echo 'Running turnserver (encrypted MySQL password, no TLS)'
if ! "$BINDIR/turnserver" -h 2>&1 | grep -q -- "--mysql-userdb"; then
    echo "SKIP: turnserver built without MySQL support"
elif ! command -v python3 >/dev/null 2>&1; then
    echo "SKIP: python3 not available (needed for the fake MySQL server)"
else
    python3 scripts/fake_mysql_server.py turn "$PASSWORD" > "$MYSQL_LOG" 2>&1 &
    mysql_pid=$!
    for _ in $(seq 1 40); do
        mysql_port=$(sed -n 's/^listening on //p' "$MYSQL_LOG")
        [ -n "$mysql_port" ] && break
        sleep 0.25
    done
    if [ -z "$mysql_port" ]; then
        fail "the fake MySQL server did not start"
        cat "$MYSQL_LOG"
    else
        check_mysql_login "$WORKDIR/valid" "MySQL DB connection success"
        # The wrong key has to fail, or the check above would prove nothing.
        check_mysql_login "$WORKDIR/other" "Cannot open MySQL DB connection (error 1045)"
    fi
fi

exit $rc
