#!/bin/bash

# --proc-user / --proc-group privilege drop.
#
# A server started by root with --proc-user alone must give up the root group
# too, not only the root user.
#
#   user only:       user and primary group of that user, no other groups.
#   user and group:  that user and the group from --proc-group.
#
# Needs root and /proc; SKIPs otherwise. Ports are offset from the defaults so
# a concurrent run_tests.sh cannot be mistaken for this suite's server.

SERVER_PORT=3503
SERVER_LOG=""
turnserver_pid=""

cleanup() {
    if [ -n "$turnserver_pid" ]; then
        kill "$turnserver_pid" 2>/dev/null
        wait "$turnserver_pid" 2>/dev/null
    fi
    [ -n "$SERVER_LOG" ] && rm -f "$SERVER_LOG"
}
trap cleanup EXIT

if [ "$(id -u)" != "0" ] || [ ! -r /proc/self/status ]; then
    echo "SKIP: needs root and /proc"
    exit 0
fi

# This runs as root, so the name must not be predictable.
SERVER_LOG="$(mktemp "${TMPDIR:-/tmp}/run_tests_proc_user.XXXXXX")" || exit 1

# Detect cmake build and adjust path.
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

# $1: name, $2: expected user ID, $3: expected group ID, rest: server options.
check_ids() {
    local name="$1" uid="$2" gid="$3" i ids
    shift 3
    echo "Running turnserver ($name)"
    : > "$SERVER_LOG"
    "$BINDIR/turnserver" -n --no-auth --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --listening-port=$SERVER_PORT --log-file=stdout "$@" >> "$SERVER_LOG" 2>&1 &
    turnserver_pid=$!

    # Real, effective, saved and filesystem IDs, then the supplementary groups.
    local expected="$uid $uid $uid $uid / $gid $gid $gid $gid /"
    for i in $(seq 1 40); do
        ids=$(awk '/^(Uid|Gid|Groups):/ { $1 = ""; printf "%s%s", sep, $0; sep = " /" }' \
            "/proc/$turnserver_pid/status" 2>/dev/null | sed 's/^ *//; s/ *$//')
        [ "$ids" = "$expected" ] && break
        kill -0 "$turnserver_pid" 2>/dev/null || break
        sleep 0.25
    done

    if [ "$ids" = "$expected" ]; then
        echo OK
    else
        echo "FAIL: expected '$expected', got '$ids'"
        tail -20 "$SERVER_LOG"
        rc=1
    fi
    kill "$turnserver_pid" 2>/dev/null
    wait "$turnserver_pid" 2>/dev/null
    turnserver_pid=""
}

rc=0
user_uid=$(id -u nobody)
user_gid=$(id -g nobody)
other_group=$(id -gn daemon)
other_gid=$(id -g daemon)

check_ids "--proc-user only" "$user_uid" "$user_gid" --proc-user=nobody
check_ids "--proc-user and --proc-group" "$user_uid" "$other_gid" \
    --proc-user=nobody --proc-group="$other_group"

exit $rc
