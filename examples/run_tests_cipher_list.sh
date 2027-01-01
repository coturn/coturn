#!/bin/bash

# The cipher list that turnserver applies, and its refusal of one that OpenSSL rejects.
#
# When OpenSSL cannot parse a cipher list it keeps its default ciphers, so the
# server would offer more than the operator allowed: it must refuse to start.
#
#   accepted:  the default, a TLS 1.2 list, a TLS 1.3 list and a mixed list ->
#              server starts and negotiates only what the list allows.
#   rejected:  a list in stray quotes, with a misspelt directive or without a
#              known cipher -> server and turnutils_uclient exit with an error.
#   DTLS:      the same over DTLS 1.2, where a list with only TLS 1.3 suites is
#              rejected too: it leaves DTLS 1.2 without a cipher.
#
# Needs the openssl command line tool; SKIPs otherwise. Ports are offset from
# the defaults so a concurrent run_tests.sh cannot be mistaken for this suite's
# server.

SERVER_LOG="/tmp/run_tests_cipher_list.$$.turnserver.log"
CLIENT_LOG="/tmp/run_tests_cipher_list.$$.client.log"
SERVER_PORT=3512
TLS_PORT=3513
turnserver_pid=""

cleanup() {
    if [ -n "$turnserver_pid" ]; then
        kill "$turnserver_pid" 2>/dev/null
        wait "$turnserver_pid" 2>/dev/null
    fi
    rm -f "$SERVER_LOG" "$CLIENT_LOG"
}
trap cleanup EXIT

# Detect cmake build and adjust path.
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "SKIP: openssl command line tool not found"
    exit 0
fi

# "$@" is added to the server command line.
start_turnserver() {
    : > "$SERVER_LOG"
    "$BINDIR/turnserver" -n --use-auth-secret --static-auth-secret=secret --realm=north.gov \
        --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
        --listening-port=$SERVER_PORT --tls-listening-port=$TLS_PORT \
        --cert=../examples/ca/turn_server_cert.pem --pkey=../examples/ca/turn_server_pkey.pem \
        --log-file=stdout "$@" >> "$SERVER_LOG" 2>&1 &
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

# Waits for the client with pid $1, but not forever: a DTLS client retries while nothing answers.
wait_for_client() {
    local watchdog_pid
    ( sleep 8; kill "$1" 2>/dev/null ) > /dev/null 2>&1 &
    watchdog_pid=$!
    wait "$1" 2>/dev/null
    kill "$watchdog_pid" 2>/dev/null
    wait "$watchdog_pid" 2>/dev/null
}

# "$@" are the s_client options. Echoes the negotiated cipher, or "none".
negotiated() {
    local cipher
    openssl s_client -connect "127.0.0.1:$TLS_PORT" -brief "$@" < /dev/null > "$CLIENT_LOG" 2>&1 &
    wait_for_client $!
    cipher=$(sed -n 's/^Ciphersuite: //p' "$CLIENT_LOG")
    echo "${cipher:-none}"
}

rc=0

# $1 is the expected cipher, the rest are the s_client options.
expect() {
    local want="$1" got
    shift
    got=$(negotiated "$@")
    if [ "$got" = "$want" ]; then
        echo OK
    else
        echo "FAIL: s_client $* negotiated $got instead of $want"
        tail -5 "$CLIENT_LOG"
        rc=1
    fi
}

AES128="ECDHE-RSA-AES128-GCM-SHA256"
AES256="ECDHE-RSA-AES256-GCM-SHA384"
TLS13="TLS_AES_256_GCM_SHA384"

# $1 describes the list, the rest is added to the server command line.
start_accepted() {
    local outcome
    echo "Running turnserver ($1)"
    shift
    start_turnserver "$@"
    outcome=$(wait_for_outcome)
    if [ "$outcome" != "started" ]; then
        echo "FAIL: server did not start ($outcome)"
        tail -20 "$SERVER_LOG"
        rc=1
        return 1
    fi
}

# The default accepts every client used below, so a refusal there comes from the server's list.
if start_accepted "default cipher list" --dtls; then
    expect $AES128 -tls1_2 -cipher $AES128
    expect $AES256 -tls1_2 -cipher $AES256
    expect $AES128 -dtls1_2 -cipher $AES128
    expect $TLS13 -tls1_3 -ciphersuites $TLS13
fi
stop_turnserver

if start_accepted "TLS 1.2 cipher list" --dtls --cipher-list=$AES256; then
    expect none -tls1_2 -cipher $AES128
    expect $AES256 -tls1_2 -cipher $AES256
    expect none -dtls1_2 -cipher $AES128
    expect $AES256 -dtls1_2 -cipher $AES256
    expect $TLS13 -tls1_3 -ciphersuites $TLS13
fi
stop_turnserver

if start_accepted "mixed TLS 1.2 and TLS 1.3 cipher list" --dtls --cipher-list=$TLS13:$AES256; then
    expect none -dtls1_2 -cipher $AES128
    expect $AES256 -dtls1_2 -cipher $AES256
    expect none -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256
    expect $TLS13 -tls1_3 -ciphersuites $TLS13
fi
stop_turnserver

if start_accepted "TLS 1.3 cipher list" --cipher-list=$TLS13; then
    expect none -tls1_2 -cipher $AES128
    expect none -tls1_2 -cipher $AES256
    expect $TLS13 -tls1_3 -ciphersuites $TLS13
fi
stop_turnserver

# $1 describes the list in $2. $3 is the protocol whose listener is started and must refuse the list.
check_rejected() {
    local outcome server_flag client_flag version
    case "$3" in
    TLS) server_flag="" client_flag="-t" version="-tls1_2" ;;
    DTLS) server_flag="--no-tls --dtls" client_flag="" version="-dtls1_2" ;;
    esac

    echo "Running turnserver ($3, $1)"
    start_turnserver $server_flag --cipher-list="$2"
    outcome=$(wait_for_outcome)
    if [ "$outcome" = "exited" ] && grep -q "CONFIG: --cipher-list sets no $3 " "$SERVER_LOG"; then
        echo OK
    else
        echo "FAIL: server did not refuse the cipher list $2 ($outcome)"
        if [ "$outcome" = "started" ]; then
            echo "$3 1.2 client offering only $AES128 negotiated $(negotiated $version -cipher $AES128)"
        fi
        grep "cipher" "$SERVER_LOG"
        rc=1
    fi
    stop_turnserver

    echo "Running turnutils_uclient ($3, $1)"
    "$BINDIR/turnutils_uclient" -S $client_flag -n 1 -m 1 -y -F "$2" -p $TLS_PORT 127.0.0.1 > "$CLIENT_LOG" 2>&1 &
    wait_for_client $!
    if grep -q "could not set the $3 cipher list" "$CLIENT_LOG"; then
        echo OK
    else
        echo "FAIL: turnutils_uclient did not refuse the cipher list $2"
        tail -5 "$CLIENT_LOG"
        rc=1
    fi
}

for protocol in TLS DTLS; do
    check_rejected "quoted cipher list" "'$AES256'" $protocol
    check_rejected "misspelt directive" "$AES256:@SECLVL=3" $protocol
    check_rejected "TLS 1.3 cipher list with a misspelt directive" "$TLS13:@SECLVL=3" $protocol
    check_rejected "unknown cipher" "NO-SUCH-CIPHER" $protocol
done

check_rejected "TLS 1.3 cipher list" "$TLS13" DTLS

exit $rc
