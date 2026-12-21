#!/bin/sh

# GHSA-2cr7-hh33-v37g: synchronous pre-auth replies must not retain sessions.
set -eu
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi
python3 scripts/preauth_session_reaping.py "$BINDIR/turnserver"
