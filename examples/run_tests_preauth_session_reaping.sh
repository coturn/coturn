#!/bin/sh

# GHSA-2cr7-hh33-v37g and GHSA-g6jp-966g-rpmf: pre-auth replies must not retain sessions.
set -eu
BINDIR="../bin"
if [ ! -f "$BINDIR/turnserver" ]; then
    BINDIR="../build/bin"
fi
python3 scripts/preauth_session_reaping.py "$BINDIR/turnserver"
