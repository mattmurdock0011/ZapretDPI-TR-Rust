#!/bin/sh

export PATH="/bin:/usr/bin:/cygdrive/c/Windows/System32:$PATH"
export BATCH=1
export TEST_DEFAULT=standard
export DOMAINS_DEFAULT="discord.com rutracker.org protonvpn.com"
export IPVS=4
export ENABLE_HTTP=0
export ENABLE_HTTPS_TLS12=1
export ENABLE_HTTPS_TLS13=1
export CURL_MAX_TIME=2
export CURL_MAX_TIME_DOH=2

EXEDIR="$(dirname "$0")"
EXEDIR="$(cd "$EXEDIR"; pwd)"

RC_FILE="$(mktemp "${TMPDIR:-/tmp}/zapret_bc_rc.XXXXXX" 2>/dev/null || echo "/tmp/zapret_bc_rc.$$")"
( "$EXEDIR/blockcheck2.sh" 2>&1; echo $? > "$RC_FILE" ) | tee "$EXEDIR/../blockcheck2.log"
RC="$(cat "$RC_FILE" 2>/dev/null || echo 1)"
rm -f "$RC_FILE"
command -v unix2dos >/dev/null 2>&1 && unix2dos "$EXEDIR/../blockcheck2.log" >/dev/null 2>&1 || true
exit "${RC:-1}"
