#!/bin/bash
# run_macsec_link_test.sh
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# End-to-end MACsec between the wolfIP datapath and the Linux kernel MACsec
# module with a static SAK. wolfIP runs on a TAP device with its SecY
# attached; the kernel puts macsec0 on the host side of the same TAP. Ping
# and a TCP echo have to cross, which only works when both directions are
# protected and validated, since wolfIP drops unprotected frames.
# Requires root (network namespace + kernel macsec). Run on Linux:
#   sudo bash tools/macsec/run_macsec_link_test.sh
# The build/test-macsec-link binary must exist (make build/test-macsec-link).

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO_ROOT/build/test-macsec-link"

NS="mk-link"
SAK="ad7a2bd03eac835a6f620fdcb506b345"
RUN_SECS=15
WOLF_IP="10.10.10.2"
HOST_IP="10.10.10.1"
LOG=$(mktemp)

PASS=0
FAIL=0

log()  { echo "[macsec-link] $*"; }
ok()   { echo "  [OK]   $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }

cleanup() {
    [ -n "${WPID:-}" ] && kill "$WPID" 2>/dev/null
    ip netns del "$NS" 2>/dev/null
    rm -f "$LOG"
}
trap cleanup EXIT INT TERM

if [ "$(id -u)" != "0" ]; then
    echo "must run as root (network namespace + kernel macsec)" >&2
    exit 1
fi
if [ ! -x "$BIN" ]; then
    echo "missing $BIN - run: make build/test-macsec-link" >&2
    exit 1
fi
if ! modprobe macsec 2>/dev/null && ! lsmod | grep -q '^macsec'; then
    echo "kernel macsec module unavailable" >&2
    exit 1
fi

ip netns del "$NS" 2>/dev/null
ip netns add "$NS"
ip -n "$NS" link set lo up

ip netns exec "$NS" "$BIN" "$SAK" "$RUN_SECS" > "$LOG" 2>&1 &
WPID=$!
for _ in $(seq 50); do
    grep -q '^MAC ' "$LOG" && break
    sleep 0.1
done
WMAC=$(awk '/^MAC /{print $2}' "$LOG")
if [ -z "$WMAC" ]; then
    cat "$LOG"
    echo "FAIL: wolfIP did not start" >&2
    exit 1
fi
log "wolfIP MAC $WMAC"

set -e
ip -n "$NS" addr flush dev wtcp0
ip -n "$NS" link add link wtcp0 macsec0 type macsec encrypt on
ip -n "$NS" macsec add macsec0 tx sa 0 pn 1 on key 01 "$SAK"
ip -n "$NS" macsec add macsec0 rx port 1 address "$WMAC"
ip -n "$NS" macsec add macsec0 rx port 1 address "$WMAC" \
    sa 0 pn 1 on key 02 "$SAK"
ip -n "$NS" link set macsec0 up
ip -n "$NS" addr add "$HOST_IP/24" dev macsec0
set +e

if ip netns exec "$NS" ping -c 3 -W 2 "$WOLF_IP" >/dev/null; then
    ok "ping over MACsec"
else
    bad "ping over MACsec"
fi
# 1468-byte IP packets fill the macsec0 MTU and make 1514-byte frames.
if ip netns exec "$NS" ping -c 2 -W 2 -s 1440 "$WOLF_IP" >/dev/null; then
    ok "full-size ping over MACsec"
else
    bad "full-size ping over MACsec"
fi
REPLY=$(ip netns exec "$NS" timeout 5 bash -c \
    "exec 3<>/dev/tcp/$WOLF_IP/8; printf hello-macsec >&3; \
     read -t 3 -N 12 r <&3; echo \"\$r\"")
if [ "$REPLY" = "hello-macsec" ]; then
    ok "TCP echo over MACsec"
else
    bad "TCP echo over MACsec (got '$REPLY')"
fi

wait "$WPID"
RC=$?
WPID=
log "wolfIP $(tail -n 1 "$LOG")"
if [ "$RC" -eq 0 ]; then
    ok "wolfIP protected and validated frames with no ICV failures"
else
    bad "wolfIP SecY counters (exit $RC)"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "PASS: macsec link interop ($PASS checks)"
    exit 0
fi
echo "FAIL: macsec link interop ($FAIL of $((PASS+FAIL)) checks failed)"
exit 1
