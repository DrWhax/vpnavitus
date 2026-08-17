#!/usr/bin/env bash
# Remove only resources bearing this test run's ownership marker.
set +e

SRV_IF=${SRV_IF:?set SRV_IF}
CONF=${CONF:?set CONF}
FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
PIDFILE="$FIXTURE_DIR/http.pid"
SERVER_CONF="/etc/wireguard/${SRV_IF}.conf"
MARKER="vpnavitus-test-fixture: $SRV_IF"

fixture_owned=false
[[ -f "$FIXTURE_DIR/.vpnavitus-test-fixture" ]] \
  && [[ "$(cat "$FIXTURE_DIR/.vpnavitus-test-fixture")" == "$SRV_IF" ]] \
  && fixture_owned=true
server_owned=false
sudo test -f "$SERVER_CONF" \
  && sudo grep -q "^# $MARKER$" "$SERVER_CONF" \
  && server_owned=true
config_owned=false
[[ -f "$CONF" ]] && grep -q "^# $MARKER$" "$CONF" && config_owned=true

if $fixture_owned && [[ -r "$PIDFILE" ]]; then
  pid=$(cat "$PIDFILE")
  if [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/cmdline" ]] \
     && tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q 'python3 -m http.server'; then
    kill "$pid" 2>/dev/null
  fi
fi
if $server_owned; then
  sudo wg-quick down "$SRV_IF" >/dev/null 2>&1
  sudo rm -f "$SERVER_CONF"
fi
$config_owned && rm -f "$CONF"
$fixture_owned && rm -rf "$FIXTURE_DIR"
