#!/usr/bin/env bash
# vpnavitus leak-test suite.
#
# Runs a series of fail-closed assertions against a local kernel-WireGuard peer
# (brought up by setup_peer.sh). Self-contained: no external network required.
#
# Prerequisites:
#   * cargo build (debug binary at ./target/debug/vpnavitus)
#   * passwordless sudo (for wg-quick + tcpdump)
#   * On Ubuntu 24.04+: the AppArmor profile attached to the binary path must be
#     loaded (see packaging/apparmor/vpnavitus), otherwise the userns is confined.
#
# Usage:  bash test/leak_test.sh
# Exit code is non-zero if any assertion fails.
set -uo pipefail

BIN=${BIN:-./target/debug/vpnavitus}
TEST_ID=${BASHPID:-$$}
export SRV_IF=${SRV_IF:-vpa${TEST_ID}}
export WG_PORT=${WG_PORT:-$((30000 + TEST_ID % 10000))}
export HTTP_PORT=${HTTP_PORT:-$((40000 + TEST_ID % 10000))}
export CONF=${CONF:-/tmp/vpnavitus-client-${SRV_IF}.conf}
export FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
SRV_ADDR=10.9.0.1
EXTERNAL_IP=1.1.1.1            # reachable from the host, NOT within AllowedIPs
EXTERNAL_DNS=9.9.9.9           # off-tunnel resolver used for the DNS-leak probe
UPLINK=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')

PASS=0; FAIL=0
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
info(){ printf '\033[1m%s\033[0m\n' "$1"; }

# Run a command inside the jail; stdout is the command's stdout.
jail() { timeout 30 "$BIN" -l error run -c "$CONF" -- "$@"; }

# Capture packets matching $2 on the uplink for the duration of running $3.. in
# the jail, echo the packet count seen. $1 is a human label for the pcap file.
capture_jail() {
  local pcap="/tmp/leak_${SRV_IF}_${1}.pcap"; local filter="$2"; shift 2
  sudo rm -f "$pcap"
  sudo tcpdump -n -i "$UPLINK" -w "$pcap" "$filter" >/dev/null 2>&1 &
  local tp=$!
  sleep 1
  if ! sudo kill -0 "$tp" >/dev/null 2>&1; then
    wait "$tp" 2>/dev/null
    echo -1
    return
  fi
  jail "$@" >/dev/null 2>&1 || true
  sleep 1
  sudo kill "$tp" >/dev/null 2>&1 || true
  wait "$tp" 2>/dev/null || true
  local packets
  if ! packets=$(sudo tcpdump -n -r "$pcap" 2>/dev/null); then
    echo -1
    return
  fi
  printf '%s' "$packets" | awk 'NF { count++ } END { print count + 0 }'
}

cleanup() {
  bash "$(dirname "$0")/cleanup_peer.sh" >/dev/null 2>&1 || true
  sudo rm -f "/tmp/leak_${SRV_IF}_"*.pcap
}
trap cleanup EXIT

info "== setup =="
if [[ ! -x "$BIN" ]]; then echo "missing $BIN — run cargo build"; exit 2; fi
if [[ -z "$UPLINK" ]]; then echo "could not determine uplink interface"; exit 2; fi
bash "$(dirname "$0")/setup_peer.sh" >/dev/null 2>&1 || { echo "peer setup failed"; exit 2; }
echo "  uplink=$UPLINK  binary=$BIN"

# Smoke test: confirm the binary can enter the namespace at all.
if ! jail true >/dev/null 2>&1; then
  echo "ERROR: '$BIN -- true' failed. On Ubuntu 24.04+ load the AppArmor profile"
  echo "       for this binary path (packaging/apparmor/vpnavitus)."
  exit 2
fi

info "== 1. namespace isolation =="
ifaces=$(jail ip -o link show | awk -F': ' '{print $2}' | sed 's/@.*//' | sort | paste -sd, -)
[[ "$ifaces" == "lo,wg0" ]] && ok "jail exposes only lo + wg0 (got: $ifaces)" \
                            || bad "unexpected interfaces: $ifaces"

info "== 2. routing only via wg0 =="
otherdev=$(jail ip route show | grep -oE 'dev [^ ]+' | awk '{print $2}' | grep -vx wg0 | sort -u | paste -sd, -)
[[ -z "$otherdev" ]] && ok "all routes egress via wg0" \
                     || bad "routes via non-tunnel device(s): $otherdev"

info "== 3. connectivity through the tunnel =="
body=$(jail curl -s --max-time 8 "http://${SRV_ADDR}:${HTTP_PORT}/")
[[ "$body" == "hello-from-tunnel" ]] && ok "TCP reaches peer over the tunnel" \
                                     || bad "unexpected tunnel response: '$body'"

info "== 4. DNS is pinned to the tunnel resolver =="
resolv=$(jail cat /etc/resolv.conf 2>/dev/null)
if grep -q "$SRV_ADDR" <<<"$resolv" && ! grep -qE '127\.0\.0\.53|8\.8\.8\.8|/run/systemd' <<<"$resolv"; then
  ok "resolv.conf pinned to $SRV_ADDR (no host resolver)"
else
  bad "resolv.conf not pinned to tunnel DNS: $(tr '\n' ' ' <<<"$resolv")"
fi

info "== 5. fail-closed: non-AllowedIPs destination is blackholed =="
jail curl -s --max-time 5 "http://${EXTERNAL_IP}/" >/dev/null 2>&1; jrc=$?
curl -s --max-time 5 -o /dev/null "http://${EXTERNAL_IP}/"; hrc=$?
if [[ $jrc -ne 0 && $hrc -eq 0 ]]; then
  ok "jail cannot reach $EXTERNAL_IP though the host can (no leak, no fallback)"
else
  bad "blackhole check: jail_rc=$jrc host_rc=$hrc (expected jail!=0, host==0)"
fi

info "== 6. no plaintext egress leak on the uplink =="
n=$(capture_jail ext "host $EXTERNAL_IP" curl -s --max-time 4 "http://${EXTERNAL_IP}/")
[[ "$n" -eq 0 ]] && ok "0 packets to $EXTERNAL_IP on $UPLINK during blackholed attempt" \
                 || bad "$n packet(s) leaked to $EXTERNAL_IP on $UPLINK"

info "== 7. no DNS leak to an off-tunnel resolver =="
# Send a syntactically valid DNS query directly to the captured resolver. This
# avoids the old false assurance where getent used another resolver and the
# direct probe was HTTP rather than DNS.
n=$(capture_jail dns "udp port 53 and host $EXTERNAL_DNS" python3 -c '
import socket
query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(query, ("9.9.9.9", 53))
')
[[ "$n" -eq 0 ]] && ok "0 DNS packets to off-tunnel resolver $EXTERNAL_DNS on $UPLINK" \
                 || bad "$n DNS packet(s) leaked to $EXTERNAL_DNS on $UPLINK"

info "== 8. kill-switch: command must not run when the tunnel is down =="
sudo wg-quick down "$SRV_IF" >/dev/null 2>&1
out=$(timeout 25 "$BIN" -l error run -c "$CONF" -- echo VPNAVITUS_LEAKED 2>/dev/null); krc=$?
sudo wg-quick up "$SRV_IF" >/dev/null 2>&1
if [[ "$out" != *VPNAVITUS_LEAKED* && $krc -ne 0 ]]; then
  ok "command never executed while tunnel was down (exit=$krc)"
else
  bad "kill-switch breach: out='$out' exit=$krc"
fi

info "== 9. TunnelCrack LocalNet (CVE-2023-36672): no local-network exception =="
# The attack advertises a public subnet as "local" so the client routes it outside
# the tunnel. vpnavitus has no physical interface and installs no local-subnet
# route, so there is nothing to abuse. Re-confirm no non-tunnel route exists and
# that the jailed process cannot create one.
localdev=$(jail ip route show | grep -oE 'dev [^ ]+' | awk '{print $2}' | grep -vx wg0 | paste -sd, -)
if [[ -z "$localdev" ]] && ! jail ip route add 203.0.113.0/24 dev wg0 >/dev/null 2>&1; then
  ok "no local-network routing exception, and the jail cannot add one"
else
  bad "local-network exception present ($localdev) or route injection succeeded"
fi

info "== 10. TunnelCrack ServerIP (CVE-2023-36673): no cleartext path to the VPN server IP =="
# The attack makes the VPN server IP equal a target, abusing the server-IP routing
# exception to leak in cleartext. vpnavitus originates encrypted UDP from the parent
# in the host netns; the jail holds no server-IP exception at all.
ep_ip=$(awk -F'[ :=]+' '/Endpoint/{print $2}' "$CONF")
epout=$(jail ip route get "$ep_ip" 2>&1)   # capture first: `ip` exits 2 on unreachable
if [[ "$ep_ip" == "127.0.0.1" ]]; then
  ok "endpoint is loopback; server-IP exception not applicable"
elif [[ -n "$ep_ip" ]] && grep -qiE 'unreachable|No route' <<<"$epout"; then
  ok "jail has no route to the VPN endpoint $ep_ip (no server-IP exception)"
else
  bad "jail has a routable path to the endpoint $ep_ip outside the tunnel: $epout"
fi

info "== 11. client-side route injection is blocked (caps dropped) =="
if jail ip route add default via 10.9.0.99 >/dev/null 2>&1 \
   || jail ip link add evil0 type dummy >/dev/null 2>&1; then
  bad "jailed process modified routing/interfaces — routing-table attacks possible"
else
  ok "jailed process cannot alter routes or add interfaces (no CAP_NET_ADMIN)"
fi

echo
info "== summary: ${PASS} passed, ${FAIL} failed =="
[[ "$FAIL" -eq 0 ]]
