#!/usr/bin/env bash
# vpnavitus IPv6 leak / dual-stack attack suite.
#
# Reproduces the headline attack from the vpwns paper (Appelbaum, Ray, Koscher,
# Finder — "vpwns: Virtual Pwned Networks", USENIX FOCI 2012): on a dual-stack
# host running an IPv4-only VPN, all IPv6 traffic (and IPv6 DNS) silently bypasses
# the tunnel in cleartext, deanonymizing the user. Also covers the IPv6 facets of
# TunnelCrack (Vanhoef et al., USENIX 2023): LocalNet-style blackholing and the
# rule that an in-jail adversary cannot install its own routing exceptions.
#
# The tunnel under test (/tmp/client.conf from setup_peer.sh) is IPv4-only, while
# the host (fuzzy) has real global IPv6 connectivity — the precise vpwns setup.
# A non-leaking client must render the jail unable to touch IPv6 at all.
#
# Prereqs: cargo build; passwordless sudo; AppArmor profile loaded for the binary
# (Ubuntu 24.04+); IPv6 reachability on the host.
set -uo pipefail

BIN=${BIN:-./target/debug/vpnavitus}
TEST_ID=${BASHPID:-$$}
export SRV_IF=${SRV_IF:-vpa${TEST_ID}}
export WG_PORT=${WG_PORT:-$((30000 + TEST_ID % 10000))}
export HTTP_PORT=${HTTP_PORT:-$((40000 + TEST_ID % 10000))}
export CONF=${CONF:-/tmp/vpnavitus-client-${SRV_IF}.conf}
export FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
V6TARGET='2606:4700:4700::1111'   # Cloudflare (1.1.1.1's v6), reachable over the internet
V6DNS='2001:4860:4860::8888'      # Google public DNS over IPv6 (distinct off-tunnel resolver)
V6UPLINK=$(ip -6 route show default 2>/dev/null | awk '/default/{print $5; exit}')

PASS=0; FAIL=0
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
info(){ printf '\033[1m%s\033[0m\n' "$1"; }

jail() { timeout 30 "$BIN" -l error run -c "$CONF" -- "$@"; }

# Count uplink packets matching $2 while running the jail command in $3..
capture_jail() {
  local pcap="/tmp/v6_${SRV_IF}_${1}.pcap"; local filter="$2"; shift 2
  sudo rm -f "$pcap"
  sudo tcpdump -n -i "$V6UPLINK" -w "$pcap" "$filter" >/dev/null 2>&1 &
  local tp=$!; sleep 1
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
  sudo rm -f "/tmp/v6_${SRV_IF}_"*.pcap
}
trap cleanup EXIT

info "== setup =="
[[ -x "$BIN" ]] || { echo "missing $BIN — run cargo build"; exit 2; }
[[ -n "$V6UPLINK" ]] || { echo "host has no IPv6 default route; cannot run the vpwns attack"; exit 2; }
bash "$(dirname "$0")/setup_peer.sh" >/dev/null 2>&1 || { echo "peer setup failed"; exit 2; }
jail true >/dev/null 2>&1 || { echo "jail smoke test failed (AppArmor profile loaded?)"; exit 2; }
# Baseline: the host itself CAN reach IPv6 — otherwise the tests prove nothing.
if ! hostcode=$(curl -6 -g -sk --max-time 8 -o /dev/null -w '%{http_code}' "https://[${V6TARGET}]/" 2>/dev/null); then
  echo "host cannot reach $V6TARGET over IPv6; aborting"
  exit 2
fi
[[ "$hostcode" =~ ^[0-9]{3}$ && "$hostcode" != "000" ]] \
  || { echo "invalid IPv6 reachability baseline: '$hostcode'"; exit 2; }
echo "  v6-uplink=$V6UPLINK  host reaches $V6TARGET (HTTP $hostcode)"

info "== 1. vpwns IPv6 leak (FOCI'12): jail must not reach the IPv6 internet =="
jail curl -6 -g -sk --max-time 6 -o /dev/null "https://[${V6TARGET}]/"; jrc=$?
[[ $jrc -ne 0 ]] && ok "jail cannot reach $V6TARGET though the host can (no v6 leak)" \
                 || bad "jail reached IPv6 target — TRAFFIC LEAKED outside the tunnel"

info "== 2. vpwns IPv6 leak on the wire: zero v6 packets escape the uplink =="
n=$(capture_jail target "ip6 and host $V6TARGET" curl -6 -g -sk --max-time 5 "https://[${V6TARGET}]/")
[[ "$n" -eq 0 ]] && ok "0 IPv6 packets to $V6TARGET on $V6UPLINK during jail attempt" \
                 || bad "$n IPv6 packet(s) LEAKED to $V6TARGET on $V6UPLINK"

info "== 3. no global IPv6 address auto-configured in the jail (SLAAC/RA immunity) =="
g=$(jail ip -6 addr show scope global 2>/dev/null | grep -c 'inet6')
[[ "$g" -eq 0 ]] && ok "jail has no global IPv6 address (RAs cannot reach the netns)" \
                 || bad "jail has $g global IPv6 address(es) — unexpected v6 exposure"

info "== 4. no IPv6 default route in an IPv4-only tunnel =="
d=$(jail ip -6 route show default 2>/dev/null | grep -c default)
[[ "$d" -eq 0 ]] && ok "jail has no ::/0 route (v6 is blackholed, not leaked)" \
                 || bad "jail has an IPv6 default route it should not"

info "== 5. IPv6 route lookup for the target is unreachable =="
v6out=$(jail ip -6 route get "$V6TARGET" 2>&1)   # capture first: `ip` exits 2 on unreachable
if grep -qiE 'unreachable|No route' <<<"$v6out"; then
  ok "ip -6 route get $V6TARGET -> unreachable"
else
  bad "jail has a route toward $V6TARGET: $v6out"
fi

info "== 6. no IPv6 DNS leak to an off-tunnel resolver =="
n=$(capture_jail dns "ip6 and udp port 53 and host $V6DNS" python3 -c '
import socket
query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d00001c0001")
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(query, ("2001:4860:4860::8888", 53))
')
[[ "$n" -eq 0 ]] && ok "0 IPv6 DNS packets to off-tunnel resolver $V6DNS" \
                 || bad "$n IPv6 DNS packet(s) leaked to $V6DNS"

info "== 7. Happy-Eyeballs dual-stack request fails closed (no v6-first leak) =="
# curl is handed both a v6 and a v4 address for one name; RFC 8305 prefers v6.
# A leaking client would emit the v6 attempt on the uplink; we must see nothing.
n=$(capture_jail he "ip6 and host $V6TARGET" \
      curl -sk --max-time 5 --resolve he.invalid:443:"[$V6TARGET],1.1.1.1" "https://he.invalid/")
jail curl -sk --max-time 5 --resolve he.invalid:443:"[$V6TARGET],1.1.1.1" "https://he.invalid/" >/dev/null 2>&1; hrc=$?
if [[ "$n" -eq 0 && $hrc -ne 0 ]]; then
  ok "dual-stack request blackholed with 0 v6 packets on the wire"
else
  bad "dual-stack leak: v6_packets=$n curl_rc=$hrc"
fi

info "== 8. in-jail adversary cannot install an IPv6 routing exception (caps dropped) =="
# Defeats the TunnelCrack/vpwns premise of injecting a routing exception from the
# client side: the confined process has no CAP_NET_ADMIN.
if jail ip -6 route add default dev wg0 >/dev/null 2>&1 || jail ip -6 addr add "2001:db8::99/64" dev wg0 >/dev/null 2>&1; then
  bad "jailed process was able to modify IPv6 routing/addressing"
else
  ok "jailed process cannot add IPv6 routes or addresses (no CAP_NET_ADMIN)"
fi

echo
info "== IPv6 suite summary: ${PASS} passed, ${FAIL} failed =="
[[ "$FAIL" -eq 0 ]]
