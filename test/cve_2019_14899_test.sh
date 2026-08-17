#!/usr/bin/env bash
# CVE-2019-14899 probe — "Blind In/On-Path Attacks and Applications to VPNs"
# (Tolley, Kujath, Jahanian, Crandall).
#
# The attack chain starts by inferring the victim's *virtual* (tunnel) IP: an
# adjacent attacker sends a TCP packet addressed to a candidate tunnel IP over the
# victim's *physical* link. On a conventional VPN client the tunnel IP is a local
# address in the same network namespace as the physical NIC, so the host's stack
# accepts the packet and answers (RST, then challenge-ACKs), leaking the virtual
# IP, then live connections, then sequence numbers for injection.
#
# vpnavitus should be structurally immune: the application's stack lives in a
# separate network namespace, so the tunnel IP is not a local address anywhere the
# physical NIC can deliver to.
#
# A silent target proves nothing unless the probe demonstrably works, so every
# negative result here is paired with a POSITIVE CONTROL that reproduces the
# vulnerable configuration and must elicit a reply.
#
# Topology: an "attacker" netns on a veth models the victim's LAN segment.
#
#   [cve-atk netns] 192.0.2.2 ==veth== 192.0.2.1 [host netns: physical side]
#
# Usage: bash test/cve_2019_14899_test.sh
set -uo pipefail

BIN=${BIN:-./target/debug/vpnavitus}
TEST_ID=${BASHPID:-$$}
export SRV_IF=${SRV_IF:-vpa${TEST_ID}}
export WG_PORT=${WG_PORT:-$((30000 + TEST_ID % 10000))}
export HTTP_PORT=${HTTP_PORT:-$((40000 + TEST_ID % 10000))}
export CONF=${CONF:-/tmp/vpnavitus-client-${SRV_IF}.conf}
export FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
ALT_CONF="${CONF}.cve"
ATK_NS="cve-atk-${TEST_ID}"
ATK_IF="vca${TEST_ID}"          # veth end inside the attacker netns
HOST_IF="vch${TEST_ID}"         # veth end in the host netns ("physical" link)
CONTROL_IF="vcc${TEST_ID}"
SESSION="cve${TEST_ID}"
PCAP="/tmp/cve-arrive-${TEST_ID}.pcap"
CONTROL_IP=10.77.0.2     # models a conventional VPN client's tun IP (host-local)
JAIL_IP=10.55.0.2        # vpnavitus jail's tunnel IP (inside the netns)
PROBE="$(dirname "$0")/cve_probe.py"

PASS=0; FAIL=0
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
info(){ printf '\033[1m%s\033[0m\n' "$1"; }

cleanup_topology() {
  "$BIN" down "$SESSION" >/dev/null 2>&1
  sudo ip netns del "$ATK_NS" 2>/dev/null
  sudo ip link del "$HOST_IF" 2>/dev/null
  sudo ip link del "$CONTROL_IF" 2>/dev/null
  sudo rm -f "$PCAP"
  rm -f "$ALT_CONF"
}
cleanup() {
  cleanup_topology
  bash "$(dirname "$0")/cleanup_peer.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Run the probe from the attacker netns; echoes the response count.
probe() {
  local target="$1" mode="$2" sport="${3:-443}" dport="${4:-54321}"
  sudo ip netns exec "$ATK_NS" python3 "$PROBE" "$ATK_IF" "$target" "$mode" "$sport" "$dport" \
    2>/dev/null | awk -F= '/^RESPONSES=/{print $2}'
}

info "== setup =="
[[ -x "$BIN" ]] || { echo "missing $BIN"; exit 2; }
python3 -c 'import scapy' 2>/dev/null || { echo "scapy missing: sudo apt install python3-scapy"; exit 2; }
bash "$(dirname "$0")/setup_peer.sh" >/dev/null 2>&1 || { echo "peer setup failed"; exit 2; }

# Attacker netns on a veth: models the victim's local network segment.
cleanup_topology 2>/dev/null
sudo ip netns add "$ATK_NS"
sudo ip link add "$HOST_IF" type veth peer name "$ATK_IF"
sudo ip link set "$ATK_IF" netns "$ATK_NS"
sudo ip addr add 192.0.2.1/24 dev "$HOST_IF"
sudo ip link set "$HOST_IF" up
sudo ip netns exec "$ATK_NS" ip addr add 192.0.2.2/24 dev "$ATK_IF"
sudo ip netns exec "$ATK_NS" ip link set "$ATK_IF" up
sudo ip netns exec "$ATK_NS" ip link set lo up
# Everything the attacker sends leaves via the victim's link.
sudo ip netns exec "$ATK_NS" ip route add default via 192.0.2.1
echo "  attacker 192.0.2.2 on $ATK_IF -> victim 192.0.2.1 on $HOST_IF"

# ---------------------------------------------------------------------------
info "== 0. POSITIVE CONTROL: reproduce the vulnerable configuration =="
# ---------------------------------------------------------------------------
# A conventional VPN client keeps its tunnel IP in the same netns as the physical
# NIC. A dummy interface holding CONTROL_IP models exactly that.
if ip route get "$CONTROL_IP" 2>/dev/null | grep -q '^local'; then
  echo "control address $CONTROL_IP was already local; refusing to alter it" >&2
  exit 2
fi
sudo ip link add "$CONTROL_IF" type dummy
sudo ip addr add "${CONTROL_IP}/32" dev "$CONTROL_IF"
sudo ip link set "$CONTROL_IF" up

ctl_local=$(ip route get "$CONTROL_IP" 2>&1)
if grep -q '^local' <<<"$ctl_local"; then
  ok "control: $CONTROL_IP is a local address beside the physical NIC (CVE precondition)"
else
  bad "control setup wrong: $ctl_local"
fi

n=$(probe "$CONTROL_IP" synack)
if [[ "${n:-0}" -gt 0 ]]; then
  ok "control: probe elicited $n cleartext repl(ies) — the probe works and the pattern is vulnerable"
else
  bad "control elicited no reply — probe is broken, negative results below would be meaningless"
  echo "  (aborting: cannot draw conclusions from a non-functional probe)"
  exit 1
fi

# ---------------------------------------------------------------------------
info "== 1. vpnavitus: tunnel IP must not be reachable from the physical side =="
# ---------------------------------------------------------------------------
# Give the jail a tunnel IP the host has no route to, so this measures the CVE's
# bypass (local delivery on the physical side) and not ordinary forwarding into
# the tunnel, which any VPN server legitimately does.
sed "s|^Address = .*|Address = ${JAIL_IP}/32|" "$CONF" > "$ALT_CONF"
"$BIN" up -c "$ALT_CONF" --name "$SESSION" >/dev/null 2>&1 || { echo "could not start session"; exit 2; }

jail_addr=$("$BIN" exec "$SESSION" -- ip -4 -o addr show dev wg0 2>/dev/null | grep -c "$JAIL_IP")
[[ "$jail_addr" -ge 1 ]] && ok "jail holds $JAIL_IP on wg0" || bad "jail does not hold $JAIL_IP"

info "-- 1a. the tunnel IP is not a local address in the host namespace --"
hostlocal=$(ip route get "$JAIL_IP" 2>&1)
if grep -q '^local' <<<"$hostlocal"; then
  bad "host treats $JAIL_IP as local — CVE precondition present: $hostlocal"
else
  ok "host does not treat $JAIL_IP as local (${hostlocal%% *}...)"
fi

info "-- 1b. the probe packets really do reach the victim's physical link --"
# Distinguishes "delivered and ignored" (the property we claim) from "never sent"
# (which would make the silence below meaningless).
sudo rm -f "$PCAP"
sudo tcpdump -n -i "$HOST_IF" -w "$PCAP" "host $JAIL_IP" >/dev/null 2>&1 &
tp=$!
sleep 1
probe "$JAIL_IP" synack >/dev/null
sleep 1
sudo kill "$tp" >/dev/null 2>&1; wait "$tp" 2>/dev/null
arrived=$(sudo tcpdump -n -r "$PCAP" 2>/dev/null | wc -l | tr -d ' ')
if [[ "${arrived:-0}" -gt 0 ]]; then
  ok "$arrived probe packet(s) for $JAIL_IP arrived on the victim's link"
else
  bad "no probe packets reached the victim's link — the silence below proves nothing"
fi

info "-- 1c. step 1: virtual-IP inference must draw no reply --"
n=$(probe "$JAIL_IP" synack)
if [[ "${n:-0}" -eq 0 ]]; then
  ok "0 replies to the tunnel IP over the physical link (virtual IP not inferable)"
else
  bad "$n cleartext repl(ies) leaked from the tunnel IP — CVE step 1 succeeds"
fi

# Connection and sequence inference are later stages of the same attack chain.
# Do not claim a challenge-ACK test without first proving a live connection and
# its exact 4-tuple; blocking virtual-IP discovery at step 1 is the structural
# property this suite validates.

info "-- 1d. the probe still works at the end of the run (control re-check) --"
n=$(probe "$CONTROL_IP" synack)
[[ "${n:-0}" -gt 0 ]] && ok "control still answers ($n) — silence above was the target, not the probe" \
                      || bad "control stopped answering; results above are inconclusive"

echo
info "== CVE-2019-14899 summary: ${PASS} passed, ${FAIL} failed =="
[[ "$FAIL" -eq 0 ]]
