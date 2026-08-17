#!/usr/bin/env bash
# Regression tests for alternate egress, descriptor, runtime-state, and policy hardening.
set -uo pipefail
umask 077

BIN=${BIN:-./target/debug/vpnavitus}
TEST_ID=${BASHPID:-$$}
export SRV_IF=${SRV_IF:-vpa${TEST_ID}}
export WG_PORT=${WG_PORT:-$((30000 + TEST_ID % 10000))}
export HTTP_PORT=${HTTP_PORT:-$((40000 + TEST_ID % 10000))}
export CONF=${CONF:-/tmp/vpnavitus-client-${SRV_IF}.conf}
export FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
PREFIX_CONF="${CONF}.prefix"
INBOUND_CONF="${CONF}.inbound"
UNPROFILED="/tmp/unprofiled-vpnavitus-${TEST_ID}"
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  RT_BASE="$XDG_RUNTIME_DIR"
elif [[ -d "/run/user/$(id -u)" ]]; then
  RT_BASE="/run/user/$(id -u)"
else
  RT_BASE=/tmp
fi
SOCK="$RT_BASE/vpnavitus-hardening-test.sock"
PASS=0; FAIL=0
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
info(){ printf '\033[1m%s\033[0m\n' "$1"; }
jail() { timeout 30 "$BIN" -l error run -c "$CONF" -- "$@"; }

cleanup() {
  "$BIN" down inbound >/dev/null 2>&1
  [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null
  [[ -n "${VICTIM_PID:-}" ]] && kill "$VICTIM_PID" 2>/dev/null
  rm -f "$SOCK" "$PREFIX_CONF" "$INBOUND_CONF" /tmp/inbound.out "$UNPROFILED"
  [[ -n "${EVIL_ROOT:-}" ]] && sudo rm -rf "$EVIL_ROOT"
  bash "$(dirname "$0")/cleanup_peer.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

info "== setup =="
[[ -x "$BIN" ]] || { echo "missing $BIN"; exit 2; }
python3 -c 'import scapy' >/dev/null 2>&1 \
  || { echo "scapy missing: sudo apt install python3-scapy"; exit 2; }
bash "$(dirname "$0")/setup_peer.sh" >/dev/null 2>&1 || { echo "peer setup failed"; exit 2; }
jail true >/dev/null 2>&1 || { echo "jail smoke test failed"; exit 2; }

info "== 1. strict mode denies pathname AF_UNIX sockets =="
if jail python3 -c 'import socket; socket.socket(socket.AF_UNIX)' >/dev/null 2>&1; then
  bad "strict command created an AF_UNIX socket"
else
  ok "strict command cannot create pathname AF_UNIX sockets"
fi

info "== 2. host-socket compatibility requires explicit opt-in =="
rm -f "$SOCK"
python3 - "$SOCK" <<'PY' &
import os, socket, sys
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen(1)
s.settimeout(10)
conn, _ = s.accept()
conn.sendall(b"host-socket-visible")
conn.close(); s.close()
PY
SERVER_PID=$!
for _ in $(seq 1 50); do [[ -S "$SOCK" ]] && break; sleep 0.05; done
compat=$(timeout 30 "$BIN" -l error run -c "$CONF" --share-host-sockets -- \
  python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(s.recv(64).decode())' "$SOCK" 2>/dev/null)
wait "$SERVER_PID" 2>/dev/null; SERVER_PID=
[[ "$compat" == "host-socket-visible" ]] \
  && ok "--share-host-sockets is an explicit, functioning compatibility escape hatch" \
  || bad "compatibility opt-in did not expose the selected host socket"

info "== 3. inherited host-network descriptors are closed =="
BIN_ABS=$(readlink -f "$BIN")
BIN="$BIN_ABS" CONF="$CONF" python3 - <<'PY'
import errno, os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("1.1.1.1", 9))
os.set_inheritable(s.fileno(), True)
fd = s.fileno()
code = f'''import errno, os, sys
try:
    os.fstat({fd})
except OSError as e:
    sys.exit(0 if e.errno == errno.EBADF else 2)
sys.exit(1)
'''
os.execv(os.environ["BIN"], [os.environ["BIN"], "-l", "error", "run", "-c", os.environ["CONF"], "--", "python3", "-c", code])
PY
fdrc=$?
[[ $fdrc -eq 0 ]] && ok "non-CLOEXEC host socket is absent in the jailed command" \
                  || bad "jailed command retained an inherited host socket (rc=$fdrc)"
BIN=${BIN_ABS}

info "== 4. x32 syscall numbering cannot bypass seccomp =="
if [[ "$(uname -m)" == "x86_64" ]]; then
  jail python3 -c 'import ctypes; ctypes.CDLL(None).syscall(0x40000000 | 39)' >/dev/null 2>&1
  x32_rc=$?
  [[ $x32_rc -ne 0 ]] && ok "x32-tagged syscall was terminated by the architecture guard" \
                         || bad "x32-tagged syscall bypassed the native-number policy"
else
  ok "x32 ABI not applicable on $(uname -m)"
fi

info "== 5. interface prefixes do not create routes beyond AllowedIPs =="
cp "$CONF" "$PREFIX_CONF"
sed -i 's|^Address = .*|Address = 10.9.0.2/16|; s|^AllowedIPs = .*|AllowedIPs = 10.9.0.1/32|' "$PREFIX_CONF"
chmod 600 "$PREFIX_CONF"
routes=$(timeout 30 "$BIN" -l error run -c "$PREFIX_CONF" -- ip -4 route show 2>/dev/null)
if grep -q '^10\.9\.0\.1 dev wg0' <<<"$routes" && ! grep -q '10\.9\.0\.0/16' <<<"$routes"; then
  ok "only the explicit AllowedIPs route is installed"
else
  bad "implicit connected route present: $routes"
fi

info "== 6. inbound peer source outside AllowedIPs is dropped =="
cp "$CONF" "$INBOUND_CONF"
sed -i 's|^Address = .*|Address = 10.9.0.2/32, 203.0.0.2/8|' "$INBOUND_CONF"
chmod 600 "$INBOUND_CONF"
"$BIN" up -c "$INBOUND_CONF" --name inbound >/dev/null 2>&1

# Positive delivery control: an allowed peer source must reach the listener.
timeout 6 "$BIN" exec inbound -- python3 -c '
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("0.0.0.0",9998)); s.settimeout(3)
data, peer=s.recvfrom(2048); print(peer[0], data.decode())
' >"$FIXTURE_DIR/inbound-allowed.out" 2>&1 & allowed_listener=$!
sleep 1
sudo python3 - <<'PY'
from scapy.all import IP, UDP, Raw, send, conf
conf.verb=0
send(IP(src="10.9.0.1",dst="10.9.0.2")/UDP(sport=44443,dport=9998)/Raw(b"ALLOWED"))
PY
wait "$allowed_listener"; allowed_rc=$?
if [[ $allowed_rc -eq 0 ]] && grep -q '10.9.0.1 ALLOWED' "$FIXTURE_DIR/inbound-allowed.out"; then
  ok "positive control delivered a packet from an allowed peer source"
else
  bad "allowed-source delivery control failed"
fi

# Negative probe: the same path with a source outside AllowedIPs must time out.
timeout 6 "$BIN" exec inbound -- python3 -c '
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("0.0.0.0",9999)); s.settimeout(3)
s.recvfrom(2048)
' >"$FIXTURE_DIR/inbound-denied.out" 2>&1 & denied_listener=$!
sleep 1
sudo python3 - <<'PY'
from scapy.all import IP, UDP, Raw, send, conf
conf.verb=0
send(IP(src="203.0.113.9",dst="10.9.0.2")/UDP(sport=44444,dport=9999)/Raw(b"SPOOFED"))
PY
wait "$denied_listener"; denied_rc=$?
"$BIN" down inbound >/dev/null 2>&1
[[ $denied_rc -ne 0 ]] && ok "spoofed authenticated source was not delivered" \
                         || bad "peer packet outside AllowedIPs reached the application"

info "== 7. untrusted runtime roots cannot drive signalling =="
sleep 120 & VICTIM_PID=$!
EVIL_ROOT="/tmp/vpnavitus-root-state-$$"
sudo mkdir -p "$EVIL_ROOT/vpnavitus/trap"
start=$(awk '{print $22}' "/proc/$VICTIM_PID/stat")
cat <<EOF | sudo tee "$EVIL_ROOT/vpnavitus/trap/state" >/dev/null
holder_pid=$VICTIM_PID
holder_start_time=$start
daemon_pid=$VICTIM_PID
daemon_start_time=$start
netns_id=1
share_host_sockets=0
endpoint=attacker
EOF
sudo chmod 755 "$EVIL_ROOT" "$EVIL_ROOT/vpnavitus" "$EVIL_ROOT/vpnavitus/trap"
sudo chmod 644 "$EVIL_ROOT/vpnavitus/trap/state"
XDG_RUNTIME_DIR="$EVIL_ROOT" "$BIN" down trap >/dev/null 2>&1; evil_rc=$?
if [[ $evil_rc -ne 0 ]] && kill -0 "$VICTIM_PID" 2>/dev/null; then
  ok "root-owned runtime state was rejected without signalling its PID"
else
  bad "untrusted runtime state affected the victim (rc=$evil_rc)"
fi
kill "$VICTIM_PID" 2>/dev/null; VICTIM_PID=
sudo rm -rf "$EVIL_ROOT"; EVIL_ROOT=

info "== 8. confined mount failure never releases the command =="
if [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null)" == "1" ]]; then
  cp "$BIN" "$UNPROFILED"
  marker=$(timeout 15 "$UNPROFILED" -l error run -c "$CONF" -- echo COMMAND_RAN 2>/dev/null)
  marker_rc=$?
  [[ $marker_rc -ne 0 && "$marker" != *COMMAND_RAN* ]] \
    && ok "mount/userns confinement failed closed before command execution" \
    || bad "command ran despite denied namespace setup"
else
  ok "AppArmor restricted-userns mode unavailable; fail-closed probe skipped"
fi

echo
info "== hardening summary: ${PASS} passed, ${FAIL} failed =="
[[ "$FAIL" -eq 0 ]]
