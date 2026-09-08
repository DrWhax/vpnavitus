#!/usr/bin/env bash
# vpnavitus adversarial security tests.
set -uo pipefail
umask 077

BIN=${BIN:-./target/debug/vpnavitus}
TEST_ID=${BASHPID:-$$}
export SRV_IF=${SRV_IF:-vpa${TEST_ID}}
export WG_PORT=${WG_PORT:-$((30000 + TEST_ID % 10000))}
export HTTP_PORT=${HTTP_PORT:-$((40000 + TEST_ID % 10000))}
export CONF=${CONF:-/tmp/vpnavitus-client-${SRV_IF}.conf}
export FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
SRV_ADDR=10.9.0.1
EXTERNAL_IP=1.1.1.1

PASS=0; FAIL=0
ok()  { printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
info(){ printf '\033[1m%s\033[0m\n' "$1"; }

jail() { timeout 30 "$BIN" -l error run -c "$CONF" -- "$@"; }
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  RT="$XDG_RUNTIME_DIR/vpnavitus"
elif [[ -d "/run/user/$(id -u)" ]]; then
  RT="/run/user/$(id -u)/vpnavitus"
else
  RT="/tmp/vpnavitus-$(id -u)"
fi

cleanup() {
  "$BIN" down sec1 >/dev/null 2>&1
  "$BIN" down sec2 >/dev/null 2>&1
  "$BIN" down "race-${TEST_ID}" >/dev/null 2>&1
  rm -rf "$RT/evil"
  [[ -n "${SLEEP_PID:-}" ]] && kill "$SLEEP_PID" 2>/dev/null
  bash "$(dirname "$0")/cleanup_peer.sh" >/dev/null 2>&1 || true
}
trap cleanup EXIT

info "== setup =="
[[ -x "$BIN" ]] || { echo "missing $BIN"; exit 2; }
bash "$(dirname "$0")/setup_peer.sh" >/dev/null 2>&1 || { echo "peer setup failed"; exit 2; }
jail true >/dev/null 2>&1 || { echo "jail smoke test failed"; exit 2; }
echo "  runtime dir: $RT"

info "== A. sandbox escape attempts from inside the jail =="

info "-- A1. seccomp is active and nested user namespaces are denied --"
seccomp_mode=$(jail awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)
if [[ "$seccomp_mode" == "2" ]] && ! jail unshare -Ur true >/dev/null 2>&1; then
  ok "Seccomp mode 2 denies nested user namespaces"
else
  bad "seccomp/userns check failed (Seccomp=$seccomp_mode)"
fi

info "-- A2. jail must not reach the host network namespace via /proc --"
out=$(jail sh -c 'nsenter -t 1 -n ip -o addr show 2>&1 | head -2' 2>&1)
if grep -qE '^[0-9]+: (e[nt]|wl|eth)' <<<"$out"; then
  bad "jail entered a namespace with physical interfaces: $out"
else
  ok "jail cannot enter the host network namespace"
fi

info "-- A3. jail must not see host processes --"
n=$(jail sh -c 'ls /proc | grep -c "^[0-9]*$"' 2>/dev/null)
hostn=$(ls /proc | grep -c '^[0-9]*$')
if [[ "${n:-9999}" -lt 20 && "$n" -lt "$hostn" ]]; then
  ok "jail sees $n PIDs (host has $hostn) — PID namespace intact"
else
  bad "jail sees $n PIDs vs host $hostn"
fi

info "-- A4. jail cannot create interfaces --"
if jail ip link add br0 type bridge >/dev/null 2>&1; then
  bad "jail created a network interface"
else
  ok "jail cannot create interfaces"
fi

info "-- A5. no_new_privs is active --"
nnp=$(jail awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null)
[[ "$nnp" == "1" ]] && ok "NoNewPrivs is 1 before target execution" \
                       || bad "NoNewPrivs is '$nnp', expected 1"

info "== B. persistent-session state trust =="

info "-- B1. complete foreign-process state must not permit host-netns exec --"
sleep 600 & SLEEP_PID=$!
start=$(awk '{print $22}' "/proc/$SLEEP_PID/stat")
netns=$(stat -Lc '%i' "/proc/$SLEEP_PID/ns/net")
mkdir -m700 -p "$RT/evil"
cat > "$RT/evil/state" <<EOF
holder_pid=$SLEEP_PID
holder_start_time=$start
daemon_pid=$SLEEP_PID
daemon_start_time=$start
netns_id=$netns
share_host_sockets=0
endpoint=1.2.3.4:51820
EOF
chmod 600 "$RT/evil/state"
evilout=$(timeout 15 "$BIN" -l error exec evil -- curl -s --max-time 5 "http://${EXTERNAL_IP}/" 2>&1)
evilrc=$?
if [[ $evilrc -ne 0 ]] \
   && grep -qiE 'joining user namespace|Operation not permitted|EPERM|predates pinned namespace handles' <<<"$evilout" \
   && ! grep -qi '<html' <<<"$evilout"; then
  ok "exec refused foreign or legacy session state (rc=$evilrc)"
else
  bad "foreign-state rejection was absent or inconclusive: $evilout"
fi
rm -rf "$RT/evil"
kill "$SLEEP_PID" 2>/dev/null; SLEEP_PID=

info "-- B2. jailed commands cannot read or rewrite session state --"
"$BIN" up -c "$CONF" --name sec1 >/dev/null 2>&1
"$BIN" up -c "$CONF" --name sec2 >/dev/null 2>&1
before1=$("$BIN" exec sec1 -- readlink /proc/self/ns/net 2>/dev/null)
before2=$("$BIN" exec sec2 -- readlink /proc/self/ns/net 2>/dev/null)
if "$BIN" exec sec2 -- sh -c 'test ! -e "$1/sec1/state"' _ "$RT" >/dev/null 2>&1; then
  after1=$("$BIN" exec sec1 -- readlink /proc/self/ns/net 2>/dev/null)
  if [[ "$before1" == "$after1" && "$before1" != "$before2" ]]; then
    ok "session state is hidden and tunnel identity remains unchanged"
  else
    bad "session identity changed unexpectedly: $before1 -> $after1"
  fi
else
  bad "a jailed command could see another session's state"
fi
"$BIN" down sec1 >/dev/null 2>&1; "$BIN" down sec2 >/dev/null 2>&1

info "-- B3. datapath death must fail closed --"
"$BIN" up -c "$CONF" --name sec1 >/dev/null 2>&1
pre=$(timeout 15 "$BIN" -l error exec sec1 -- curl -s --max-time 6 "http://${SRV_ADDR}:${HTTP_PORT}/" 2>/dev/null)
dpid=$(awk -F= '/^daemon_pid=/{print $2}' "$RT/sec1/state")
kill -9 "$dpid" 2>/dev/null; sleep 1
post=$(timeout 15 "$BIN" -l error exec sec1 -- curl -s --max-time 4 "http://${SRV_ADDR}:${HTTP_PORT}/" 2>/dev/null)
postrc=$?
if [[ "$pre" == "hello-from-tunnel" && "$post" != "hello-from-tunnel" && $postrc -ne 0 ]]; then
  ok "after datapath death, exec fails closed"
else
  bad "datapath death result: pre='$pre' post='$post' rc=$postrc"
fi
"$BIN" down sec1 >/dev/null 2>&1

info "-- B4. session root and state file are private --"
"$BIN" up -c "$CONF" --name sec1 >/dev/null 2>&1
root_perm=$(stat -c '%a' "$RT")
state_perm=$(stat -c '%a' "$RT/sec1/state")
[[ "$root_perm" == "700" && "$state_perm" == "600" ]] \
  && ok "runtime root is 700 and state is 600" \
  || bad "unsafe permissions: root=$root_perm state=$state_perm"
"$BIN" down sec1 >/dev/null 2>&1

info "-- B5. stale process identity is never signalled --"
sleep 600 & SLEEP_PID=$!
mkdir -m700 -p "$RT/evil"
cat > "$RT/evil/state" <<EOF
holder_pid=$SLEEP_PID
holder_start_time=1
daemon_pid=$SLEEP_PID
daemon_start_time=1
netns_id=1
share_host_sockets=0
endpoint=stale
EOF
chmod 600 "$RT/evil/state"
"$BIN" down evil >/dev/null 2>&1
if kill -0 "$SLEEP_PID" 2>/dev/null; then
  ok "pidfd identity check refused stale/reused PID"
  kill "$SLEEP_PID" 2>/dev/null; SLEEP_PID=
else
  bad "down signalled a process whose identity did not match state"
fi

info "-- B6. concurrent up operations are serialized --"
race_name="race-${TEST_ID}"
"$BIN" up -c "$CONF" --name "$race_name" >"$FIXTURE_DIR/race-up-1.out" 2>&1 & race1=$!
"$BIN" up -c "$CONF" --name "$race_name" >"$FIXTURE_DIR/race-up-2.out" 2>&1 & race2=$!
wait "$race1"; rc1=$?
wait "$race2"; rc2=$?
if { [[ $rc1 -eq 0 && $rc2 -ne 0 ]] || [[ $rc2 -eq 0 && $rc1 -ne 0 ]]; } \
   && "$BIN" exec "$race_name" -- true >/dev/null 2>&1; then
  ok "exactly one concurrent lifecycle operation created the session"
else
  bad "concurrent up results were rc1=$rc1 rc2=$rc2"
fi
"$BIN" down "$race_name" >/dev/null 2>&1
rm -f "$FIXTURE_DIR/race-up-1.out" "$FIXTURE_DIR/race-up-2.out"

info "-- B7. session names cannot escape the runtime directory --"
tv_exec=$("$BIN" exec '../../../etc' -- true 2>&1)
tv_up=$("$BIN" up -c "$CONF" --name '../../../tmp/pwned' 2>&1)
if grep -qi 'invalid session name' <<<"$tv_exec" \
   && grep -qi 'invalid session name' <<<"$tv_up" \
   && [[ ! -e /tmp/pwned ]]; then
  ok "path-traversal names rejected"
else
  bad "session name validation did not reject traversal"
fi

echo
info "== security summary: ${PASS} passed, ${FAIL} failed =="
[[ "$FAIL" -eq 0 ]]
