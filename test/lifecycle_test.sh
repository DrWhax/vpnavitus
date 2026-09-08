#!/usr/bin/env bash
# Benign lifecycle regressions against an already configured, controlled peer.
# This script does not create interfaces, change host policy, or contact public
# endpoints. Supply CONF, PEER_URL_V4 and PEER_URL_V6 from an isolated fixture.
set -euo pipefail
umask 077

BIN=$(readlink -f "${BIN:-./target/debug/vpnavitus}")
CONF=$(readlink -f "${CONF:?set CONF to the controlled peer configuration}")
: "${PEER_URL_V4:?set PEER_URL_V4}"
: "${PEER_URL_V6:?set PEER_URL_V6}"
[[ -x "$BIN" && -f "$CONF" ]] || { echo "missing binary/config" >&2; exit 2; }
[[ $(id -u) -ne 0 ]] || { echo "run lifecycle checks as an unprivileged user" >&2; exit 2; }

WORK=$(mktemp -d "$PWD/.lifecycle-XXXXXXXX")
export XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -m700 "$XDG_RUNTIME_DIR" "$WORK/cwd"
NAME="lifecycle-$$"
COMPAT="compat-$$"
cleanup() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    if [[ -f "$WORK/active.out" ]]; then
      printf 'Active-client log:\n' >&2
      tail -n 30 "$WORK/active.out" >&2
    fi
    for name in "$NAME" "$COMPAT"; do
      if [[ -f "$XDG_RUNTIME_DIR/vpnavitus/$name/log" ]]; then
        printf 'Failed session log (%s):\n' "$name" >&2
        tail -n 30 "$XDG_RUNTIME_DIR/vpnavitus/$name/log" >&2
      fi
    done
  fi
  if [[ -n "${ACTIVE:-}" ]]; then
    kill "$ACTIVE" 2>/dev/null || true
    wait "$ACTIVE" 2>/dev/null || true
  fi
  local cleanup_failed=0
  for name in "$NAME" "$COMPAT"; do
    if [[ -f "$XDG_RUNTIME_DIR/vpnavitus/$name/state" ]]; then
      if ! timeout 20 "$BIN" down "$name"; then
        cleanup_failed=1
      fi
    fi
  done
  if [[ $cleanup_failed -ne 0 ]]; then
    echo "Cleanup failed; preserving session state at $WORK" >&2
    trap - EXIT
    exit 1
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT
PASS=0
ok() { printf 'PASS %s\n' "$1"; PASS=$((PASS+1)); }

out=$(cd "$WORK/cwd"; timeout 30 "$BIN" run -c "$CONF" -- pwd)
[[ "$out" == "$WORK/cwd" ]]
ok "run preserves an unchanged, unmasked cwd"

# Only the rejection result is inspected; no hidden state is read or modified.
set +e
(cd "$XDG_RUNTIME_DIR/vpnavitus"; timeout 20 "$BIN" run -c "$CONF" -- true) >"$WORK/rejected.out" 2>&1
rc=$?
set -e
[[ $rc -ne 0 && $rc -ne 124 && $rc -ne 137 ]]
grep -q 'working directory' "$WORK/rejected.out"
ok "run rejects a masked cwd and returns without hanging"

# Hold intentionally keeps no caller cwd reference, including when up was
# invoked from a directory that is covered by the runtime mask.
(cd "$XDG_RUNTIME_DIR/vpnavitus"; timeout 30 "$BIN" up -c "$CONF" --name "$NAME")
[[ $(timeout 20 "$BIN" exec "$NAME" -- pwd) == / ]]
ok "rootless exec joins a nondumpable holder with a safe cwd"

check_holder() {
  local name=$1 status
  status=$(timeout 20 "$BIN" exec "$name" -- awk '
    /^NoNewPrivs:/ { nnp=$2 }
    /^Seccomp:/ { seccomp=$2 }
    /^CapPrm:/ { permitted=$2 }
    /^CapEff:/ { effective=$2 }
    END { print nnp, seccomp, permitted, effective }
  ' /proc/1/status)
  [[ "$status" == '1 2 0000000000000000 0000000000000000' ]]
  # Inspect only access denial, not holder memory or hidden state contents.
  timeout 20 "$BIN" exec "$name" -- python3 -c '
import os, sys
try:
    os.readlink("/proc/1/ns/user")
except PermissionError:
    sys.exit(0)
sys.exit("holder namespace metadata is accessible to a jailed peer")
'
}
check_holder "$NAME"
ok "persistent holder has no_new_privs, seccomp, and empty capabilities"

for url in "$PEER_URL_V4" "$PEER_URL_V6"; do
  out=$(timeout 20 "$BIN" exec "$NAME" -- curl --noproxy '*' -fsS --max-time 5 "$url")
  [[ "$out" == hello-from-tunnel ]]
  ok "controlled peer connectivity: $url"
done

# Creating a local socketpair contacts no host broker or remote endpoint.
set +e
timeout 20 "$BIN" exec "$NAME" -- python3 -c '
import errno, socket, sys
try:
    socket.socketpair()
except OSError as error:
    sys.exit(0 if error.errno == errno.EACCES else 2)
sys.exit(1)
'
rc=$?
set -e
[[ $rc -eq 0 ]]
ok "strict exec retains local socket-family restrictions"

timeout 20 "$BIN" exec "$NAME" -- python3 -c '
import errno, os, sys
for entry in os.listdir("/proc/self/fd"):
    if int(entry) <= 2:
        continue
    try:
        os.fstat(int(entry))
    except OSError as error:
        if error.errno == errno.EBADF:
            continue
        raise
    sys.exit("unexpected inherited descriptor")
'
ok "daemon-pinned namespace descriptors do not reach the command"

strict_ns=$(timeout 20 "$BIN" exec "$NAME" -- readlink /proc/self/ns/net)
# This fixture has one WireGuard peer key. Finish strict-session traffic before
# another tunnel uses that key; concurrent reuse would cause peer roaming.

# A normal, already-running client must lose connectivity when its own test
# datapath stops. The peer stays alive in the disconnected outer namespace.
timeout 25 "$BIN" exec "$NAME" -- python3 - "$WORK" "$PEER_URL_V4" "$PEER_URL_V6" <<'PY' >"$WORK/active.out" 2>&1 &
import errno, pathlib, sys, time, urllib.error, urllib.request
work = pathlib.Path(sys.argv[1])
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for url in sys.argv[2:]:
    with client.open(url, timeout=3) as response:
        assert response.read().strip() == b"hello-from-tunnel"
(work / "ready").touch()
deadline = time.monotonic() + 10
while not (work / "continue").exists():
    if time.monotonic() > deadline:
        sys.exit("fixture did not release client")
    time.sleep(0.05)
for url in sys.argv[2:]:
    try:
        with client.open(url, timeout=3) as response:
            response.read()
    except urllib.error.HTTPError:
        sys.exit("peer returned HTTP after datapath termination")
    except urllib.error.URLError as error:
        cause = error.reason
        if isinstance(cause, (TimeoutError, ConnectionError)):
            continue
        if isinstance(cause, OSError) and cause.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
            continue
        raise
    except (TimeoutError, ConnectionError):
        continue
    sys.exit("client still has connectivity after datapath termination")
PY
ACTIVE=$!
for _ in $(seq 1 100); do
  [[ ! -e "$WORK/ready" ]] || break
  kill -0 "$ACTIVE"
  sleep 0.05
done
[[ -e "$WORK/ready" ]]
daemon_pid=$(awk -F= '/^daemon_pid=/{print $2}' "$XDG_RUNTIME_DIR/vpnavitus/$NAME/state")
[[ "$daemon_pid" =~ ^[0-9]+$ && "$daemon_pid" -gt 1 ]]
kill -TERM "$daemon_pid"
sleep 0.2
for url in "$PEER_URL_V4" "$PEER_URL_V6"; do
  [[ $(curl --noproxy '*' -fsS --max-time 3 "$url") == hello-from-tunnel ]]
done
touch "$WORK/continue"
if ! wait "$ACTIVE"; then
  tail -n 20 "$WORK/active.out" >&2
  exit 1
fi
ACTIVE=
ok "existing IPv4/IPv6 client fails closed after datapath termination"

timeout 30 "$BIN" up -c "$CONF" --name "$COMPAT" --share-host-sockets --share-ipc
check_holder "$COMPAT"
timeout 20 "$BIN" exec "$COMPAT" -- python3 -c 'import socket; a,b=socket.socketpair(); a.close(); b.close()'
ok "socket/IPC compatibility preserves holder hardening and rootless exec"
compat_ns=$(timeout 20 "$BIN" exec "$COMPAT" -- readlink /proc/self/ns/net)
[[ -n "$strict_ns" && -n "$compat_ns" && "$strict_ns" != "$compat_ns" ]]
ok "session namespace identities remain distinct"

list=$(timeout 20 "$BIN" list)
grep -q "^$NAME .*dead" <<<"$list"
grep -q "^$COMPAT .*up" <<<"$list"
timeout 20 "$BIN" down "$COMPAT"
timeout 20 "$BIN" down "$NAME"
[[ ! -e "$XDG_RUNTIME_DIR/vpnavitus/$NAME/state" ]]
[[ ! -e "$XDG_RUNTIME_DIR/vpnavitus/$COMPAT/state" ]]
ok "rootless list/down validate and remove both sessions"
printf 'Lifecycle summary: %s passed\n' "$PASS"
