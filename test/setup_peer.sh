#!/usr/bin/env bash
# Stand up an isolated, per-test kernel-WireGuard peer and HTTP fixture.
set -euo pipefail
umask 077

SRV_IF=${SRV_IF:?set SRV_IF to a unique test interface name}
CONF=${CONF:?set CONF to a unique client-config path}
SRV_ADDR=${SRV_ADDR:-10.9.0.1}
CLI_ADDR=${CLI_ADDR:-10.9.0.2}
WG_PORT=${WG_PORT:?set WG_PORT to a unique UDP port}
HTTP_PORT=${HTTP_PORT:?set HTTP_PORT to a unique TCP port}
FIXTURE_DIR=${FIXTURE_DIR:-/tmp/vpnavitus-fixture-${SRV_IF}}
SERVER_CONF="/etc/wireguard/${SRV_IF}.conf"
PIDFILE="$FIXTURE_DIR/http.pid"

[[ "$SRV_IF" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || { echo "invalid test interface: $SRV_IF"; exit 2; }
[[ "$WG_PORT" =~ ^[0-9]+$ && "$HTTP_PORT" =~ ^[0-9]+$ ]] || { echo "invalid test port"; exit 2; }
if ip link show "$SRV_IF" >/dev/null 2>&1 || sudo test -e "$SERVER_CONF"; then
  echo "refusing to overwrite pre-existing test interface/config: $SRV_IF" >&2
  exit 2
fi
if [[ -e "$CONF" || -e "$FIXTURE_DIR" ]]; then
  echo "refusing to overwrite pre-existing test fixture: $CONF or $FIXTURE_DIR" >&2
  exit 2
fi
if ip -4 route show 10.9.0.0/24 | grep -q .; then
  echo "refusing to alter host with a pre-existing 10.9.0.0/24 route" >&2
  exit 2
fi

HOST_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
HOST_IP=${HOST_IP:-127.0.0.1}

sudo modprobe wireguard
SPRIV=$(wg genkey); SPUB=$(printf '%s' "$SPRIV" | wg pubkey)
CPRIV=$(wg genkey); CPUB=$(printf '%s' "$CPRIV" | wg pubkey)

sudo tee "$SERVER_CONF" >/dev/null <<EOF
# vpnavitus-test-fixture: $SRV_IF
[Interface]
Address = ${SRV_ADDR}/24
ListenPort = ${WG_PORT}
PrivateKey = ${SPRIV}

[Peer]
PublicKey = ${CPUB}
AllowedIPs = ${CLI_ADDR}/32
EOF
sudo chmod 600 "$SERVER_CONF"
sudo wg-quick up "$SRV_IF"

cat > "$CONF" <<EOF
# vpnavitus-test-fixture: $SRV_IF
[Interface]
PrivateKey = $CPRIV
Address = ${CLI_ADDR}/32
DNS = ${SRV_ADDR}

[Peer]
PublicKey = $SPUB
Endpoint = ${HOST_IP}:${WG_PORT}
AllowedIPs = 10.9.0.0/24
PersistentKeepalive = 15
EOF
chmod 600 "$CONF"

mkdir -m700 "$FIXTURE_DIR"
echo "$SRV_IF" > "$FIXTURE_DIR/.vpnavitus-test-fixture"
echo 'hello-from-tunnel' > "$FIXTURE_DIR/index.html"
setsid bash -c 'cd "$1"; exec python3 -m http.server "$2" --bind "$3"' \
  _ "$FIXTURE_DIR" "$HTTP_PORT" "$SRV_ADDR" >"$FIXTURE_DIR/http.log" 2>&1 &
echo $! > "$PIDFILE"
sleep 0.5

if ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "HTTP fixture failed to start; see $FIXTURE_DIR/http.log" >&2
  exit 2
fi

echo "server pubkey:  $SPUB"
echo "client pubkey:  $CPUB"
echo "client config:  $CONF"
echo "http endpoint:  http://${SRV_ADDR}:${HTTP_PORT}/"
echo "--- wg show ---"
sudo wg show "$SRV_IF"
