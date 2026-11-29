#!/usr/bin/env bash
# B1：在远端机安装常驻 collab peer（systemd）。
# 用法（在 peer 机上，仓库根或已同步 /opt/securedm）：
#   sudo bash deploy/install-securedm-remote-peer.sh \
#     --base http://100.x.x.x:18891 --token "$L4" --seat worker-glm
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OPT_DIR="${SECUREDM_OPT:-/opt/securedm}"
ENV_FILE=/etc/default/securedm-remote-peer
UNIT_DST=/etc/systemd/system/securedm-remote-peer.service
BASE="${SECUREDM_HUB_BASE:-}"
TOKEN="${L4_TOKEN:-${SECUREDM_PEER_TOKEN:-}}"
SEAT="${SECUREDM_PEER_SEAT:-worker-glm}"
ROOM="${SECUREDM_PEER_ROOM:-ops}"
LIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base) BASE="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --seat) SEAT="$2"; shift 2 ;;
    --room) ROOM="$2"; shift 2 ;;
    --live) LIVE=1; shift ;;
    --opt) OPT_DIR="$2"; shift 2 ;;
    *) echo "unknown: $1"; exit 2 ;;
  esac
done

if [[ -z "$BASE" || -z "$TOKEN" ]]; then
  echo "need --base and --token (or SECUREDM_HUB_BASE + L4_TOKEN)" >&2
  exit 2
fi

mkdir -p "$OPT_DIR" /var/log
install -m 0644 "$ROOT/e2e/securedm_remote_peer.py" "$OPT_DIR/securedm_remote_peer.py"
install -m 0644 "$ROOT/deploy/securedm-remote-peer.service" "$UNIT_DST"

umask 077
cat > "$ENV_FILE" <<EOF
SECUREDM_HUB_BASE=$BASE
L4_TOKEN=$TOKEN
SECUREDM_PEER_SEAT=$SEAT
SECUREDM_PEER_ROOM=$ROOM
SECUREDM_PEER_LOG=/var/log/securedm-remote-peer.jsonl
EOF
chmod 600 "$ENV_FILE"

# --live 时把 flag 写进 drop-in
DROP=/etc/systemd/system/securedm-remote-peer.service.d
if [[ "$LIVE" -eq 1 ]]; then
  mkdir -p "$DROP"
  cat > "$DROP/live.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /opt/securedm/securedm_remote_peer.py --daemon --live
EOF
else
  rm -f "$DROP/live.conf" 2>/dev/null || true
fi

systemctl daemon-reload
systemctl enable securedm-remote-peer
systemctl restart securedm-remote-peer
sleep 1
systemctl --no-pager --full status securedm-remote-peer | sed -n '1,40p'
echo "peer installed → $BASE seat=$SEAT room=$ROOM"
