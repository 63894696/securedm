#!/usr/bin/env bash
# SecureDM 启动脚本（Linux/macOS）。复制为本地脚本后按需修改环境变量。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR"

# libsimplex 所在目录（含 libsimplex.so）
if [[ -z "${SIMPLEX_LIBS_DIR:-}" ]]; then
  if [[ -f "$ROOT/libs_dir.txt" ]]; then
    SIMPLEX_LIBS_DIR="$(tr -d '\r\n' <"$ROOT/libs_dir.txt")"
  elif [[ -d "$ROOT/libs/libs" ]]; then
    SIMPLEX_LIBS_DIR="$ROOT/libs/libs"
  elif [[ -d "/home/debianuser/securedm/libs/libs" ]]; then
    SIMPLEX_LIBS_DIR="/home/debianuser/securedm/libs/libs"
  elif [[ -d "$ROOT/libs" ]]; then
    SIMPLEX_LIBS_DIR="$ROOT/libs"
  else
    SIMPLEX_LIBS_DIR=""
  fi
fi
export SIMPLEX_LIBS_DIR

# Python 依赖与本地后端模块
if [[ -d "$ROOT/vendor" ]]; then
  export PYTHONPATH="$ROOT/vendor:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
else
  export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
fi
export PYTHONNOUSERSITE=1

if [[ -z "$SIMPLEX_LIBS_DIR" || ! -f "$SIMPLEX_LIBS_DIR/libsimplex.so" ]]; then
  echo "错误：未找到 libsimplex.so。" >&2
  echo "请设置 SIMPLEX_LIBS_DIR 指向包含 libsimplex.so 的目录（例如 $ROOT/libs）。" >&2
  exit 1
fi
export LD_LIBRARY_PATH="$SIMPLEX_LIBS_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# 本机监听：默认只回环。手机经 LAN 访问时才改为 0.0.0.0
: "${DM_HOST:=127.0.0.1}"
: "${DM_PORT:=18801}"
: "${DM_IDENTITY:=linux-dm}"
: "${DM_DB_PREFIX:=$ROOT/data/linux}"
export DM_HOST DM_PORT DM_IDENTITY DM_DB_PREFIX

# 访问令牌（可选）
: "${TOKEN_FILE:=${HOME}/.local/share/aureon/l4_token}"
export TOKEN_FILE

# Python 可执行文件：优先 SECUREDM_PYTHON，再 repo 内置 venv，最后系统 python
if [[ -n "${SECUREDM_PYTHON:-}" ]]; then
  PY="${SECUREDM_PYTHON}"
elif [[ -x "$ROOT/venv/bin/python" ]]; then
  PY="$ROOT/venv/bin/python"
elif [[ -x "$ROOT/runtime/python/bin/python3.13" ]]; then
  PY="$ROOT/runtime/python/bin/python3.13"
elif [[ -x "$ROOT/runtime/python/bin/python3" ]]; then
  PY="$ROOT/runtime/python/bin/python3"
elif [[ -x "$ROOT/runtime/python/python3" ]]; then
  PY="$ROOT/runtime/python/python3"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
else
  PY="python"
fi

cd "$ROOT"

if ! "$PY" -c "import ssl, sqlite3, cryptography, websockets, websocket, sqlcipher3, simplex_chat" >/dev/null 2>&1; then
  echo "错误：Python 后端依赖不完整（当前解释器: $PY）。" >&2
  echo "请执行: $PY -m pip install -r requirements.txt；" >&2
  echo "并确认 SIMPLEX_LIBS_DIR 正确、simplex_chat 已安装（随 libsimplex 提供）。" >&2
  echo "也可设置 SECUREDM_PYTHON 指向含这些依赖的 Python 解释器。" >&2
  exit 1
fi

mkdir -p "$(dirname "$DM_DB_PREFIX")" 2>/dev/null || true

port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lntp 2>/dev/null | grep -q ":${port} "
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lntp 2>/dev/null | grep -q ":${port} "
  else
    return 1
  fi
}

need_ws=1
need_web=1
if port_listening 18810; then need_ws=0; fi
if port_listening "$DM_PORT"; then need_web=0; fi

if [[ "$need_ws" -eq 1 ]]; then
  nohup "$PY" ws_signal_server.py > securedm_ws.log 2>&1 &
  sleep 1
fi

if [[ "$need_web" -eq 1 ]]; then
  nohup "$PY" securedm_web.py "$DM_PORT" "$DM_IDENTITY" "$DM_DB_PREFIX" > securedm_web.log 2>&1 &
  sleep 2
fi

TOKEN=""
if [[ -f "$TOKEN_FILE" ]]; then
  TOKEN="$(tr -d '\r\n' <"$TOKEN_FILE")"
fi

if [[ -n "$TOKEN" ]]; then
  UI="http://127.0.0.1:${DM_PORT}/?token=${TOKEN}"
else
  UI="http://127.0.0.1:${DM_PORT}/"
fi

if command -v ss >/dev/null 2>&1; then
  ss -lntp 2>/dev/null | grep -E ":${DM_PORT}|:18810" || true
fi

echo "SecureDM ready: $UI"
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "$UI" >/dev/null 2>&1 || true
fi