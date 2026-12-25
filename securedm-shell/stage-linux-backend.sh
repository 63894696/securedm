#!/usr/bin/env bash
# Stage a self-contained Python backend for the Linux Tauri bundles.
# Output: securedm-shell/src-tauri/resources/backend/
#   runtime/python/   standalone CPython (no system Python required)
#   vendor/           Python packages (cryptography, websockets, sqlcipher3...)
#   libs/             libsimplex + GHC shared libs + non-glibc runtime libs
#   *.py / web_assets / assets / packs
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$SCRIPT_DIR/src-tauri/resources/backend"

PY_VER="3.13"
PY_TARBALL="${SECUREDM_PYTHON_TARBALL:-$HOME/.cache/securedm/cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz}"
PY_URL="${SECUREDM_PYTHON_URL:-https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz}"
PY_SHA256="${SECUREDM_PYTHON_SHA256:-ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7}"

# --- libsimplex source directory -------------------------------------------------
LIBS_SRC="${SIMPLEX_LIBS_DIR:-}"
if [[ -z "$LIBS_SRC" ]]; then
  for cand in "$REPO_ROOT/libs/libs" "$REPO_ROOT/libs"; do
    if [[ -f "$cand/libsimplex.so" ]]; then
      LIBS_SRC="$cand"
      break
    fi
  done
fi
if [[ -z "$LIBS_SRC" || ! -f "$LIBS_SRC/libsimplex.so" ]]; then
  echo "ERROR: libsimplex.so not found. Set SIMPLEX_LIBS_DIR to the directory that contains libsimplex.so." >&2
  exit 1
fi

# --- Python site-packages source (for packaged wheels only) ----------------------
SITE_SRC="${SECUREDM_VENV_SITE:-}"
if [[ -z "$SITE_SRC" ]]; then
  cand="$REPO_ROOT/venv/lib/python$PY_VER/site-packages"
  if [[ -d "$cand/cryptography" && -d "$cand/simplex_chat" ]]; then
    SITE_SRC="$cand"
  fi
fi
if [[ -z "$SITE_SRC" || ! -d "$SITE_SRC" ]]; then
  echo "ERROR: Python site-packages not found. Set SECUREDM_VENV_SITE to a site-packages dir with cryptography/simplex_chat/sqlcipher3/websockets/websocket." >&2
  exit 1
fi

if [[ ! -f "$PY_TARBALL" ]]; then
  echo "Downloading standalone Python $PY_VER..."
  mkdir -p "$(dirname "$PY_TARBALL")"
  curl -fsSL --retry 3 -o "$PY_TARBALL.part" "$PY_URL"
  mv "$PY_TARBALL.part" "$PY_TARBALL"
fi
if ! echo "$PY_SHA256  $PY_TARBALL" | sha256sum -c - >/dev/null 2>&1; then
  echo "ERROR: sha256 mismatch for $PY_TARBALL (set SECUREDM_PYTHON_SHA256 to update)." >&2
  exit 1
fi

echo "Staging into $OUT_DIR"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/vendor" "$OUT_DIR/libs" "$OUT_DIR/crypto_conduit"

# --- standalone Python runtime ---------------------------------------------------
mkdir -p "$OUT_DIR/runtime/python"
tar -xzf "$PY_TARBALL" -C "$OUT_DIR/runtime/python" --strip-components=1
PYDIR="$OUT_DIR/runtime/python"
# trim development/desktop-only parts not used by the backend
rm -rf "$PYDIR/share" "$PYDIR/include" "$PYDIR/lib/pkgconfig" \
       "$PYDIR"/lib/tcl9* "$PYDIR"/lib/tk9* "$PYDIR"/lib/itcl* \
       "$PYDIR"/lib/thread* "$PYDIR"/lib/libtcl* "$PYDIR"/lib/libtk* \
       "$PYDIR"/lib/libpython3.so \
       "$PYDIR"/bin/idle* "$PYDIR"/bin/pydoc* "$PYDIR"/bin/pip* \
       "$PYDIR"/bin/python3-config "$PYDIR"/bin/python3.13-config
for d in test idlelib tkinter turtledemo ensurepip lib2to3 pydoc_data; do
  rm -rf "$PYDIR/lib/python$PY_VER/$d"
done
rm -f "$PYDIR"/lib/python$PY_VER/lib-dynload/_tkinter*.so
rm -rf "$PYDIR"/lib/python$PY_VER/config-*
find "$PYDIR" -type d -name __pycache__ -prune -exec rm -rf {} +
# Keep only python3.13: the python3/python symlinks would become duplicate copies in resources.
rm -f "$PYDIR/bin/python3" "$PYDIR/bin/python"
chmod +x "$PYDIR/bin/python3.13"

# --- Python dependencies ---------------------------------------------------------
for pkg in simplex_chat cryptography websockets websocket sqlcipher3 cffi pycparser; do
  if [[ ! -e "$SITE_SRC/$pkg" ]]; then
    echo "ERROR: missing Python package $pkg in $SITE_SRC" >&2
    exit 1
  fi
  cp -a "$SITE_SRC/$pkg" "$OUT_DIR/vendor/$pkg"
done
for so in "$SITE_SRC"/_cffi_backend*.so; do
  [[ -e "$so" ]] && cp -a "$so" "$OUT_DIR/vendor/"
done
find "$OUT_DIR/vendor" -type d -name __pycache__ -prune -exec rm -rf {} +

# --- Python backend sources + static assets --------------------------------------
RUNTIME_PY=(
  securedm_web.py securedm_i18n_pack.py securedm_collab_bus.py
  securedm_local_collab.py securedm_lead_loop.py securedm_seat_presets.py
  securedm_groupchat_e2e.py simplex_runtime.py simplex_tools.py simplex_files.py
  simplex_integrity.py simplex_a2h.py simplex_totp.py simplex_auto_accept.py
  simplex_rotation.py chatroom_client.py chatroom_relay.py ws_signal_server.py
  relay_tokens.py relay_ratelimit.py voice_billing.py prisir_search.py
  prisir_anytxt_mcp.py
)
for f in "${RUNTIME_PY[@]}"; do
  if [[ ! -f "$REPO_ROOT/$f" ]]; then
    echo "ERROR: missing backend file $f" >&2
    exit 1
  fi
  cp "$REPO_ROOT/$f" "$OUT_DIR/$f"
done
for d in web_assets assets packs; do
  cp -a "$REPO_ROOT/$d" "$OUT_DIR/$d"
done
if [[ -f "$REPO_ROOT/crypto_conduit/conduit_ffi.py" ]]; then
  cp "$REPO_ROOT/crypto_conduit/conduit_ffi.py" "$OUT_DIR/crypto_conduit/conduit_ffi.py"
fi
if [[ -f "$REPO_ROOT/crypto_conduit/target/release/libcrypto_conduit.so" ]]; then
  mkdir -p "$OUT_DIR/crypto_conduit/target/release"
  cp "$REPO_ROOT/crypto_conduit/target/release/libcrypto_conduit.so" \
     "$OUT_DIR/crypto_conduit/target/release/libcrypto_conduit.so"
fi

# --- libsimplex + its GHC shared libraries ---------------------------------------
cp -a "$LIBS_SRC"/*.so* "$OUT_DIR/libs/"
# Non-glibc shared libraries needed by libsimplex; keep them beside the GHC libs.
# (glibc itself is intentionally not bundled; it must match the host kernel/loader.)
for lib in libcrypto.so.3 libgmp.so.10 libffi.so.8 libzstd.so.1 libz.so.1; do
  for base in /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib64 /usr/lib64; do
    if [[ -e "$base/$lib" ]]; then
      cp -L "$base/$lib" "$OUT_DIR/libs/$lib"
      break
    fi
  done
done

# --- sanity check (imports + bundled libsimplex load; writes no bytecode) ---------
PYBIN="$OUT_DIR/runtime/python/bin/python3.13"
env -i PATH=/usr/bin:/bin HOME=/tmp PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
  PYTHONPATH="$OUT_DIR/vendor:$OUT_DIR" \
  "$PYBIN" -c "import ssl, sqlite3, ctypes, cryptography, websockets, websocket, sqlcipher3, simplex_chat; import securedm_web, ws_signal_server; print('staged imports ok')"
env -i PATH=/usr/bin:/bin HOME=/tmp PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
  PYTHONPATH="$OUT_DIR/vendor:$OUT_DIR" SIMPLEX_LIBS_DIR="$OUT_DIR/libs" \
  "$PYBIN" -c "import ctypes, pathlib; ctypes.CDLL(str(pathlib.Path('$OUT_DIR/libs/libsimplex.so'))); print('staged libsimplex loads ok')"

du -sh "$OUT_DIR" "$OUT_DIR/runtime/python" "$OUT_DIR/vendor" "$OUT_DIR/libs"
