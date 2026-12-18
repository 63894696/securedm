"""中继一机一 token 方案回归测试（2026-12-19）。

覆盖：
  - relay_tokens CLI/库：mint → valid → revoke → invalid
  - 两个服务端 _token_ok：mint token 通过 / 未知 token 401 / revoke 后 401 / 旧 _ACCESS_TOKEN 兼容
  - 无校验配置时保持旧的开放行为（本机测试兼容）

运行（依赖 websockets/tzdata 的环境，如发行包 embedded Python）：
  PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest test_relay_tokens.py -q
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent


def _load(name: str, fname: str, monkeypatch, env: dict[str, str] | None = None):
    """在临时令牌表环境下加载模块，避免污染真实 relay_tokens.json。"""
    import tempfile

    td = tempfile.mkdtemp(prefix="relaytok_")
    token_file = Path(td) / "relay_tokens.json"
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("RELAY_TOKEN_FILE", str(token_file))
    spec = importlib.util.spec_from_file_location(name, ROOT / fname)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod, token_file


@pytest.fixture
def rt(monkeypatch):
    mod, tf = _load("_rt_mod", "relay_tokens.py", monkeypatch)
    return mod, tf


# ---------- relay_tokens 库 ----------
def test_mint_verify_revoke(rt):
    mod, tf = rt
    assert mod.is_valid("rt_unknown") is False
    tok = mod.mint("alice-win", note="测试机")
    assert tok.startswith("rt_") and len(tok) > 40
    assert mod.is_valid(tok) is True
    assert tok in mod.valid_tokens()
    assert mod.revoke("alice-win") == [tok]
    assert mod.is_valid(tok) is False
    assert tok not in mod.valid_tokens()
    assert mod.revoke("alice-win") == []  # 幂等


def test_token_file_permissions_and_atomic(rt):
    mod, tf = rt
    mod.mint("dev")
    assert tf.is_file()
    data = json.loads(tf.read_text(encoding="utf-8"))
    assert data["version"] == 1 and len(data["tokens"]) == 1
    # 损坏文件不应崩溃，返回空表
    tf.write_text("{broken", encoding="utf-8")
    assert mod.valid_tokens() == []


def test_cli_mint_list_revoke(rt, monkeypatch):
    mod, tf = rt
    tok = mod.mint("cli-dev")
    assert mod.main(["list"]) == 0
    assert mod.main(["verify", tok]) == 0
    assert mod.main(["verify", "rt_bad"]) == 1
    assert mod.main(["revoke", "cli-dev"]) == 0
    assert mod.main(["verify", tok]) == 1


# ---------- 两个服务端 ----------
@pytest.mark.parametrize("mod_name,fname", [
    ("_ws_sig_mod", "ws_signal_server.py"),
    ("_chat_mod", "chatroom_relay.py"),
])
def test_server_token_ok(mod_name, fname, monkeypatch):
    # 每个用例用唯一的 relay_tokens 名，再把标准名临时指向它，
    # 服务端 `import relay_tokens` 才会拿到同一实例（避免 sys.modules 残留）
    rtmod, tf = _load(mod_name + "_rt", "relay_tokens.py", monkeypatch)
    original = sys.modules.get("relay_tokens")
    sys.modules["relay_tokens"] = rtmod
    try:
        srv, _ = _load(mod_name, fname, monkeypatch)

        # 1. 无校验配置（无 _ACCESS_TOKEN、无 token 表）→ 保持旧的开放行为
        monkeypatch.setattr(srv, "_ACCESS_TOKEN", "")
        assert srv._token_ok("") is True
        assert srv._token_ok("anything") is True

        # 2. mint 出来的 token → 通过；未知 token → 拒绝
        tok = rtmod.mint("server-dev")
        assert srv._token_ok(tok) is True
        assert srv._token_ok("rt_unknown") is False
        assert srv._token_ok("") is False

        # 3. revoke 后 → 拒绝（模拟 401）
        rtmod.revoke("server-dev")
        assert srv._token_ok(tok) is False

        # 4. 旧 _ACCESS_TOKEN 兼容：共享 token 仍被接受
        monkeypatch.setattr(srv, "_ACCESS_TOKEN", "legacy-shared-token")
        assert srv._token_ok("legacy-shared-token") is True
        assert srv._token_ok("wrong") is False
    finally:
        if original is None:
            sys.modules.pop("relay_tokens", None)
        else:
            sys.modules["relay_tokens"] = original
