# -*- coding: utf-8 -*-
"""提醒分级 P0 回归测试：内置提示音、通知正文隐私默认、@我强提醒、按会话聚合通知。"""
from __future__ import annotations

import importlib.util
import io
import json
import sys
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _web():
    spec = importlib.util.spec_from_file_location("securedm_web_mod", ROOT / "securedm_web.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["securedm_web_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_notify_defaults_privacy_and_builtin():
    web = _web()
    cfg = web._notify_cfg_defaults()
    assert cfg["builtin"] is True
    assert cfg["dm"] is True
    assert cfg["group"] is False
    assert cfg["preview"] is False  # 锁屏/通知栏隐私红线
    assert cfg["mute_all"] is False


def test_builtin_chime_is_valid_local_wav():
    web = _web()
    for tier in ("dm", "mention"):
        data = web._builtin_chime_wav(tier)
        with wave.open(io.BytesIO(data), "rb") as w:
            assert w.getnchannels() == 1
            assert w.getframerate() == 22050
            assert w.getnframes() > 1000
    assert web._builtin_chime_wav("mention") != web._builtin_chime_wav("dm")


def test_save_notify_cfg_accepts_preview_and_builtin(tmp_path, monkeypatch):
    web = _web()
    monkeypatch.setattr(web, "_NOTIFY_CFG_PATH", tmp_path / "notify_settings.json")
    r = web.save_notify_cfg({"preview": True, "builtin": False, "mute_all": True})
    assert r["ok"]
    cfg = web.load_notify_cfg()
    assert cfg["preview"] is True
    assert cfg["builtin"] is False
    assert cfg["mute_all"] is True
    assert "已全部静音" in r["diagnosable"]
    assert "通知正文默认隐藏" not in r["diagnosable"]
    r2 = web.save_notify_cfg({"preview": False, "builtin": True, "mute_all": False})
    assert r2["ok"]
    assert "通知正文默认隐藏" in r2["diagnosable"]


def test_p0_frontend_wiring():
    s = (ROOT / "securedm_web.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert 'id="notifyBuiltin"' in s
    assert 'id="notifyPreview"' in s
    assert 'id="notifyMuteAll"' in s
    assert "if(_notifyCfg.mute_all)return;" in s
    assert 'if(_notifyCfg.builtin!==false){' in s
    assert '"preview": False, # 系统通知是否显示消息正文' in s
    assert 'if path == "/dm/api/builtin_chime":' in s
    assert "function _isMentionMe(text){" in s
    assert "function _titleFlashStart(){" in s
    assert "const tag='mixin-'+tier+'-'+key;" in s
    assert "playIncoming(mention?'mention':'group'" in s
    assert "_notifyCfg.preview" in s
    pack = (ROOT / "securedm_i18n_pack.py").read_text(encoding="utf-8")
    assert '"内置提示音": "Built-in chime"' in pack
    assert '"系统通知显示消息正文（默认关，锁屏隐私）"' in pack
