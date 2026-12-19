# -*- coding: utf-8 -*-
"""A6/A5 本机隐私提示与建群随机后缀 回归断言"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _src():
    return (ROOT / "securedm_web.py").read_text(encoding="utf-8").replace("\r\n", "\n")


def test_unencrypted_db_banner_wired():
    s = _src()
    assert "function _maybePlainDbBanner()" in s
    assert "window._dbGateState=o;" in s
    assert "window._dbGateState={has_password:false};" in s
    assert "try{ _maybePlainDbBanner(); }catch(e){}" in s
    assert "本机聊天记录库未加密" in s


def test_new_group_random_suffix_button():
    s = _src()
    assert "function createNewGroupFromModal()" in s
    assert 'onclick="createNewGroupFromModal()"' in s
    assert "GROUP_LIMITS.room-7)+'-'+sfx" in s
