# -*- coding: utf-8 -*-
"""跨端 conformance：core/protocol.py 常量必须与运行模块一致。

防止各端协议漂移；新增端（Linux/Android）必须通过本测试。
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "core"))


def test_core_suite_matches_runtime_module():
    import protocol as P
    sys.path.insert(0, str(ROOT))
    import securedm_groupchat_e2e as G
    assert P.SUITE_WEB_AESGCM == G.SUITE_WEB_AESGCM
    assert P.SUITE_RUST == G.SUITE_RUST
    assert P.HKDF_INFO == G._HKDF_INFO


def test_core_hkdf_params_match_web_embedded():
    import protocol as P
    src = (ROOT / "securedm_web.py").read_text(encoding="utf-8")
    assert P.HKDF_INFO.decode() in src
    assert b"\x00" * 32 == P.HKDF_SALT


def test_ctext_is_only_wire_body_kind_for_e2e():
    import protocol as P
    assert P.MSG_KIND_CTEXT == "ctext"
    assert P.MSG_KIND_KEYDIST == "key-dist"


def test_announce_only_web_suite():
    import protocol as P
    assert P.ANNOUNCE_SUITES == (P.SUITE_WEB_AESGCM,)
