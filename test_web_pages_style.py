# -*- coding: utf-8 -*-
"""官网静态页面一致性回归：单一背景、右上角 GitHub 图标、中英切换布局、dm 域充值入口。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_unified_flat_background_and_github_icon():
    dm = _read("deploy/dm-babelspan-index.html")
    pay = _read("voice_code_portal.py")
    guide = _read("web_assets/voice_x402_guide.html")
    for name, s in (("dm", dm), ("voice-pay", pay), ("guide", guide)):
        assert "#f4f1ea" in s, name + " missing unified paper color"
        assert "gradient" not in s, name + " still has gradient background"
    assert "https://github.com/63894696/securedm" in dm
    assert "从开源项目仓下载源码自编译。" in dm
    assert 'class="src"' in dm
    assert "gh-fab" not in dm and "gh-fab" not in pay and "gh-fab" not in guide
    assert "https://github.com/63894696/securedm" not in pay
    assert "https://github.com/63894696/securedm" not in guide
    assert "background: var(--paper);" in dm
    assert "background:var(--bg);" in pay
    assert "background:var(--bg);" in guide


def test_dm_language_switch_uses_hidden_attribute():
    s = _read("deploy/dm-babelspan-index.html")
    assert '[data-lang="en"] { display: none; }' not in s
    assert 'html[lang="en"] a.btn[data-lang="en"]' not in s
    assert "el.hidden = el.getAttribute('data-lang') !== want;" in s
    assert 'data-lang="en" hidden' in s
    assert "https://dm.babelspan.com/voice-pay/" in s


def test_guide_langbar_matches_voice_pay():
    pay = _read("voice_code_portal.py")
    guide = _read("web_assets/voice_x402_guide.html")
    assert ".langbar{display:flex;justify-content:flex-end;gap:6px;margin:0 0 8px}" in pay
    assert ".langbar{display:flex;justify-content:flex-end;gap:6px;margin:0 0 8px}" in guide
    assert "border-radius:999px;border:1px solid var(--line);" in guide
    assert 'class="on" aria-pressed="true"' in guide
    assert "classList.toggle('on',!english)" in guide


def test_portal_download_copy_and_mcp():
    s = _read("voice_code_portal.py")
    assert "下载密信 Windows 客户端" in s
    assert "安装包自带运行时，会话保存在本机" in s
    assert "打开密信网页入口" not in s
    assert "浏览器即用，无需安装包" not in s
    assert "https://dm.babelspan.com/downloads/securedm-setup-win.exe?v=0.1.3" in s
