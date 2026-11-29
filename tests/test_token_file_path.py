"""令牌文件路径回归测试：SECUREDM_TOKEN_FILE > TOKEN_FILE > 用户目录默认。

同一个 `_token_file_path()` 在四个模块里各复制了一份（securedm_web /
chatroom_client / chatroom_relay / ws_signal_server），示例启动脚本分别用的
是 SECUREDM_TOKEN_FILE 和 TOKEN_FILE。此测试对每个模块在干净环境里从零导入，
确认优先级与回退路径，防止以后几处实现走样。

注意：模块在导入期就解析路径，所以每个用例先 pop 掉 sys.modules 再导入。
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = ["securedm_web", "chatroom_client", "chatroom_relay", "ws_signal_server"]
DEFAULT_TOKEN_REL = Path(".local") / "share" / "aureon" / "l4_token"


def _fresh_import(name: str):
    sys.modules.pop(name, None)
    return importlib.import_module(name)


@pytest.fixture(autouse=True)
def _restore_modules():
    """用例导入的模块带着被 patch 过的环境/Path.home，跑完还原成本来的对象。

    不能直接删掉：别的测试模块（如 test_securedm_2fa）在 teardown 里
    importlib.reload 同一批模块，删了会报 module not in sys.modules。
    """
    saved = {name: sys.modules.get(name) for name in MODULES}
    yield
    for name, mod in saved.items():
        if mod is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = mod


@pytest.mark.parametrize("modname", MODULES)
def test_securedm_token_file_wins_over_token_file(modname, monkeypatch, tmp_path):
    securedm = tmp_path / "securedm_token"
    plain = tmp_path / "token"
    monkeypatch.setenv("SECUREDM_TOKEN_FILE", str(securedm))
    monkeypatch.setenv("TOKEN_FILE", str(plain))

    mod = _fresh_import(modname)

    assert Path(mod._TOKEN_FILE) == securedm


@pytest.mark.parametrize("modname", MODULES)
def test_token_file_used_when_securedm_token_file_unset(modname, monkeypatch, tmp_path):
    plain = tmp_path / "token"
    monkeypatch.delenv("SECUREDM_TOKEN_FILE", raising=False)
    monkeypatch.setenv("TOKEN_FILE", str(plain))

    mod = _fresh_import(modname)

    assert Path(mod._TOKEN_FILE) == plain


@pytest.mark.parametrize("modname", MODULES)
def test_falls_back_to_home_default_when_no_env(modname, monkeypatch, tmp_path):
    monkeypatch.delenv("SECUREDM_TOKEN_FILE", raising=False)
    monkeypatch.delenv("TOKEN_FILE", raising=False)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    mod = _fresh_import(modname)

    assert Path(mod._TOKEN_FILE) == fake_home / DEFAULT_TOKEN_REL
