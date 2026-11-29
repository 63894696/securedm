"""配置文件路径回归测试：环境变量优先，回退用户目录默认。

securedm_open_api.json / securedm_notify.json / securedm_network.json /
securedm_prefs.json / securedm_group_agent.key 这五处在 securedm_web 导入期解析。
同一台机器跑多个实例时，都不设变量就会共写 ~/.local/share/aureon 下的同一份
配置，实例之间串数据。此测试确认每个路径都能被自己的环境变量覆盖、互不借用，
不设时仍回到原来的默认位置。

注意：路径在模块导入期就算好了，所以每个用例先 pop 掉 sys.modules 再导入。
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_DIR = Path(".local") / "share" / "aureon"

# (环境变量, 模块属性, 默认文件名)
CASES = [
    ("SECUREDM_OPEN_API_FILE", "_OPEN_API_CFG_PATH", "securedm_open_api.json"),
    ("SECUREDM_NOTIFY_FILE", "_NOTIFY_CFG_PATH", "securedm_notify.json"),
    ("SECUREDM_NETWORK_FILE", "_NETWORK_CFG_PATH", "securedm_network.json"),
    ("SECUREDM_PREFS_FILE", "_PREFS_CFG_PATH", "securedm_prefs.json"),
    ("SECUREDM_GROUP_AGENT_KEY_FILE", "_GROUP_AGENT_KEY", "securedm_group_agent.key"),
]
ENV_NAMES = [env for env, _, _ in CASES]


def _fresh_import(name: str):
    sys.modules.pop(name, None)
    return importlib.import_module(name)


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """清空这五个变量，并在用例结束后还原被重新导入的 securedm_web。

    不能直接删掉 sys.modules 里的条目：别的测试（如 test_securedm_2fa）会
    importlib.reload 同一个模块，删了会报 module not in sys.modules。
    """
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    saved = sys.modules.get("securedm_web")
    yield
    if saved is None:
        sys.modules.pop("securedm_web", None)
    else:
        sys.modules["securedm_web"] = saved


@pytest.mark.parametrize("env,attr,filename", CASES)
def test_env_var_overrides_home_default(env, attr, filename, monkeypatch, tmp_path):
    custom = tmp_path / "instance-a" / filename
    monkeypatch.setenv(env, str(custom))

    web = _fresh_import("securedm_web")

    assert Path(getattr(web, attr)) == custom


@pytest.mark.parametrize("env,attr,filename", CASES)
def test_each_path_only_reads_its_own_variable(env, attr, filename, monkeypatch, tmp_path):
    for other_env, _, other_filename in CASES:
        monkeypatch.setenv(other_env, str(tmp_path / "other" / other_filename))
    custom = tmp_path / "mine" / filename
    monkeypatch.setenv(env, str(custom))

    web = _fresh_import("securedm_web")

    assert Path(getattr(web, attr)) == custom


@pytest.mark.parametrize("env,attr,filename", CASES)
def test_falls_back_to_home_default_when_unset(env, attr, filename, monkeypatch, tmp_path):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    web = _fresh_import("securedm_web")

    assert Path(getattr(web, attr)) == fake_home / DEFAULT_DIR / filename
