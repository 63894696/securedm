"""状态文件路径回归测试：环境变量优先，回退用户目录默认。

这些路径都在模块导入期解析，同一台机器跑多个实例时，不设变量就会共写
~/.local/share/aureon 下的同一份文件，实例之间串配置/串信任根：

- securedm_web: open_api / notify / network / prefs / group_agent
- securedm_collab_bus: seats / seat_secrets / room_policy / tasks / pack_exports
- chatroom_relay: chatroom_state（CHATROOM_STATE，另有 off 开关）
- voice_billing: 账本与审计（VOICE_BILLING_PATH / VOICE_BILLING_AUDIT）
- simplex_integrity: 信任根 integrity_trust.json

此测试确认每个路径都能被自己的环境变量覆盖、互不借用，不设时仍回到原默认位置。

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

AUREON = Path(".local") / "share" / "aureon"

# (模块, 环境变量, 模块属性, 默认路径片段（相对 ~）)
SPECS = [
    ("securedm_web", "SECUREDM_OPEN_API_FILE", "_OPEN_API_CFG_PATH", AUREON / "securedm_open_api.json"),
    ("securedm_web", "SECUREDM_NOTIFY_FILE", "_NOTIFY_CFG_PATH", AUREON / "securedm_notify.json"),
    ("securedm_web", "SECUREDM_NETWORK_FILE", "_NETWORK_CFG_PATH", AUREON / "securedm_network.json"),
    ("securedm_web", "SECUREDM_PREFS_FILE", "_PREFS_CFG_PATH", AUREON / "securedm_prefs.json"),
    (
        "securedm_web",
        "SECUREDM_GROUP_AGENT_KEY_FILE",
        "_GROUP_AGENT_KEY",
        AUREON / "securedm_group_agent.key",
    ),
    ("securedm_collab_bus", "SECUREDM_SEATS_FILE", "_SEATS_PATH", AUREON / "securedm_seats.json"),
    (
        "securedm_collab_bus",
        "SECUREDM_SEAT_SECRETS_FILE",
        "_SEAT_SECRETS_PATH",
        AUREON / "securedm_seat_secrets.json",
    ),
    (
        "securedm_collab_bus",
        "SECUREDM_ROOM_POLICY_FILE",
        "_ROOM_POLICY_PATH",
        AUREON / "securedm_room_policy.json",
    ),
    ("securedm_collab_bus", "SECUREDM_TASKS_FILE", "_TASKS_PATH", AUREON / "securedm_tasks.json"),
    (
        "securedm_collab_bus",
        "SECUREDM_PACK_EXPORTS_DIR",
        "_PACK_EXPORTS_DIR",
        AUREON / "pack_exports",
    ),
    ("chatroom_relay", "CHATROOM_STATE", "_STATE_FILE", AUREON / "chatroom_state.json"),
    ("voice_billing", "VOICE_BILLING_PATH", "STORE_PATH", AUREON / "voice_billing.json"),
    ("voice_billing", "VOICE_BILLING_AUDIT", "AUDIT_PATH", AUREON / "voice_billing_audit.jsonl"),
    (
        "simplex_integrity",
        "SECUREDM_INTEGRITY_TRUST_FILE",
        "_TRUST_FILE",
        AUREON / "simplex" / "integrity_trust.json",
    ),
]

MODULES = sorted({module for module, _, _, _ in SPECS})
ENV_BY_MODULE = {module: [env for m, env, _, _ in SPECS if m == module] for module in MODULES}
ALL_ENVS = [env for _, env, _, _ in SPECS]

IDS = [f"{module}:{env}" for module, env, _, _ in SPECS]


def _fresh_import(name: str):
    sys.modules.pop(name, None)
    return importlib.import_module(name)


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """清空所有相关变量，并在用例结束后还原被重新导入的模块对象。

    不能直接删掉 sys.modules 里的条目：别的测试（如 test_securedm_2fa）会
    importlib.reload 同一个模块，删了会报 module not in sys.modules。
    """
    for name in ALL_ENVS:
        monkeypatch.delenv(name, raising=False)
    saved = {name: sys.modules.get(name) for name in MODULES}
    yield
    for name, mod in saved.items():
        if mod is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = mod


@pytest.mark.parametrize("module,env,attr,default_rel", SPECS, ids=IDS)
def test_env_var_overrides_home_default(module, env, attr, default_rel, monkeypatch, tmp_path):
    custom = tmp_path / "instance-a" / default_rel.name
    monkeypatch.setenv(env, str(custom))

    mod = _fresh_import(module)

    assert Path(getattr(mod, attr)) == custom


@pytest.mark.parametrize("module,env,attr,default_rel", SPECS, ids=IDS)
def test_each_path_only_reads_its_own_variable(module, env, attr, default_rel, monkeypatch, tmp_path):
    for other in ENV_BY_MODULE[module]:
        monkeypatch.setenv(other, str(tmp_path / "other" / other))
    custom = tmp_path / "mine" / default_rel.name
    monkeypatch.setenv(env, str(custom))

    mod = _fresh_import(module)

    assert Path(getattr(mod, attr)) == custom


@pytest.mark.parametrize("module,env,attr,default_rel", SPECS, ids=IDS)
def test_falls_back_to_home_default_when_unset(module, env, attr, default_rel, monkeypatch, tmp_path):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    mod = _fresh_import(module)

    assert Path(getattr(mod, attr)) == fake_home / default_rel


def test_chatroom_state_off_switch_still_disables_persistence(monkeypatch, tmp_path):
    monkeypatch.setenv("CHATROOM_STATE", "off")

    relay = _fresh_import("chatroom_relay")

    assert relay._STATE_FILE is None


def test_voice_billing_audit_follows_overridden_store(monkeypatch, tmp_path):
    store = tmp_path / "instance-b" / "ledger.json"
    monkeypatch.setenv("VOICE_BILLING_PATH", str(store))

    billing = _fresh_import("voice_billing")

    assert Path(billing.AUDIT_PATH) == store.with_name("voice_billing_audit.jsonl")
