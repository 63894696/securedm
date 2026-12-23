# -*- coding: utf-8 -*-
"""SimpleX 失败诊断：区分本机出站被拦(WSAEACCES)与服务器不可达。"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import simplex_tools as T  # noqa: E402


class _FakeRuntime:
    _thread = type("T", (), {"is_alive": lambda self: True})()

    def create_invitation(self):
        raise RuntimeError(
            "APIAddContact ChatAPIError: {'agentError': {'type': 'BROKER', "
            "'brokerErr': {'type': 'NETWORK', 'networkError': {'type': 'connectError', "
            "'connectError': 'Network.Socket.connect: failed (Permission denied (WSAEACCESS))'}}}}"
        )

    def start(self, **kwargs):
        raise RuntimeError("Network.Socket.connect: failed (Permission denied (WSAEACCESS))")


def test_invite_wsaeaccess_diagnosis(monkeypatch):
    monkeypatch.setattr(T, "_runtime", lambda: _FakeRuntime())
    r = T.simplex_create_invitation()
    assert r["ok"] is False
    assert "WSAEACCES/10013" in r["diagnosable"]
    assert "Kill Switch" in r["diagnosable"]
    assert "不是 SMP 服务器故障" in r["diagnosable"]


def test_setup_wsaeaccess_diagnosis(monkeypatch):
    fake = _FakeRuntime()
    fake._thread = None
    monkeypatch.setattr(T, "_runtime", lambda: fake)
    r = T.simplex_setup("demo")
    assert r["ok"] is False
    assert "WSAEACCES/10013" in r["diagnosable"]
    assert "不是 SMP 服务器故障" in r["diagnosable"]
