# -*- coding: utf-8 -*-
from __future__ import annotations

import asyncio
import json
import time

import ws_signal_server as wss


class _JoinSocket:
    def __init__(self, message: dict | list[dict], after_send=None):
        messages = message if isinstance(message, list) else [message]
        self.messages = [json.dumps(item) for item in messages]
        self.sent: list[str] = []
        self.after_send = after_send

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self.messages:
            raise StopAsyncIteration
        return self.messages.pop(0)

    async def send(self, message: str):
        self.sent.append(message)
        if self.after_send:
            self.after_send(message)

    async def close(self, code: int = 1000):
        return None


def test_voice_join_uses_verified_user_id_instead_of_client_account(monkeypatch):
    seen_accounts: list[str] = []
    ws = _JoinSocket({
        "type": "join",
        "room": "voice-team",
        "peer": "u-member",
        "token": "test-token",
        "account": "victim-account",
        "user_id": "verified-member",
    })
    monkeypatch.setattr(wss.ratelimit, "allow_join", lambda _ws: (True, ""))
    monkeypatch.setattr(wss.ratelimit, "allow_signal", lambda _ws: True)
    monkeypatch.setattr(wss.ratelimit, "acquire", lambda _ws: None)
    monkeypatch.setattr(wss.ratelimit, "release", lambda _ws: None)
    monkeypatch.setattr(wss, "_token_ok", lambda _token: True)
    monkeypatch.setattr(wss, "_voice_member_ok", lambda *_args: (True, ""))

    def can_join(account: str):
        seen_accounts.append(account)
        return True, {"enabled": True, "remaining_sec": 60}

    monkeypatch.setattr(wss.vb, "can_join", can_join)
    monkeypatch.setattr(wss.vb, "billing_enabled", lambda: False)

    asyncio.run(wss._handle(ws))

    assert seen_accounts == ["verified-member"]
    assert any(json.loads(message).get("type") == "joined" for message in ws.sent)
    assert "voice-team" not in wss._ROOMS


def test_failed_room_switch_cannot_relay_from_detached_voice_room(monkeypatch):
    class _Observer:
        def __init__(self):
            self.sent: list[str] = []

        async def send(self, message: str):
            self.sent.append(message)

    observer = _Observer()

    def after_send(message: str):
        payload = json.loads(message)
        if payload.get("type") == "joined" and payload.get("room") == "voice-old":
            wss._ROOMS["voice-old"]["observer"] = observer

    ws = _JoinSocket([
        {
            "type": "join", "room": "voice-old", "peer": "u-old",
            "token": "test-token", "user_id": "member-old",
        },
        {
            "type": "join", "room": "voice-new", "peer": "u-new",
            "token": "test-token", "user_id": "member-new",
        },
        {
            "type": "signal", "room": "voice-old",
            "data": {"type": "offer"},
        },
    ], after_send=after_send)
    plans = iter([
        (True, {"enabled": True, "remaining_sec": 60}),
        (False, {"enabled": True, "remaining_sec": 0}),
    ])
    monkeypatch.setattr(wss.ratelimit, "allow_join", lambda _ws: (True, ""))
    monkeypatch.setattr(wss.ratelimit, "allow_signal", lambda _ws: True)
    monkeypatch.setattr(wss.ratelimit, "acquire", lambda _ws: None)
    monkeypatch.setattr(wss.ratelimit, "release", lambda _ws: None)
    monkeypatch.setattr(wss, "_token_ok", lambda _token: True)
    monkeypatch.setattr(wss, "_voice_member_ok", lambda *_args: (True, ""))
    monkeypatch.setattr(wss.vb, "can_join", lambda _account: next(plans))
    monkeypatch.setattr(wss.vb, "billing_enabled", lambda: False)

    try:
        asyncio.run(wss._handle(ws))
        observer_messages = [json.loads(message) for message in observer.sent]
        assert not any(message.get("type") == "signal" for message in observer_messages)
        assert "voice-old" in wss._ROOMS
        assert "u-old" not in wss._ROOMS["voice-old"]
    finally:
        wss._ROOMS.pop("voice-old", None)
        wss._ROOMS.pop("voice-new", None)


def test_finalizing_voice_billing_charges_tail_only_once(monkeypatch):
    ws = object()
    calls: list[tuple[str, int, str]] = []
    monkeypatch.setattr(wss.vb, "billing_enabled", lambda: True)
    monkeypatch.setattr(
        wss.vb,
        "consume",
        lambda account, seconds, *, room: calls.append((account, seconds, room)) or (True, {}),
    )
    wss._CONN_META[ws] = ("voice-team", "u-member", "verified-member")
    wss._VOICE_BILL_AT[ws] = time.monotonic() - 10
    try:
        wss._finalize_voice_billing(ws)
        wss._finalize_voice_billing(ws)
    finally:
        wss._CONN_META.pop(ws, None)
        wss._VOICE_BILL_AT.pop(ws, None)
        wss._VOICE_GRACE_UNTIL.pop(ws, None)

    assert len(calls) == 1
    account, seconds, room = calls[0]
    assert account == "verified-member"
    assert seconds >= 10
    assert room == "voice-team"


def test_finalizing_does_not_bill_quota_grace(monkeypatch):
    ws = object()
    calls: list[tuple] = []
    monkeypatch.setattr(wss.vb, "billing_enabled", lambda: True)
    monkeypatch.setattr(wss.vb, "consume", lambda *args, **kwargs: calls.append(args))
    wss._CONN_META[ws] = ("voice-team", "u-member", "verified-member")
    wss._VOICE_BILL_AT[ws] = time.monotonic() - 10
    wss._VOICE_GRACE_UNTIL[ws] = time.monotonic() + 30
    try:
        wss._finalize_voice_billing(ws)
    finally:
        wss._CONN_META.pop(ws, None)
        wss._VOICE_BILL_AT.pop(ws, None)
        wss._VOICE_GRACE_UNTIL.pop(ws, None)

    assert calls == []
