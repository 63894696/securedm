# -*- coding: utf-8 -*-
"""A2: 语音频道成员鉴权回归测试（state 成员 + Ed25519 签名 + peer 绑定 + 跨房限制）"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent


class QWS:
    """可手动 push 消息的 websockets 假连接(用于并发 _handle 测试)。"""
    def __init__(self, ip="10.9.0.1"):
        self.remote_address = (ip, 12345)
        self.sent: list[str] = []
        self.closed = False
        self._q: asyncio.Queue = asyncio.Queue()

    async def send(self, s):
        self.sent.append(s)

    async def close(self, code=1000, reason=""):
        self.closed = True

    def push(self, m):
        self._q.put_nowait(None if m is None else json.dumps(m, ensure_ascii=False))

    async def __aiter__(self):
        while True:
            item = await self._q.get()
            if item is None:
                break
            yield item


def _ident():
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    uid = base64.urlsafe_b64encode(hashlib.sha256(pub_raw).digest()).decode().rstrip("=")[:16]
    return priv, pub_raw, uid


def _canon(o) -> bytes:
    return json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _peer_for(uid):
    # 与客户端 _gvStablePeerId 一致: 去非法字符、去前导非字母数字、截 20
    raw = re.sub(r"[^A-Za-z0-9_-]", "", uid)
    raw = re.sub(r"^[^A-Za-z0-9]+", "", raw)[:20]
    return "u-" + raw


def _voice_join(room, uid, pub_raw, priv, *, peer=None, ts=None, sig_override=None):
    peer = peer if peer is not None else _peer_for(uid)
    ts = int(time.time()) if ts is None else ts
    payload = _canon({"type": "voice-join", "room": room, "user_id": uid, "peer": peer, "ts": ts})
    sig = sig_override if sig_override is not None else base64.b64encode(priv.sign(payload)).decode()
    return {"type": "join", "room": room, "peer": peer, "account": uid, "token": "",
            "user_id": uid, "pubkey": base64.b64encode(pub_raw).decode(), "ts": ts, "sig": sig}


def _load_srv(td: str, state: dict):
    for k in ("SECUREDM_TOKEN_FILE", "TOKEN_FILE", "L4_TOKEN"):
        os.environ.pop(k, None)
    st = Path(td) / "state.json"
    st.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    os.environ.update({
        "CHATROOM_STATE": str(st), "VOICE_BILLING_ENABLED": "0",
        "RELAY_TOKEN_FILE": str(Path(td) / "none.json"),
        "RELAY_JOIN_MAX": "1000", "RELAY_JOIN_WINDOW_SEC": "60",
        "RELAY_CONN_MAX_PER_IP": "100",
    })
    spec = importlib.util.spec_from_file_location("_ws_voice_auth", ROOT / "ws_signal_server.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_ws_voice_auth"] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_one(srv, ws):
    asyncio.run(srv._handle(ws))
    return [json.loads(x) for x in ws.sent]


def test_voice_room_requires_member_signature():
    priv_ok, pub_ok, uid_ok = _ident()
    priv_out, pub_out, uid_out = _ident()
    priv_ban, pub_ban, uid_ban = _ident()
    with tempfile.TemporaryDirectory() as td:
        srv = _load_srv(td, {
            "VoiceRoom": {"claims": {uid_ok: "h1", uid_ban: "h2"},
                          "members": [{"user_id": uid_ok}],
                          "banned": {uid_ban: {"display_name": "B"}},
                          "owner": uid_ok},
        })
        vr = "voice-voiceroom"
        # a) 无凭证匿名
        w = QWS("10.9.0.1"); w.push({"type": "join", "room": vr, "peer": "eve"}); w.push(None)
        out = _run_one(srv, w)
        assert any(o.get("error") == "voice-member-required" for o in out), out
        assert not any(o.get("type") == "joined" for o in out) and w.closed
        # b) 非成员但签名有效
        w = QWS("10.9.0.2"); w.push(_voice_join(vr, uid_out, pub_out, priv_out)); w.push(None)
        assert any(o.get("error") == "voice-member-required" for o in _run_one(srv, w))
        # c) 被封禁成员
        w = QWS("10.9.0.3"); w.push(_voice_join(vr, uid_ban, pub_ban, priv_ban)); w.push(None)
        assert any(o.get("error") == "voice-member-required" for o in _run_one(srv, w))
        # d) peer 与身份不匹配
        w = QWS("10.9.0.4"); w.push(_voice_join(vr, uid_ok, pub_ok, priv_ok, peer="Bob")); w.push(None)
        assert any(o.get("error") == "voice-member-required" for o in _run_one(srv, w))
        # e) 签名由别人私钥签
        w = QWS("10.9.0.5"); w.push(_voice_join(vr, uid_ok, pub_ok, priv_out)); w.push(None)
        assert any(o.get("error") == "voice-member-required" for o in _run_one(srv, w))
        # f) 过期时间戳
        w = QWS("10.9.0.6"); w.push(_voice_join(vr, uid_ok, pub_ok, priv_ok, ts=int(time.time()) - 9999)); w.push(None)
        assert any(o.get("error") == "voice-member-required" for o in _run_one(srv, w))
        # g) 合法成员 → joined
        w = QWS("10.9.0.7"); w.push(_voice_join(vr, uid_ok, pub_ok, priv_ok)); w.push(None)
        out = _run_one(srv, w)
        assert any(o.get("type") == "joined" for o in out), out


def test_signal_requires_join_and_no_cross_room_into_voice():
    priv_ok, pub_ok, uid_ok = _ident()
    with tempfile.TemporaryDirectory() as td:
        srv = _load_srv(td, {
            "VoiceRoom": {"claims": {uid_ok: "h1"},
                          "members": [{"user_id": uid_ok}], "banned": {}},
        })
        vr = "voice-voiceroom"

        async def scenario():
            v = QWS("10.9.1.1"); v.push(_voice_join(vr, uid_ok, pub_ok, priv_ok))
            tv = asyncio.create_task(srv._handle(v))
            a = QWS("10.9.1.2"); a.push({"type": "join", "room": "inbox-pa", "peer": "u-a"})
            ta = asyncio.create_task(srv._handle(a))
            b = QWS("10.9.1.3"); b.push({"type": "join", "room": "inbox-pb", "peer": "u-b"})
            tb = asyncio.create_task(srv._handle(b))
            await asyncio.sleep(0.08)
            # 1) 未 join 的连接直接发 signal 到 inbox-pa → 不应投递
            nj = QWS("10.9.1.4")
            nj.push({"type": "signal", "room": "inbox-pa", "data": {"type": "offer", "sdp": "v=0 fake"}})
            nj.push(None)
            await asyncio.create_task(srv._handle(nj))
            # 2) inbox 连接跨房向 voice-* 发 signal → 应被丢弃（V 不应收到）
            a.push({"type": "signal", "room": vr,
                    "data": {"gv": 1, "type": "offer", "to": "u-" + uid_ok, "sdp": "v=0 evil"}})
            # 3) inbox→inbox 跨房 signal 仍可用（1:1 主叫 offer 依赖）
            a.push({"type": "signal", "room": "inbox-pb", "data": {"type": "offer", "sdp": "v=0 to-b"}})
            await asyncio.sleep(0.12)
            outs = lambda ws: [json.loads(x) for x in ws.sent]
            assert any(o.get("type") == "joined" for o in outs(v)), outs(v)
            assert not any(o.get("type") == "signal" for o in outs(v)), outs(v)
            assert not any(o.get("type") == "signal" for o in outs(a)), outs(a)
            assert any(o.get("type") == "signal" and o.get("data", {}).get("sdp") == "v=0 to-b"
                       for o in outs(b)), outs(b)
            a.push(None); b.push(None); v.push(None)
            await asyncio.gather(tv, ta, tb, return_exceptions=True)

        asyncio.run(scenario())
