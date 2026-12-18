"""方案1（无账号、零配置）回归测试（2026-12-19）。

覆盖：
  - relay_ratelimit：join 频率 / 并发连接数 / 释放
  - chatroom Room 默认 invite + 首入者放行判断
  - 默认 token 校验开放（无 _ACCESS_TOKEN、无 token 表）
"""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent


def _load(name: str, fname: str, env: dict[str, str] | None = None):
    td = tempfile.mkdtemp(prefix="scheme1_")
    for k, v in (env or {}).items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(name, ROOT / fname)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeWS:
    def __init__(self, ip: str = "1.2.3.4"):
        self.remote_address = (ip, 12345)


# ---------- relay_ratelimit ----------
def test_ratelimit_join_frequency():
    rl = _load("_rl_freq", "relay_ratelimit.py",
               {"RELAY_JOIN_WINDOW_SEC": "60", "RELAY_JOIN_MAX": "3", "RELAY_CONN_MAX_PER_IP": "100"})
    ws = FakeWS("10.0.0.1")
    for _ in range(3):
        ok, why = rl.allow_join(ws)
        assert ok is True
    ok, why = rl.allow_join(ws)
    assert ok is False and "频繁" in why
    # 另一 IP 不受影响
    assert rl.allow_join(FakeWS("10.0.0.2"))[0] is True


def test_ratelimit_conn_cap_and_release():
    rl = _load("_rl_conn", "relay_ratelimit.py",
               {"RELAY_JOIN_WINDOW_SEC": "60", "RELAY_JOIN_MAX": "100", "RELAY_CONN_MAX_PER_IP": "2"})
    a, b, c = FakeWS("10.0.0.3"), FakeWS("10.0.0.3"), FakeWS("10.0.0.3")
    rl.acquire(a)
    rl.acquire(b)
    assert rl.allow_join(c)[0] is False  # 已达 2 连接
    rl.release(a)
    assert rl.allow_join(c)[0] is True   # 释放后可加入


# ---------- 强制邀请码 ----------
def test_room_auto_invite_and_founder():
    # 用临时 token 表环境加载服务端，避免污染真实文件
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_invite", "chatroom_relay.py")
        r = chat.Room("testroom")
        assert r.invite, "新房应自动生成 invite"
        assert len(r.invite) >= 8
        assert r.invite_hash
        # 首入者判断：无群主即 founder
        assert not r.owner, "新房无群主"
        # 持久化只留哈希：to_json 不含 invite 明文
        data = r.to_json()
        assert data["invite"] == "" and data["invite_hash"] == r.invite_hash
        assert r.invite not in __import__("json").dumps(data, ensure_ascii=False)


def test_invite_claimed_survives_empty_purge():
    """空房清理后 invite 保留且 invite_claimed 不回退：不能靠输房间名重新领码。"""
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_purge", "chatroom_relay.py")
        r = chat.Room("purgeroom")
        assert r.invite_claimed is False, "新房邀请码未领取"
        # 模拟首入者领取
        r.invite_claimed = True
        r.owner = "founder"
        # 空房清理（owner 重置，invite_claimed 必须保留）
        chat._purge_empty_room_history(r)
        assert r.owner == ""
        assert r.invite_hash, "invite 哈希应保留"
        assert r.invite_claimed is True, "invite_claimed 不能在空房清理后回退"
        # 持久化再恢复：老字段兼容 + 新字段保留
        data = r.to_json()
        assert data["invite_claimed"] is True
        assert data["invite_hash"] == r.invite_hash and data["invite"] == ""


def test_default_l4_token_file_not_loaded(monkeypatch):
    """即使默认 l4_token 文件存在（web 登录令牌），中继也不该读它。"""
    with tempfile.TemporaryDirectory() as td:
        fake_home = Path(td)
        token_file = fake_home / ".local" / "share" / "aureon" / "l4_token"
        token_file.parent.mkdir(parents=True)
        token_file.write_text("web-login-token-should-not-gate-relay", encoding="utf-8")
        monkeypatch.setenv("HOME", str(fake_home))
        for k in ("SECUREDM_TOKEN_FILE", "TOKEN_FILE", "L4_TOKEN"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("RELAY_TOKEN_FILE", str(Path(td) / "nonexistent_relay.json"))
        sys.modules.pop("relay_tokens", None)
        rt = _load("relay_tokens", "relay_tokens.py")
        sys.modules["relay_tokens"] = rt
        for name, fname in (("_ws_home", "ws_signal_server.py"), ("_chat_home", "chatroom_relay.py")):
            srv = _load(name, fname)
            assert srv._ACCESS_TOKEN == "", f"{fname} 不应加载默认 l4_token 文件"
            assert srv._token_ok("") is True


def test_default_token_auth_open():
    """方案1默认：无 _ACCESS_TOKEN、无 token 表 → 所有 token 放行。"""
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        sys.modules.pop("relay_tokens", None)
        rt = _load("relay_tokens", "relay_tokens.py")
        sys.modules["relay_tokens"] = rt
        for name, fname in (("_ws_open", "ws_signal_server.py"), ("_chat_open", "chatroom_relay.py")):
            srv = _load(name, fname)
            srv._ACCESS_TOKEN = ""
            assert srv._token_ok("") is True
            assert srv._token_ok("anything") is True


# ---------- F2: read/members 需已加入该群 ----------
class FakeConn(FakeWS):
    def __init__(self, msgs, ip="10.0.0.5"):
        super().__init__(ip)
        self.sent = []
        self._msgs = msgs
        self.closed = False

    async def send(self, s):
        self.sent.append(s)

    async def close(self, code=1000, reason=""):
        self.closed = True

    def __aiter__(self):
        async def gen():
            import json as _j
            for m in self._msgs:
                yield _j.dumps(m)
        return gen()


def test_ratelimit_signal():
    rl = _load("_rl_sig", "relay_ratelimit.py",
               {"RELAY_SIGNAL_WINDOW_SEC": "10", "RELAY_SIGNAL_MAX": "3"})
    ws = FakeWS("10.0.0.9")
    assert rl.allow_signal(ws) is True
    assert rl.allow_signal(ws) is True
    assert rl.allow_signal(ws) is True
    assert rl.allow_signal(ws) is False
    assert rl.allow_signal(FakeWS("10.0.0.10")) is True


def test_chat_read_members_requires_membership():
    import asyncio
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_mem", "chatroom_relay.py")
        room = chat._get_room("roomA")
        room.members["alice"] = {"display_name": "Alice", "is_bot": False,
                                  "conn": None, "last_seen": 0, "online": True}
        room.add_msg("alice", "Alice", {"kind": "text", "text": "secret"}, [], "", "")
        # 未 join 的陌生连接：read/members 得到空
        ws = FakeConn([{"type": "read", "room": "roomA", "since_seq": 0},
                       {"type": "members", "room": "roomA"}])
        asyncio.run(chat._handle(ws))
        hist = [json.loads(x) for x in ws.sent if '"history"' in x]
        mem = [json.loads(x) for x in ws.sent if '"members"' in x]
        assert hist and hist[0]["msgs"] == [] and hist[0]["last_seq"] == 0
        assert mem and mem[0]["members"] == []
        # 已 join 进入的成员：可读
        ws2 = FakeConn([{"type": "join", "room": "roomA", "user_id": "bob",
                         "display_name": "Bob"},
                        {"type": "read", "room": "roomA", "since_seq": 0},
                        {"type": "members", "room": "roomA"}])
        asyncio.run(chat._handle(ws2))
        hist2 = [json.loads(x) for x in ws2.sent if '"history"' in x]
        mem2 = [json.loads(x) for x in ws2.sent if '"members"' in x]
        assert hist2 and any(m["body"]["text"] == "secret" for m in hist2[0]["msgs"])
        assert mem2 and any(m["user_id"] == "alice" for m in mem2[0]["members"])


def test_chat_join_secret_blocks_userid_hijack():
    """同 user_id 重连必须出示首入时 join_secret 的 sha256；否则拒绝且不顶掉旧连接/不进入成员表。"""
    import asyncio
    import hashlib
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_claim", "chatroom_relay.py")
        room = "claimroom"
        ws1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                         "display_name": "Alice", "join_secret": "sec-alice"}])
        asyncio.run(chat._handle(ws1))
        j1 = [json.loads(x) for x in ws1.sent if '"joined"' in x]
        assert j1, ws1.sent
        invite = j1[0]["invite"]
        r = chat._get_room(room)
        assert r.claims["alice"] == hashlib.sha256(b"sec-alice").hexdigest()
        # 攻击者：不带/带错 join_secret → user_id-taken；不产生 joined，也不 error=replaced
        for bad in (None, "guess-secret"):
            msg = {"type": "join", "room": room, "user_id": "alice",
                   "display_name": "Eve", "invite": invite}
            if bad is not None:
                msg["join_secret"] = bad
            wsx = FakeConn([msg])
            asyncio.run(chat._handle(wsx))
            out = [json.loads(x) for x in wsx.sent]
            assert any(o.get("error") == "user_id-taken" for o in out), out
            assert not any(o.get("type") == "joined" for o in out), out
            assert wsx.closed
        # 本人带原 secret 重连 → 放行
        ws2 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                         "display_name": "Alice", "invite": invite,
                         "join_secret": "sec-alice"}])
        asyncio.run(chat._handle(ws2))
        assert any('"joined"' in x for x in ws2.sent), ws2.sent
        # 成员离开后 claim 仍保留：空窗期也不能被陌生人用该 user_id 抢占
        r.members.pop("alice", None)
        ws3 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                         "display_name": "Eve", "invite": invite, "join_secret": "guess"}])
        asyncio.run(chat._handle(ws3))
        assert any('"user_id-taken"' in x for x in ws3.sent), ws3.sent


def test_relay_invite_stored_as_hash_only():
    """state/to_json 不含 invite 明文(仅 hash)；join 校验用 hash；旧 state 明文 invite 可迁移。"""
    import asyncio
    import hashlib
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_invh", "chatroom_relay.py")
        room = "invhroom"
        ws1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                         "display_name": "Alice"}])
        asyncio.run(chat._handle(ws1))
        j = [json.loads(x) for x in ws1.sent if '"joined"' in x][0]
        inv = j.get("invite")
        assert inv and j.get("has_invite") is True
        r = chat._get_room(room)
        assert r.invite == ""  # 明文领取一次后即清空
        assert r.invite_hash == hashlib.sha256(inv.encode()).hexdigest()
        tj = r.to_json()
        assert tj.get("invite") == "" and tj.get("invite_hash") == r.invite_hash
        assert inv not in json.dumps(tj, ensure_ascii=False)
        # 后来者带正确 invite → 放行；带错 → invite-required
        for good in (True, False):
            w = FakeConn([{"type": "join", "room": room, "user_id": "bob" if good else "eve",
                           "display_name": "X", "invite": inv if good else "wrong"}])
            asyncio.run(chat._handle(w))
            out = [json.loads(x) for x in w.sent]
            assert any(o.get("type") == "joined" for o in out) is good, out
        # 旧 state 明文 invite 迁移成 hash
        r2 = chat.Room("oldroom")
        r2.invite = "legacy-plain"
        r2.invite_hash = ""
        loaded = r2.to_json()
        loaded["invite"] = "legacy-plain"
        # 模拟 _load_state 迁移逻辑
        old_inv = loaded.get("invite", "")
        h = loaded.get("invite_hash") or chat._inv_hash(old_inv)
        assert h == hashlib.sha256(b"legacy-plain").hexdigest()


def test_relay_drops_mentions_metadata():
    """post 带 mentions 时中继不存储也不广播 mentions。"""
    import asyncio
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_nom", "chatroom_relay.py")
        room = "nomroom"
        ws = FakeConn([{"type": "join", "room": room, "user_id": "alice", "display_name": "Alice"},
                       {"type": "post", "room": room, "user_id": "alice", "display_name": "Alice",
                        "body": {"kind": "text", "text": "hi"},
                        "mentions": ["@seat-x", "secret-handle"]}])
        asyncio.run(chat._handle(ws))
        msgs = [json.loads(x) for x in ws.sent if '"type": "msg"' in x]
        assert msgs, ws.sent
        assert "mentions" not in msgs[0], msgs[0]
        h = chat._get_room(room).history
        assert h and "mentions" not in h[0], h[0]
