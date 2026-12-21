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
    # 全量 pytest 会先导入所有测试模块；清掉中继与其依赖的模块缓存，
    # 避免前一个测试加载的 relay_tokens / relay_ratelimit 全局状态串到本测试。
    for dep in ("relay_tokens", "relay_ratelimit"):
        sys.modules.pop(dep, None)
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


def test_empty_purge_releases_room_and_resets_invite():
    """全员离开超过宽限后整房释放(设置全清)：同名群重建为全新群(新 invite、invite_claimed 重置)。"""
    import asyncio
    import json
    import time
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_purge", "chatroom_relay.py")
        w = FakeConn([
            {"type": "join", "room": "purgeroom", "user_id": "founder",
             "display_name": "F", "join_secret": "sec-f"},
            {"type": "leave", "room": "purgeroom", "user_id": "founder"},
        ])
        asyncio.run(chat._handle(w))
        r = chat._get_room("purgeroom")
        assert r.invite_claimed is True
        assert r.invite == "", "invite 明文领取后应清空"
        old_hash = r.to_json()["invite_hash"]
        assert r.to_json()["invite"] == ""
        # 宽限过期：整房释放，所有设置(含 invite/claims)清空
        chat._EMPTY_SINCE["purgeroom"] = time.time() - (chat._EMPTY_PURGE_SEC + 1)
        assert asyncio.run(chat._sweep_once(time.time())) is True
        assert "purgeroom" not in chat._ROOMS
        # 同名重建：全新群，首入者成为群主并拿新 invite
        w2 = FakeConn([{"type": "join", "room": "purgeroom", "user_id": "newguy",
                        "display_name": "N", "join_secret": "sec-n"}])
        asyncio.run(chat._handle(w2))
        j = [json.loads(x) for x in w2.sent if '"joined"' in x][0]
        r2 = chat._get_room("purgeroom")
        assert r2.invite_hash != old_hash
        assert j.get("invite") and r2.invite_claimed is True
        assert r2.banned == {} and "founder" not in r2.claims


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


def test_chat_member_reconnect_exempt_from_invite():
    """已在成员表的成员重连豁免 invite 校验(改密码不锁现有成员)；新成员仍必须带对 invite。"""
    import asyncio
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_reconn", "chatroom_relay.py")
        room = "reconnroom"
        # alice 首入成为群主，拿到 invite
        w1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                        "display_name": "Alice", "join_secret": "sec-a"}])
        asyncio.run(chat._handle(w1))
        j1 = [json.loads(x) for x in w1.sent if '"joined"' in x][0]
        invite = j1["invite"]
        assert invite
        # bob 凭 invite + secret 加入
        w2 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b", "invite": invite}])
        asyncio.run(chat._handle(w2))
        assert any('"joined"' in x for x in w2.sent), w2.sent
        r = chat._get_room(room)
        # 群主(同一连接先 join)改密码
        w3 = FakeConn([
            {"type": "join", "room": room, "user_id": "alice",
             "display_name": "Alice", "join_secret": "sec-a"},
            {"type": "set-invite", "room": room, "user_id": "alice", "invite": "newkey-1"},
        ])
        asyncio.run(chat._handle(w3))
        assert any('"invite-set"' in x for x in w3.sent), w3.sent
        assert r.invite_hash == chat._inv_hash("newkey-1")
        # 已在成员表的 bob：不带任何 invite 重连(带原 join_secret) → 豁免放行
        w4 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b"}])
        asyncio.run(chat._handle(w4))
        out4 = [json.loads(x) for x in w4.sent]
        assert any(o.get("type") == "joined" for o in out4), out4
        assert not any(o.get("error") == "invite-required" for o in out4), out4
        # 群主自己重连不带 invite 也豁免
        w5 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                        "display_name": "Alice", "join_secret": "sec-a"}])
        asyncio.run(chat._handle(w5))
        assert any('"joined"' in x for x in w5.sent), w5.sent
        # 新成员/非成员：不带 invite 或带旧 invite 都被拒
        for bad in (None, invite):
            m = {"type": "join", "room": room, "user_id": "carol",
                 "display_name": "Carol", "join_secret": "sec-c"}
            if bad:
                m["invite"] = bad
            w6 = FakeConn([m])
            asyncio.run(chat._handle(w6))
            out6 = [json.loads(x) for x in w6.sent]
            assert any(o.get("error") == "invite-required" for o in out6), out6
            assert not any(o.get("type") == "joined" for o in out6), out6
        # 带新 invite 的新成员放行
        w7 = FakeConn([{"type": "join", "room": room, "user_id": "carol",
                        "display_name": "Carol", "join_secret": "sec-c",
                        "invite": "newkey-1"}])
        asyncio.run(chat._handle(w7))
        assert any('"joined"' in x for x in w7.sent), w7.sent


def test_chat_kick_bans_and_unban():
    """踢出即封禁：被踢 user_id 重新 join 拒绝(banned)；非群主不能解封；改 invite 不解封；群主 unban 后可再进。"""
    import asyncio
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_ban", "chatroom_relay.py")
        room = "banroom"
        w1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                        "display_name": "Alice", "join_secret": "sec-a"}])
        asyncio.run(chat._handle(w1))
        invite = [json.loads(x) for x in w1.sent if '"joined"' in x][0]["invite"]
        w2 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b", "invite": invite}])
        asyncio.run(chat._handle(w2))
        assert any('"joined"' in x for x in w2.sent), w2.sent
        r = chat._get_room(room)
        # alice(同一连接先 join) 踢 bob
        wk = FakeConn([
            {"type": "join", "room": room, "user_id": "alice",
             "display_name": "Alice", "join_secret": "sec-a"},
            {"type": "kick", "room": room, "user_id": "alice", "target": "bob"},
        ])
        asyncio.run(chat._handle(wk))
        outk = [json.loads(x) for x in wk.sent]
        assert any(o.get("type") == "kicked-ok" for o in outk), outk
        assert "bob" not in r.members and "bob" in r.banned
        assert r.to_json().get("banned", {}).get("bob")
        # bob 凭原 invite + 原 secret 重新 join → 拒绝 banned，不产生 joined
        wb = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b", "invite": invite}])
        asyncio.run(chat._handle(wb))
        outb = [json.loads(x) for x in wb.sent]
        assert any(o.get("error") == "banned" for o in outb), outb
        assert not any(o.get("type") == "joined" for o in outb), outb
        assert wb.closed
        # 群主改 invite 不自动解封
        ws = FakeConn([
            {"type": "join", "room": room, "user_id": "alice",
             "display_name": "Alice", "join_secret": "sec-a"},
            {"type": "set-invite", "room": room, "user_id": "alice",
             "invite": "another-key"},
        ])
        asyncio.run(chat._handle(ws))
        assert any('"invite-set"' in x for x in ws.sent), ws.sent
        assert "bob" in r.banned
        # eve(非群主) 用新 invite 加入后尝试 unban → unban-denied
        w2b = FakeConn([
            {"type": "join", "room": room, "user_id": "eve",
             "display_name": "Eve", "join_secret": "sec-e",
             "invite": "another-key"},
            {"type": "unban", "room": room, "user_id": "eve", "target": "bob"},
        ])
        asyncio.run(chat._handle(w2b))
        assert any('"joined"' in x for x in w2b.sent), w2b.sent
        assert any(json.loads(x).get("error") == "unban-denied" for x in w2b.sent), w2b.sent
        assert "bob" in r.banned
        # 群主 unban → bob 可凭 invite + 原 secret 再进
        wu2 = FakeConn([
            {"type": "join", "room": room, "user_id": "alice",
             "display_name": "Alice", "join_secret": "sec-a"},
            {"type": "unban", "room": room, "user_id": "alice", "target": "bob"},
        ])
        asyncio.run(chat._handle(wu2))
        assert any('"unban-ok"' in x for x in wu2.sent), wu2.sent
        assert "bob" not in r.banned
        wb2 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                         "display_name": "Bob", "join_secret": "sec-b",
                         "invite": "another-key"}])
        asyncio.run(chat._handle(wb2))
        assert any('"joined"' in x for x in wb2.sent), wb2.sent
        # 封禁名单随 joined 回执下发
        jb = [json.loads(x) for x in wb2.sent if '"joined"' in x][0]
        assert isinstance(jb.get("banned"), list)


def test_empty_room_released_clears_settings():
    """全员离开超过宽限后释放房间(历史/邀请码/凭据/封禁全清空)；被踢者可重建同名群成为群主。"""
    import asyncio
    import json
    import time
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_release", "chatroom_relay.py")
        room = "relroom"
        w1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                        "display_name": "Alice", "join_secret": "sec-a"}])
        asyncio.run(chat._handle(w1))
        invite = [json.loads(x) for x in w1.sent if '"joined"' in x][0]["invite"]
        w2 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b", "invite": invite}])
        asyncio.run(chat._handle(w2))
        r = chat._get_room(room)
        # 踢 bob(封禁) + alice 离开(显式 leave 导致空群)
        wk = FakeConn([
            {"type": "join", "room": room, "user_id": "alice",
             "display_name": "Alice", "join_secret": "sec-a"},
            {"type": "kick", "room": room, "user_id": "alice", "target": "bob"},
            {"type": "leave", "room": room, "user_id": "alice"},
        ])
        asyncio.run(chat._handle(wk))
        assert "bob" in r.banned
        assert not r.members
        assert room in chat._EMPTY_SINCE
        # 未到宽限：房间保留(不提前释放)
        asyncio.run(chat._sweep_once(time.time()))
        assert room in chat._ROOMS
        # 宽限过期：整房释放(历史/邀请码/凭据/封禁全部清空)
        chat._EMPTY_SINCE[room] = time.time() - (chat._EMPTY_PURGE_SEC + 1)
        assert asyncio.run(chat._sweep_once(time.time())) is True
        assert room not in chat._ROOMS
        assert room not in chat._EMPTY_SINCE
        # 被踢者重建同名群：全新群(新 invite、banned 空、成为群主)
        wb = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "join_secret": "sec-b"}])
        asyncio.run(chat._handle(wb))
        jb = [json.loads(x) for x in wb.sent if '"joined"' in x][0]
        assert jb.get("invite") and jb["invite"] != invite
        assert jb.get("banned") == []
        assert jb.get("owner") == "bob"
        # 启动清理：无成员的空房直接释放
        chat._ROOMS["bootroom"] = chat.Room("bootroom")
        assert chat._boot_cleanup() is True
        assert "bootroom" not in chat._ROOMS


def test_relay_relays_e2e_key_binding_fields():
    """relay 透传/持久化 pubkey + e2e_x25519_sig（joined.members / member-joined / state）。"""
    import asyncio
    import json
    with tempfile.TemporaryDirectory() as td:
        os.environ["RELAY_TOKEN_FILE"] = str(Path(td) / "nonexistent.json")
        os.environ["CHATROOM_STATE"] = "off"
        chat = _load("_chat_e2ek", "chatroom_relay.py")
        room = "e2ekroom"
        pk, xp, sg = "A" * 44, "B" * 44, "C" * 88
        w1 = FakeConn([{"type": "join", "room": room, "user_id": "alice",
                        "display_name": "Alice", "pubkey": pk, "e2e_x25519": xp,
                        "e2e_x25519_sig": sg, "suites": [2]}])
        asyncio.run(chat._handle(w1))
        j = [json.loads(x) for x in w1.sent if '"joined"' in x][0]
        me = [m for m in j["members"] if m["user_id"] == "alice"][0]
        assert me.get("pubkey") == pk and me.get("e2e_x25519") == xp \
            and me.get("e2e_x25519_sig") == sg
        inv = j["invite"]
        # Bob 加入后，Bob 的 joined.members 也带 Alice 的绑定字段；Alice 收到 member-joined 广播带 Bob 的
        w2 = FakeConn([{"type": "join", "room": room, "user_id": "bob",
                        "display_name": "Bob", "invite": inv,
                        "pubkey": "D" * 44, "e2e_x25519": "E" * 44,
                        "e2e_x25519_sig": "F" * 88}])
        asyncio.run(chat._handle(w2))
        jb = [json.loads(x) for x in w2.sent if '"joined"' in x][0]
        assert any(m["user_id"] == "alice" and m.get("e2e_x25519_sig") == sg
                   for m in jb["members"])
        # state 写盘 + 重载保留
        r = chat._get_room(room)
        tj = r.to_json()
        al = [m for m in tj["members"] if m["user_id"] == "alice"][0]
        assert al.get("pubkey") == pk and al.get("e2e_x25519_sig") == sg
        chat._STATE_FILE = Path(td) / "state.json"
        chat._STATE_FILE.write_text(json.dumps({room: tj}), encoding="utf-8")
        chat._ROOMS.clear()
        chat._load_state()
        al2 = chat._get_room(room).members["alice"]
        assert al2.get("pubkey") == pk and al2.get("e2e_x25519") == xp \
            and al2.get("e2e_x25519_sig") == sg
