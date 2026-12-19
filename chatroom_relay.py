"""chatroom_relay.py — Agent-First OS 3.B 群聊中继(群 + 服务器定序 + 成员 + 历史)

在 ws_signal_server(纯转发、无状态、人走群消)基础上,按 3.B 群聊设计惯例扩展为
**群聊群服务器**。与 ws_signal_server 共用传输与令牌校验，另加群与历史。

与 ws_signal_server 的本质差异:
  - signal_server 是**通话信令 relay**:群={peer:conn} 即时映射,消息不存、不定序,人走群消。
  - chatroom_relay 是**群聊消息中继**:群**持久**(本进程内存 + 可选 JSON 落盘),
    每条消息分配**服务器单调序号 seq**(Matrix stream ordering / Discord snowflake 同思路,
    单中继即全序权威,不上向量钟/CRDT),支持 `read since_seq` 增量拉历史。

3.B 核心规则(本服务器落实的部分):
  - **服务器定序**:seq 由服务器在收信时分配,客户端乐观回显 + reconcile。
  - **服务器只存密文/不验证签名**:签名验真在客户端做(身份=user_id=Ed25519指纹)。
    服务器只负责定序、广播、存历史,**不知明文、不碰密钥**(为后续 E2E 群钥留位)。
  - **成员管理**:join/leave/members;在线状态 heartbeat 30s/离线 90s + 宽限期。

协议(JSON 文本帧,token 认证同 l4_token):
  C→S {"type":"join","room":..,"user_id":..,"display_name":..,"token":..,"is_bot":bool,"invite":..,
       "e2e_pub":..,"e2e_x25519":..,"suites":[1,2]}
  S→C {"type":"joined","room":..,"user_id":..,"owner":..,
       "members":[{user_id,display_name,is_bot,online,e2e_pub,e2e_x25519,suites}],"last_seq":N}
  S→广播 {"type":"member-joined"/"member-left","user_id":..,"display_name":..,
          "e2e_pub":..,"e2e_x25519":..,"suites":[..]}
  C→S {"type":"post","room":..,"user_id":..,"display_name":..,"body":{...},"mentions":[uid],"to_user_id":..}
  S→广播 {"type":"msg","room":..,"seq":N,"user_id":..,"display_name":..,"ts":..,"body":{...},"mentions":[..]}
       (若带 to_user_id → 只定向投递给该成员的 conn,仍分配 seq 存 history;目标离线则只存 history)
  C→S {"type":"set-invite","room":..,"user_id":..,"invite":..}   # 仅 owner;回 {"type":"invite-set"}
  C→S {"type":"revoke-invite","room":..,"user_id":..}           # 仅 owner;回 {"type":"invite-revoked"}
  C→S {"type":"transfer","room":..,"user_id":..,"target":..}    # 仅群主转让;广播 owner-changed
  C→S {"type":"leave","room":..,"user_id":..} → 移除成员;若离开者是群主则释放/传给在场下一人
       广播 member-left(+ 可能 owner-changed)
  C→S {"type":"read","room":..,"since_seq":N}   # 拉历史(增量)
  S→C {"type":"history","room":..,"msgs":[...],"last_seq":M}
  C→S {"type":"members","room":..} → {"type":"members","members":[...]}
  C→S {"type":"ping"} → {"type":"pong"}

监听 0.0.0.0:18811(token 守门)。部署 VPS,经 nginx 反代 WSS(后续)。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

import websockets
from websockets.asyncio.server import serve, ServerConnection

sys.path.insert(0, str(Path(__file__).resolve().parent))
import relay_tokens as rt_tokens  # noqa: E402  (一机一 token 表；无账号)
import relay_ratelimit as ratelimit  # noqa: E402  (per-IP 限流；方案1滥用防护)

WS_HOST = os.environ.get("CHATROOM_HOST", "0.0.0.0")
WS_PORT = int(os.environ.get("CHATROOM_PORT", "18811"))


def _token_file_path() -> Path:
    """令牌文件路径:优先环境变量,回退用户目录默认位置。

    start.cmd / start-securedm.cmd 会设 SECUREDM_TOKEN_FILE / TOKEN_FILE 指定
    独立实例的令牌;两个变量都支持,SECUREDM_TOKEN_FILE 优先。
    """
    for _env in ("SECUREDM_TOKEN_FILE", "TOKEN_FILE"):
        _v = (os.environ.get(_env) or "").strip()
        if _v:
            return Path(_v).expanduser()
    return Path.home() / ".local" / "share" / "aureon" / "l4_token"


_TOKEN_FILE = _token_file_path()


def _default_state_path() -> Path | None:
    """未设 CHATROOM_STATE 时也落盘,避免中继重启后后进群的人看不到早先消息。
    设 CHATROOM_STATE=0 / off / none 可显式关闭。"""
    raw = os.environ.get("CHATROOM_STATE", "").strip()
    if raw.lower() in ("0", "off", "none", "false", "no"):
        return None
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".local" / "share" / "aureon" / "chatroom_state.json"


_STATE_FILE = _default_state_path()
_MAX_HISTORY = int(os.environ.get("CHATROOM_MAX_HISTORY", "500"))
# 小群策略:中继对每条密文做 O(n) 扇出。
# 默认 ≤30:文字仍轻松;叠加语音频道/出镜后网状或 SFU 压力更可控(50 对媒体偏高)。
_MAX_MEMBERS = int(os.environ.get("CHATROOM_MAX_MEMBERS", "30"))
# 离线成员超过此时长则从群移除;群无人后释放整个房间(历史/邀请码/凭据/封禁全部清空)。
_OFFLINE_DROP_SEC = int(os.environ.get("CHATROOM_OFFLINE_DROP_SEC", "90"))
_EMPTY_PURGE_SEC = int(os.environ.get("CHATROOM_EMPTY_PURGE_SEC", "30"))
# room_id -> 变为空群的时间戳;0=当前非空
_EMPTY_SINCE: dict[str, float] = {}


def _token() -> str:
    """方案1：只在显式配置时才启用令牌校验，默认完全开放。

    不再回退读 ~/.local/share/aureon/l4_token —— 那是 web 登录令牌，
    不是中继鉴权凭据；隐式读取会让"去掉 L4_TOKEN"后仍在校验，导致 401。
    运维增强：显式设 SECUREDM_TOKEN_FILE / TOKEN_FILE 指向专用令牌文件，
    或设 L4_TOKEN，才启用校验。
    """
    explicit = ""
    for _env in ("SECUREDM_TOKEN_FILE", "TOKEN_FILE"):
        _v = (os.environ.get(_env) or "").strip()
        if _v:
            explicit = _v
            break
    if explicit:
        p = Path(explicit).expanduser()
        try:
            if p.is_file():
                return p.read_text(encoding="utf-8").strip()
        except Exception:  # noqa: BLE001
            pass
    return os.environ.get("L4_TOKEN", "")


_ACCESS_TOKEN = _token()


def _token_ok(supplied: str) -> bool:
    """令牌校验（方案1：普通用户零配置，默认完全开放）。

    普通用户：不设 _ACCESS_TOKEN、不建 token 表 → 直接放行，用户无需任何 token。
    运维增强：只有显式配置了 _ACCESS_TOKEN 或 RELAY_TOKEN_FILE 表文件时才校验，
    供管理员 / 远程 peer / 机器人做可选的可吊销鉴权。滥用防护由强制群邀请码、
    per-IP 限流、语音服务端身份计费承担（见本文件顶部说明）。
    """
    # 是否启用校验：设了 _ACCESS_TOKEN 或 token 表文件存在即启用。
    # 不能用"表里有 token"判断——把最后一个 token revoke 后表会变空，
    # 那时若退化成开放，等于吊销失效（安全漏洞）。
    try:
        table_enabled = rt_tokens.token_file_path().is_file()
    except Exception:  # noqa: BLE001
        table_enabled = False
    if not _ACCESS_TOKEN and not table_enabled:
        return True  # 无校验配置：保持旧的开放行为（本机测试用）
    supplied = str(supplied or "").strip()
    if not supplied:
        return False
    if _ACCESS_TOKEN:
        try:
            import hmac
            if hmac.compare_digest(supplied, _ACCESS_TOKEN):
                return True
        except Exception:  # noqa: BLE001
            pass
    if table_enabled:
        try:
            return rt_tokens.is_valid(supplied)
        except Exception:  # noqa: BLE001
            return False
    return False


def _inv_hash(s: str) -> str:
    """邀请码只以 sha256 形式保存；明文不落 state、不回显。"""
    return hashlib.sha256(s.encode("utf-8")).hexdigest() if s else ""


class Room:
    """一个群聊群:成员 + 单调序号 + 消息历史。"""

    def __init__(self, room_id: str) -> None:
        self.room_id = room_id
        # user_id -> {display_name, is_bot, conn, last_seen, online}
        self.members: dict[str, dict] = {}
        self.seq = 0  # 服务器单调序号(最后分配的)
        self.history: list[dict] = []  # [{seq,user_id,display_name,ts,body,pubkey,sig}]
        # 方案1(强制邀请码)：新群自动生成入门密钥，防止公网开放群被陌生人占用。
        # 首入者(群主)放行并在 joined 回执里拿到明文；后来者必须带对。
        # 群主可用 set-invite 改成自定义值；revoke-invite 显式清空才变开放群。
        # 邀请码只存哈希(invite_hash 落 state)；明文 invite 仅首入者领取一次后即清空。
        _inv0 = secrets.token_urlsafe(6)
        self.invite: str = _inv0
        self.invite_hash: str = _inv_hash(_inv0)
        # 邀请码是否已被首入者领取(首入者=群主,拿 invite 明文)。
        # 仅在同一房间对象生命周期内有效：所有成员离开超过宽限后整个房间被释放
        # (历史/邀请码/凭据/封禁全部清空)，同名群再被 join 时按全新群重建。
        self.invite_claimed: bool = False
        self.owner: str = ""   # 群主 user_id:当前在场成员中首位加入者;离开即释放(空群不长期占坑)
        self.muted: set[str] = set()  # 群主禁言的 user_id
        # 身份凭据(防同 user_id 顶号/冒名):user_id -> sha256(join_secret)。
        # 首次入群登记；之后同 user_id 必须出示同一 secret 才能 join(含离线后重连)。
        # 与成员表分离保存:成员离开后仍保留,防止身份空窗期被陌生人抢占
        # (所有成员离开并释放房间后随房间一起清空)。
        self.claims: dict[str, str] = {}
        # 封禁名单:被群主踢出的 user_id -> {display_name, ts}。持久化(随房间释放而清空)。
        # 封禁期间 join 直接拒绝(error=banned);仅群主 unban 解除;改/清 invite 不自动解封。
        self.banned: dict[str, dict] = {}

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def add_msg(self, user_id: str, display_name: str, body: dict, mentions: list[str],
                pubkey: str = "", sig: str = "") -> dict:
        # 元数据最小化(2026-12-19):中继不再存/转 mentions(客户端不消费;正文已 E2E 加密)。
        m = {
            "seq": self.next_seq(),
            "user_id": user_id,
            "display_name": display_name,
            "ts": int(time.time() * 1000),
            "body": body,
            # 透传签名材料:服务器只定序转发、不验签(验签在客户端,3.B 身份=公钥)
            "pubkey": pubkey,
            "sig": sig,
        }
        self.history.append(m)
        if len(self.history) > _MAX_HISTORY:
            self.history = self.history[-_MAX_HISTORY:]
        return m

    def member_list(self) -> list[dict]:
        out = []
        for uid, m in self.members.items():
            ent = {
                "user_id": uid,
                "display_name": m["display_name"],
                "is_bot": bool(m.get("is_bot")),
                "online": bool(m.get("online")),
            }
            # E2E 透传字段:仅当成员 join 时带了才带出(旧客户端不受影响)。
            # relay 不解析其内容,纯管道。
            if m.get("e2e_pub"):
                ent["e2e_pub"] = m["e2e_pub"]
            if m.get("e2e_x25519"):
                ent["e2e_x25519"] = m["e2e_x25519"]
            if m.get("pubkey"):
                ent["pubkey"] = m["pubkey"]
            if m.get("e2e_x25519_sig"):
                ent["e2e_x25519_sig"] = m["e2e_x25519_sig"]
            if m.get("suites"):
                ent["suites"] = m["suites"]
            if uid in self.muted:
                ent["muted"] = True
            out.append(ent)
        return out

    def banned_list(self) -> list[dict]:
        return [{"user_id": uid, "display_name": (v or {}).get("display_name", uid)}
                for uid, v in self.banned.items()]

    def to_json(self) -> dict:
        return {"room_id": self.room_id, "seq": self.seq, "history": self.history,
                "invite": "", "invite_hash": self.invite_hash,
                "invite_claimed": self.invite_claimed, "owner": self.owner,
                "muted": sorted(self.muted), "claims": self.claims,
                "banned": self.banned,
                "members": [{k: v for k, v in m.items() if k not in ("conn",)} | {"user_id": uid}
                            for uid, m in self.members.items()]}


# room_id -> Room
_ROOMS: dict[str, Room] = {}
# conn -> (room_id, user_id)
_CONN_META: dict[ServerConnection, tuple[str, str]] = {}


def _get_room(room_id: str) -> Room:
    return _ROOMS.setdefault(room_id, Room(room_id))


def _pick_next_owner(room: "Room", exclude: str = "") -> str:
    """在场成员里挑下一位群主(插入序);无人则空串。"""
    for uid in room.members:
        if uid != exclude:
            return uid
    return ""


async def _on_member_removed(room: "Room", left_uid: str) -> dict | None:
    """成员离开后处理群主:离开者是群主则释放;有人在则传给下一位,空群清空。
    返回需广播的 owner-changed 事件,无需则 None。"""
    if room.owner != left_uid:
        # 若持久态里群主已不在成员列表(历史脏数据),顺手清掉
        if room.owner and room.owner not in room.members:
            room.owner = _pick_next_owner(room)
            if room.owner:
                return {
                    "type": "owner-changed",
                    "room": room.room_id,
                    "owner": room.owner,
                    "from": left_uid,
                    "display_name": room.members[room.owner].get("display_name", room.owner),
                    "reason": "reassign",
                }
            return {
                "type": "owner-changed",
                "room": room.room_id,
                "owner": "",
                "from": left_uid,
                "reason": "released",
            }
        return None
    nxt = _pick_next_owner(room)
    prev = room.owner
    room.owner = nxt
    if nxt:
        return {
            "type": "owner-changed",
            "room": room.room_id,
            "owner": nxt,
            "from": prev,
            "display_name": room.members[nxt].get("display_name", nxt),
            "reason": "left",
        }
    return {
        "type": "owner-changed",
        "room": room.room_id,
        "owner": "",
        "from": prev,
        "reason": "released",
    }


async def _send(conn: ServerConnection, msg: dict) -> bool:
    try:
        await conn.send(json.dumps(msg, ensure_ascii=False))
        return True
    except Exception:  # noqa: BLE001
        return False


async def _broadcast(room: Room, msg: dict, exclude: ServerConnection | None = None) -> None:
    text = json.dumps(msg, ensure_ascii=False)
    for uid, m in list(room.members.items()):
        conn = m.get("conn")
        if conn is None or (exclude is not None and conn is exclude):
            continue
        try:
            await conn.send(text)
        except Exception:  # noqa: BLE001
            pass


def _note_room_occupancy(room: "Room") -> None:
    if room.members:
        _EMPTY_SINCE.pop(room.room_id, None)
    else:
        _EMPTY_SINCE.setdefault(room.room_id, time.time())


def _save_state() -> None:
    if not _STATE_FILE:
        return
    try:
        data = {rid: r.to_json() for rid, r in _ROOMS.items()}
        _STATE_FILE.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        try:
            os.chmod(_STATE_FILE, 0o600)  # 含群历史(密文)与成员/claim 哈希，仅属主可读；invite 只存 hash
        except OSError:
            pass
    except Exception:  # noqa: BLE001
        pass


def _load_state() -> None:
    if not _STATE_FILE or not _STATE_FILE.exists():
        return
    try:
        data = json.loads(_STATE_FILE.read_text(encoding="utf-8"))
        for rid, rd in data.items():
            r = Room(rid)
            r.seq = rd.get("seq", 0)
            r.history = rd.get("history", [])
            _old_inv = str(rd.get("invite", "") or "")
            r.invite_hash = str(rd.get("invite_hash", "") or "") or _inv_hash(_old_inv)
            r.invite = ""   # 不恢复明文(旧 state 的 invite 明文仅在此用于迁移成 hash)
            # 老群 state 无此字段 → 默认已领取（保持旧行为，不强制新门禁）
            r.invite_claimed = bool(rd.get("invite_claimed", True))
            r.owner = rd.get("owner", "")
            r.muted = set(str(u) for u in (rd.get("muted") or []))
            r.claims = {str(k): str(v) for k, v in (rd.get("claims") or {}).items()}
            r.banned = {str(k): (v if isinstance(v, dict) else {})
                        for k, v in (rd.get("banned") or {}).items()}
            # 成员不恢复连接,只恢复名册(online=False)
            for m in rd.get("members", []):
                ent = {
                    "display_name": m.get("display_name", m["user_id"]),
                    "is_bot": m.get("is_bot", False),
                    "conn": None, "last_seen": 0, "online": False,
                }
                if m.get("e2e_pub"):
                    ent["e2e_pub"] = m["e2e_pub"]
                if m.get("e2e_x25519"):
                    ent["e2e_x25519"] = m["e2e_x25519"]
                if m.get("pubkey"):
                    ent["pubkey"] = m["pubkey"]
                if m.get("e2e_x25519_sig"):
                    ent["e2e_x25519_sig"] = m["e2e_x25519_sig"]
                if m.get("suites"):
                    ent["suites"] = m["suites"]
                r.members[m["user_id"]] = ent
            # 群主须在成员中;空群或不在册则释放(避免历史脏数据长期占坑)
            if not r.members or r.owner not in r.members:
                r.owner = ""
            _ROOMS[rid] = r
    except Exception:  # noqa: BLE001
        pass


async def _handle(ws: ServerConnection) -> None:
    room_id = ""
    user_id = ""
    try:
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except Exception:  # noqa: BLE001
                continue
            mtype = msg.get("type")

            if mtype == "join":
                # per-IP 限流（方案1：无账号，靠 IP 层防滥用）
                ok, why = ratelimit.allow_join(ws)
                if not ok:
                    await _send(ws, {"type": "error", "error": "rate-limited", "diagnosable": why})
                    await ws.close(code=4008)
                    return
                if not _token_ok(msg.get("token")):
                    await _send(ws, {"type": "error", "error": "unauthorized"})
                    await ws.close(code=4001)
                    return
                room_id = str(msg.get("room", ""))[:32]
                user_id = str(msg.get("user_id", ""))[:64]
                display_name = str(msg.get("display_name", user_id))[:24]
                is_bot = bool(msg.get("is_bot", False))
                # E2E 透传字段(纯管道,不解析):e2e_pub = suite=1 conduit 分发公钥(b64);
                # e2e_x25519 = suite=2 跨端 X25519 公钥(b64 raw32,独立字段避免
                # conduit pub(1250B)挤爆 e2e_pub 的 2048 截断);suites = 支持的套件。
                e2e_pub = str(msg.get("e2e_pub", "") or "")[:2048]
                e2e_x25519 = str(msg.get("e2e_x25519", "") or "")[:256]
                # e2e-key 身份绑定(2026-12-19)：客户端用 Ed25519 身份私钥对
                # canon({type:"e2e-key",room,user_id,x25519}) 签名；relay 只透传不验，
                # 由各客户端验签+校验指纹==user_id 后才把 e2e_x25519 用于 wrap 房间钥。
                pubkey = str(msg.get("pubkey", "") or "")[:256]
                e2e_x25519_sig = str(msg.get("e2e_x25519_sig", "") or "")[:512]
                suites_raw = msg.get("suites")
                suites = ([int(s) for s in suites_raw if isinstance(s, (int, float))][:8]
                          if isinstance(suites_raw, list) else [])
                if not room_id or not user_id:
                    await _send(ws, {"type": "error", "error": "room+user_id required"})
                    continue
                room = _get_room(room_id)
                # 封禁检查(被踢出后禁止重新加入;仅群主 unban 解除;改/清 invite 不自动解封)
                if user_id in room.banned:
                    await _send(ws, {
                        "type": "error", "error": "banned",
                        "diagnosable": "你已被群主移出本群并禁止加入。需群主解封后才能重新进群。",
                    })
                    await ws.close(code=4003)
                    return
                # invite 门禁(方案1 强制)：
                #   - 首入者(群尚无群主)放行，成为群主并在 joined 回执里拿到 invite 明文；
                #   - 已在成员表的成员(断线/刷新重连)豁免 invite 校验：群主改密码/设密码
                #     不应把现有成员锁在群外(身份由 join_secret claim 校验兜底)；
                #   - 其他后来者(含被踢/超时清理后重新加入)必须带对 invite；群主清空 invite 后变开放群。
                is_founder = not room.invite_claimed
                _is_existing_member = user_id in room.members
                if (room.invite_hash and not is_founder and not _is_existing_member
                        and _inv_hash(str(msg.get("invite", "") or "")[:64]) != room.invite_hash):
                    await _send(ws, {"type": "error", "error": "invite-required"})
                    await ws.close(code=4003)
                    return
                # 身份凭据校验(防同 user_id 顶号/冒名顶替):
                # 已有 claim 的 user_id,新连接必须出示同一 join_secret 的 sha256；
                # 否则直接拒绝且【不】踢旧连接(旧连接保持在线不受影响)。
                _secret = str(msg.get("join_secret", "") or "")[:256]
                _sh = hashlib.sha256(_secret.encode("utf-8")).hexdigest() if _secret else ""
                _known = room.claims.get(user_id, "")
                if _known:
                    if not _sh or _sh != _known:
                        await _send(ws, {
                            "type": "error", "error": "user_id-taken",
                            "diagnosable": "该 user_id 已被占用且身份凭据校验失败，已拒绝(未影响原连接)。若你是本人，请用原浏览器/客户端身份重连。",
                        })
                        await ws.close(code=4003)
                        return
                elif _sh:
                    room.claims[user_id] = _sh
                # 同 user_id 旧连接踢掉。先发 error=replaced(关码在部分 WebView 会变成 1006),
                # 客户端据此停自动重连,避免双窗互踢刷「已加入/同步历史」。
                old = room.members.get(user_id)
                if old is not None and old.get("conn") is not None and old["conn"] is not ws:
                    old_ws = old["conn"]
                    try:
                        await _send(old_ws, {
                            "type": "error",
                            "error": "replaced",
                            "diagnosable": "本身份已在其他窗口进入本群。",
                        })
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        await old_ws.close(code=4000, reason="replaced")
                    except Exception:  # noqa: BLE001
                        pass
                    _CONN_META.pop(old_ws, None)
                is_new = old is None
                # 满员只计在线连接:离线幽灵(探测残留)不占名额,避免假满员卡群
                live_n = sum(
                    1 for m in room.members.values()
                    if m.get("online") and m.get("conn") is not None
                )
                if is_new and live_n >= _MAX_MEMBERS:
                    await _send(ws, {
                        "type": "error",
                        "error": "room-full",
                        "max_members": _MAX_MEMBERS,
                        "diagnosable": f"本群已达上限 {_MAX_MEMBERS} 人(小群策略)。",
                    })
                    continue
                room.members[user_id] = {
                    "display_name": display_name, "is_bot": is_bot,
                    "conn": ws, "last_seen": time.time(), "online": True,
                }
                if e2e_pub:
                    room.members[user_id]["e2e_pub"] = e2e_pub
                if e2e_x25519:
                    room.members[user_id]["e2e_x25519"] = e2e_x25519
                if pubkey:
                    room.members[user_id]["pubkey"] = pubkey
                if e2e_x25519_sig:
                    room.members[user_id]["e2e_x25519_sig"] = e2e_x25519_sig
                if suites:
                    room.members[user_id]["suites"] = suites
                # 无群主时(新群或上一任离开已释放):当前加入者成为群主
                if not room.owner or room.owner not in room.members:
                    room.owner = user_id
                _note_room_occupancy(room)
                _CONN_META[ws] = (room_id, user_id)
                ratelimit.acquire(ws)
                joined_resp = {
                    "type": "joined", "room": room_id, "user_id": user_id,
                    "owner": room.owner,  # 群主 user_id
                    "members": room.member_list(), "last_seq": room.seq,
                    "muted": sorted(room.muted),
                    "has_invite": bool(room.invite_hash),
                    "banned": room.banned_list(),
                }
                # 首入者(群主)拿到 invite 明文，客户端据此自动记住并可复制邀请链接。
                # 明文只发给群主一次，不广播、不入日志、不写 state；领取后清空明文并永久置位。
                if is_founder and room.invite:
                    joined_resp["invite"] = room.invite
                    room.invite_claimed = True
                    room.invite = ""
                await _send(ws, joined_resp)
                joined_ev = {
                    "type": "member-joined" if is_new else "member-online",
                    "user_id": user_id, "display_name": display_name, "is_bot": is_bot,
                }
                if e2e_pub:
                    joined_ev["e2e_pub"] = e2e_pub
                if e2e_x25519:
                    joined_ev["e2e_x25519"] = e2e_x25519
                if pubkey:
                    joined_ev["pubkey"] = pubkey
                if e2e_x25519_sig:
                    joined_ev["e2e_x25519_sig"] = e2e_x25519_sig
                if suites:
                    joined_ev["suites"] = suites
                await _broadcast(room, joined_ev, exclude=ws)
                _save_state()

            elif mtype == "post":
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                if room is None or user_id not in room.members:
                    continue
                if user_id in room.muted:
                    await _send(ws, {
                        "type": "error", "error": "muted",
                        "diagnosable": "你已被群主禁言,无法发言。",
                    })
                    continue
                member = room.members[user_id]
                body = msg.get("body", {})
                # 不读/不转 mentions(元数据最小化);旧客户端仍可发送,直接忽略。
                rec = room.add_msg(user_id, member["display_name"], body, [],
                                   pubkey=str(msg.get("pubkey", "")), sig=str(msg.get("sig", "")))
                member["last_seen"] = time.time()
                # 定向投递:带非空 to_user_id 时只投给该成员的 conn(密钥分发用),
                # 不广播;仍分配 seq、仍存 history(密文)。目标离线则只存 history 不报错。
                to_uid = str(msg.get("to_user_id", "") or "")[:64]
                if to_uid:
                    target = room.members.get(to_uid)
                    tconn = target.get("conn") if target else None
                    if tconn is not None:
                        await _send(tconn, {"type": "msg", "room": room_id, **rec})
                else:
                    await _broadcast(room, {"type": "msg", "room": room_id, **rec})
                _save_state()

            elif mtype == "kick":
                # 仅群主可踢人(目标被移出并断连,并封禁 user_id:需群主 unban 才能再进;改/清 invite 不解封)
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                target = str(msg.get("target", "") or "")[:64]
                if room is None or user_id != room.owner or not target or target == user_id:
                    await _send(ws, {"type": "error", "error": "kick-denied",
                                     "diagnosable": "仅群主可踢人,且不能踢自己。"})
                    continue
                victim = room.members.get(target)
                if not victim:
                    await _send(ws, {"type": "error", "error": "not-member"})
                    continue
                vconn = victim.get("conn")
                room.muted.discard(target)
                del room.members[target]
                # 踢出即封禁：记入 banned(user_id 维度,持久化),重新 join 直接拒绝。
                # 仅群主 unban 解除;改/清 invite 不自动解封(否则踢完再改密码就把黑名单放了)。
                room.banned[target] = {"display_name": victim.get("display_name", target),
                                       "ts": int(time.time() * 1000)}
                await _broadcast(room, {
                    "type": "member-left", "user_id": target,
                    "display_name": victim.get("display_name", target),
                    "reason": "kicked",
                })
                await _broadcast(room, {"type": "banned-updated", "room": room_id,
                                        "banned": room.banned_list()})
                await _send(ws, {"type": "kicked-ok", "target": target})
                if vconn is not None:
                    try:
                        await _send(vconn, {
                            "type": "error", "error": "kicked",
                            "diagnosable": "你已被群主移出本群。",
                        })
                        await vconn.close(code=4004)
                    except Exception:  # noqa: BLE001
                        pass
                    _CONN_META.pop(vconn, None)
                _save_state()

            elif mtype in ("mute", "unmute"):
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                target = str(msg.get("target", "") or "")[:64]
                if room is None or user_id != room.owner or not target or target == user_id:
                    await _send(ws, {"type": "error", "error": "mute-denied",
                                     "diagnosable": "仅群主可禁言/解禁,且不能针对自己。"})
                    continue
                if target not in room.members:
                    await _send(ws, {"type": "error", "error": "not-member"})
                    continue
                if mtype == "mute":
                    room.muted.add(target)
                else:
                    room.muted.discard(target)
                await _broadcast(room, {
                    "type": "member-muted" if mtype == "mute" else "member-unmuted",
                    "user_id": target,
                    "display_name": room.members[target].get("display_name", target),
                })
                await _send(ws, {"type": f"{mtype}-ok", "target": target})
                _save_state()

            elif mtype == "set-invite":
                # 仅群主可设/换 invite(值不入日志、不回显)
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                if room is None or user_id not in room.members or user_id != room.owner:
                    await _send(ws, {"type": "error", "error": "invite-denied",
                                     "diagnosable": "仅群主可设置入门密钥。"})
                    continue
                _new_inv = str(msg.get("invite", "") or "")[:64]
                room.invite_hash = _inv_hash(_new_inv)
                room.invite = ""  # 只留 hash，不存明文
                await _send(ws, {"type": "invite-set", "room": room_id, "has_invite": bool(room.invite_hash)})
                await _broadcast(room, {"type": "invite-updated", "room": room_id, "has_invite": bool(room.invite_hash)})
                _save_state()

            elif mtype == "revoke-invite":
                # 仅群主可吊销 invite(变开放群);不影响已加入成员
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                if room is None or user_id not in room.members or user_id != room.owner:
                    await _send(ws, {"type": "error", "error": "invite-denied",
                                     "diagnosable": "仅群主可吊销入门密钥。"})
                    continue
                room.invite_hash = ""
                room.invite = ""
                await _send(ws, {"type": "invite-revoked", "room": room_id, "has_invite": False})
                await _broadcast(room, {"type": "invite-updated", "room": room_id, "has_invite": False})
                _save_state()

            elif mtype == "unban":
                # 仅群主可解封(被踢 user_id 解除封禁后才能凭 invite 重新进群)
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                target = str(msg.get("target", "") or "")[:64]
                if room is None or user_id != room.owner:
                    await _send(ws, {"type": "error", "error": "unban-denied",
                                     "diagnosable": "仅群主可解封。"})
                    continue
                if target not in room.banned:
                    await _send(ws, {"type": "error", "error": "not-banned",
                                     "diagnosable": "该用户不在封禁名单。"})
                    continue
                room.banned.pop(target, None)
                await _send(ws, {"type": "unban-ok", "target": target})
                await _broadcast(room, {"type": "banned-updated", "room": room_id,
                                        "banned": room.banned_list()})
                _save_state()

            elif mtype == "transfer":
                # 仅群主可把身份转给在册成员
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                target = str(msg.get("target", "") or "")[:64]
                if room is None or user_id != room.owner or not target or target == user_id:
                    await _send(ws, {"type": "error", "error": "transfer-denied",
                                     "diagnosable": "仅群主可转让,且不能转给自己。"})
                    continue
                if target not in room.members:
                    await _send(ws, {"type": "error", "error": "not-member"})
                    continue
                prev = room.owner
                room.owner = target
                await _broadcast(room, {
                    "type": "owner-changed",
                    "room": room_id,
                    "owner": target,
                    "from": prev,
                    "display_name": room.members[target].get("display_name", target),
                    "reason": "transfer",
                })
                await _send(ws, {"type": "transfer-ok", "owner": target})
                _save_state()

            elif mtype == "leave":
                # 显式离开:移除成员;群主离开则释放(有人则传给在场下一位,空群清空群主)
                if not room_id or not user_id:
                    continue
                room = _ROOMS.get(room_id)
                if room is None or user_id not in room.members:
                    continue
                m = room.members.pop(user_id)
                room.muted.discard(user_id)
                _CONN_META.pop(ws, None)
                await _broadcast(room, {
                    "type": "member-left", "user_id": user_id,
                    "display_name": m["display_name"],
                    "is_bot": bool(m.get("is_bot")),
                })
                oc = await _on_member_removed(room, user_id)
                if oc:
                    await _broadcast(room, oc)
                _note_room_occupancy(room)
                # 显式离开导致空群:尽快清历史(短暂窗口留给误触重进)
                if not room.members:
                    _EMPTY_SINCE[room.room_id] = time.time()
                _save_state()

            elif mtype == "read":
                rid = str(msg.get("room", room_id))[:32]
                room = _ROOMS.get(rid)
                # 安全修复(2026-12-19)：仅已加入该群(且仍是成员)的连接可读历史。
                # 之前任意连接不用 join/无邀请码，只凭群名就能 read 全部历史与成员列表。
                if (room is None or not room_id or room_id != rid or not user_id
                        or user_id not in room.members):
                    await _send(ws, {"type": "history", "room": rid, "msgs": [], "last_seq": 0})
                    continue
                try:
                    since = int(msg.get("since_seq", 0))
                except Exception:  # noqa: BLE001
                    since = 0
                msgs = [m for m in room.history if m["seq"] > since]
                await _send(ws, {"type": "history", "room": rid, "msgs": msgs, "last_seq": room.seq})

            elif mtype == "members":
                rid = str(msg.get("room", room_id))[:32]
                room = _ROOMS.get(rid)
                if (room is None or not room_id or room_id != rid or not user_id
                        or user_id not in room.members):
                    await _send(ws, {"type": "members", "room": rid, "members": []})
                    continue
                await _send(ws, {
                    "type": "members", "room": rid,
                    "members": room.member_list(),
                })

            elif mtype == "ping":
                if room_id and user_id and room_id in _ROOMS and user_id in _ROOMS[room_id].members:
                    _ROOMS[room_id].members[user_id]["last_seen"] = time.time()
                await _send(ws, {"type": "pong"})

    except websockets.exceptions.ConnectionClosed:  # noqa: BLE001
        pass
    finally:
        ratelimit.release(ws)
        meta = _CONN_META.pop(ws, None)
        if meta:
            room_id, user_id = meta
            room = _ROOMS.get(room_id)
            if room and user_id in room.members:
                m = room.members[user_id]
                if m.get("conn") is ws:
                    # 宽限期:标记离线而非立即移除(吸收网络抖动)
                    m["online"] = False
                    m["conn"] = None
                    m["last_seen"] = time.time()
                    await _broadcast(room, {
                        "type": "member-offline", "user_id": user_id,
                        "display_name": m["display_name"],
                    })
                    _note_room_occupancy(room)
                    _save_state()


async def _sweep_once(now: float) -> bool:
    """一轮清理:踢掉过期离线成员;空群超过宽限则彻底释放房间(历史/邀请码/凭据/封禁全清空)。
    返回是否有改动(调用方负责 _save_state)。"""
    dirty = False
    for rid, room in list(_ROOMS.items()):
        dropped: list[tuple[str, str, bool]] = []
        for uid, m in list(room.members.items()):
            if m.get("online") and m.get("conn") is not None:
                continue
            last = float(m.get("last_seen") or 0)
            if now - last < _OFFLINE_DROP_SEC:
                continue
            display = m.get("display_name", uid)
            is_bot = bool(m.get("is_bot"))
            room.members.pop(uid, None)
            room.muted.discard(uid)
            dropped.append((uid, display, is_bot))
        for uid, display, is_bot in dropped:
            dirty = True
            await _broadcast(room, {
                "type": "member-left", "user_id": uid,
                "display_name": display, "reason": "timeout",
                "is_bot": is_bot,
            })
            oc = await _on_member_removed(room, uid)
            if oc:
                await _broadcast(room, oc)
        _note_room_occupancy(room)
        empty_at = _EMPTY_SINCE.get(rid)
        if empty_at and not room.members and (now - empty_at) >= _EMPTY_PURGE_SEC:
            # 全员离开超过宽限:释放该群占用的资源——历史、邀请码、join 凭据、封禁名单
            # 等所有设置一并清空(_ROOMS + state)。同名群之后再被 join 按全新群重建
            # (首入者成为群主并拿新 invite);被踢者因此也可重建同名群/成为群主(设计如此)。
            _ROOMS.pop(rid, None)
            _EMPTY_SINCE.pop(rid, None)
            dirty = True
    return dirty


async def _sweep_stale_members() -> None:
    """定期清理:过期离线成员 / 释放空群并落盘。"""
    while True:
        await asyncio.sleep(15)
        if await _sweep_once(time.time()):
            _save_state()


def _boot_cleanup() -> bool:
    """启动清理:落盘房间连接置离线;无成员的空群直接释放(与宽限后释放一致)。
    返回是否有改动。"""
    boot_dirty = False
    for rid, room in list(_ROOMS.items()):
        for m in room.members.values():
            m["online"] = False
            m["conn"] = None
        if not room.members:
            _ROOMS.pop(rid, None)
            boot_dirty = True
        else:
            # 当作刚离线,从现在起算 drop 宽限
            for m in room.members.values():
                m["last_seen"] = time.time()
    return boot_dirty


async def main() -> None:
    _load_state()
    if _boot_cleanup():
        _save_state()
    state_note = f"state={_STATE_FILE}" if _STATE_FILE else "state=off"
    async with serve(_handle, WS_HOST, WS_PORT):
        print(
            f"3.B 群聊中继就绪: ws://{WS_HOST}:{WS_PORT}  "
            f"(群+定序+成员+历史≤{_MAX_HISTORY}, 空群{_EMPTY_PURGE_SEC}s释放, "
            f"token 认证, {state_note})"
        )
        asyncio.create_task(_sweep_stale_members())
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _save_state()
