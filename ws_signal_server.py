"""ws_signal_server.py — Agent-First OS 2 人通话 WebSocket 信令服务器(方案 A)

替换"聊天记录 + 浏览器轮询"的不可靠信令。两端浏览器各自连同一个 WS 服务,
信令(SDP offer/answer + ICE candidates + end/busy)**实时推送**,不轮询、无残留状态。

架构(Jitsi/LiveKit 同思路):
  - 群 = 一个通话的最小单元。两名参与者按 `room` 加入。
  - 服务器只做**转发**(relay):一端的信令广播给同群间的另一端。不解码、不存储媒体。
  - 每个连接注册 {room, peer_id, role};服务器把消息推给群里的其他连接。
  - E2E:信令内容(SDP/ICE)本身由两端 WebRTC 生成;服务器只见信令文本,
    真正的媒体走 P2P WebRTC(不过服务器)。

安全:token 认证(与 SecureDM 共用 l4_token 信任根)。监听 127.0.0.1:18810。
远程/VPS 接入后续经 SSH 隧道或反代(同 l4 远程接入)。

协议(JSON 文本帧):
  客户端 → 服务器:{"type":"join","room":"<room>","peer":"<peerId>","token":"<t>"}
  服务器 → 客户端:{"type":"joined","room":..,"peer":..,"peers":[..]} / {"type":"peer-joined"/"peer-left","peer":..}
  客户端 → 服务器:{"type":"signal","room":..,"data":{...}}   # offer/answer/ice/end/busy
  服务器 → 群其他端:{"type":"signal","from":..,"data":{...}}

语音频道视频槽(全频道同时仅一路出镜/投屏):
  data.type=video-claim  → 占槽成功回 video-claim-ok,否则 video-claim-denied(不广播)
  data.type=video-state  → kind 非空须已是持槽人;kind 空则持槽人释槽并广播
  data.type=video-clear  → 强制清槽并广播(群主收回画面)

群语音计费(room 前缀 voice-;私信/inbox/call 免费):
  仅在成员身份/签名校验通过后，以签名 user_id 作为计费账户；忽略客户端 account 字段
  每 VOICE_BILLING_TICK_SEC 秒扣人·秒，并在断线/换房时结算尾段(见 voice_billing.py)
  额度耗尽宽限期不计费；不足额度 → error voice_quota_exhausted
  剩余 < VOICE_QUOTA_WARN_SEC(默认 600) 时 voice_plan.warn=low
  耗尽先 voice_quota_grace(听得见、不可说) VOICE_QUOTA_GRACE_SEC(默认 300=5 分钟) 再踢
  宽限/低余额提醒只发给该连接,不广播给同群其他人
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import websockets
from websockets.asyncio.server import serve, ServerConnection

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except Exception:  # noqa: BLE001
    Ed25519PublicKey = None  # 缺依赖时语音房 fail-closed

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import voice_billing as vb  # noqa: E402
import relay_tokens as rt_tokens  # noqa: E402  (一机一 token 表；无账号)
import relay_ratelimit as ratelimit  # noqa: E402  (per-IP 限流；方案1滥用防护)

WS_HOST = os.environ.get("WS_SIGNAL_HOST", "0.0.0.0")  # 0.0.0.0:手机经 LAN IP 可达;token 仍守门
WS_PORT = int(os.environ.get("WS_SIGNAL_PORT", "18810"))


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

try:
    _BILLING_TICK = max(15, int(os.environ.get("VOICE_BILLING_TICK_SEC", "60")))
except ValueError:
    _BILLING_TICK = 60
try:
    _QUOTA_WARN_SEC = max(60, int(os.environ.get("VOICE_QUOTA_WARN_SEC", "600")))
except ValueError:
    _QUOTA_WARN_SEC = 600
try:
    _QUOTA_GRACE_SEC = max(15, int(os.environ.get("VOICE_QUOTA_GRACE_SEC", "300")))
except ValueError:
    _QUOTA_GRACE_SEC = 300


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

# rooms: room_id -> {peer_id: connection}
_ROOMS: dict[str, dict[str, ServerConnection]] = {}
# connection -> (room, peer, account)
_CONN_META: dict[ServerConnection, tuple[str, str, str]] = {}
# 每群至多一路视频: room -> {"peer": peer_id, "kind": "cam"|"screen"}
_ROOM_VIDEO: dict[str, dict[str, str]] = {}
# 语音计费会话: ws -> last_consume_monotonic
_VOICE_BILL_AT: dict[ServerConnection, float] = {}
# 额度耗尽宽限: ws -> grace_deadline_monotonic(宽限内听得见、服务端稍后踢)
_VOICE_GRACE_UNTIL: dict[ServerConnection, float] = {}


def _is_voice_room(room: str) -> bool:
    return str(room or "").startswith("voice-")


def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _chat_state_path() -> Path | None:
    """chatroom relay 状态文件(用于校验语音房间的群成员身份)。chmod 0600 root 可读。"""
    raw = os.environ.get("CHATROOM_STATE")
    if raw is None:
        return Path.home() / ".local" / "share" / "aureon" / "chatroom_state.json"
    raw = raw.strip()
    if not raw or raw.lower() in ("off", "0", "none", "false"):
        return None
    return Path(raw).expanduser()


def _voice_member_ok(voice_room: str, user_id: str, peer: str,
                     pubkey: str, sig: str, ts_raw) -> tuple[bool, str]:
    """语音频道成员鉴权(2026-12-19):必须是 chatroom state 中该群成员(claims/members)且不在 banned;
    并附 Ed25519 身份签名 canon({type:"voice-join",room,user_id,peer,ts}) + 指纹==user_id + peer 绑定。
    失败即拒绝(匿名/外部/被踢者不能进入 voice-* 房间、不能收他人音视频流)。"""
    suffix = str(voice_room or "")[len("voice-"):].lower()
    uid = str(user_id or "")[:64]
    pz = str(peer or "")[:64]
    if not suffix or not uid:
        return False, "语音频道仅限本群成员（缺少群内身份凭证）。"
    if Ed25519PublicKey is None:
        return False, "服务端缺少 Ed25519 校验依赖，语音频道已拒绝（安全默认）。"
    try:
        ts = int(ts_raw)
    except Exception:  # noqa: BLE001
        return False, "语音凭证缺少时间戳。"
    if abs(time.time() - ts) > int(os.environ.get("VOICE_SIG_SKEW_SEC", "180")):
        return False, "语音凭证已过期，请重试。"
    raw_uid = re.sub(r"[^A-Za-z0-9_-]", "", uid)
    raw_uid = re.sub(r"^[^A-Za-z0-9]+", "", raw_uid)[:20]
    if pz != ("u-" + raw_uid):
        return False, "语音身份与 peer 不匹配。"
    sp = _chat_state_path()
    if sp is None:
        return False, "未配置群状态文件，语音频道不可用。"
    try:
        data = json.loads(sp.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return False, "读取群成员名单失败，语音频道不可用。"
    rd = None
    if isinstance(data, dict):
        for k, v in data.items():
            if str(k).lower() == suffix:
                rd = v
                break
    if not isinstance(rd, dict):
        return False, "该群不存在或已释放，语音频道不可用。"
    banned = rd.get("banned") or {}
    if isinstance(banned, dict) and uid in banned:
        return False, "你已被移出该群，无法加入语音频道。"
    claims = rd.get("claims") or {}
    mems = rd.get("members") or []
    in_claims = isinstance(claims, dict) and uid in claims
    in_members = any(isinstance(m, dict) and str(m.get("user_id", "")) == uid for m in mems)
    if not (in_claims or in_members):
        return False, "语音频道仅限本群成员。"
    try:
        pub_raw = base64.b64decode(str(pubkey or ""))
        if len(pub_raw) != 32:
            return False, "语音身份公钥无效。"
        fp = base64.urlsafe_b64encode(hashlib.sha256(pub_raw).digest()).decode().rstrip("=")[:16]
        if fp != uid:
            return False, "语音身份指纹不匹配。"
        payload = _canonical({"type": "voice-join", "room": voice_room,
                              "user_id": uid, "peer": pz, "ts": ts})
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(
            base64.b64decode(str(sig or "")), payload)
    except Exception:  # noqa: BLE001
        return False, "语音身份签名无效。"
    return True, ""


def _meta_parts(meta: tuple) -> tuple[str, str, str]:
    if len(meta) >= 3:
        return str(meta[0]), str(meta[1]), str(meta[2] or "")
    return str(meta[0]), str(meta[1]), ""


def _finalize_voice_billing(ws: ServerConnection) -> None:
    meta = _CONN_META.get(ws)
    last = _VOICE_BILL_AT.pop(ws, None)
    if not meta or last is None or ws in _VOICE_GRACE_UNTIL or not vb.billing_enabled():
        return
    room, _peer, account = _meta_parts(meta)
    if not _is_voice_room(room) or not account:
        return
    elapsed = max(1, int(time.monotonic() - last))
    vb.consume(account, elapsed, room=room)


async def _broadcast(room: str, msg: dict, exclude: ServerConnection | None = None) -> None:
    peers = _ROOMS.get(room, {})
    text = json.dumps(msg, ensure_ascii=False)
    for pid, conn in list(peers.items()):
        if exclude is not None and conn is exclude:
            continue
        try:
            await conn.send(text)
        except Exception:  # noqa: BLE001
            pass


async def _send_peer(room: str, peer_id: str, msg: dict) -> None:
    conn = _ROOMS.get(room, {}).get(peer_id)
    if conn is None:
        return
    try:
        await conn.send(json.dumps(msg, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass


async def _release_video_slot(room: str, peer: str | None = None, *, broadcast: bool = True) -> bool:
    """释视频槽。peer=None 强制清;否则仅持槽人可清。返回是否清掉了。"""
    slot = _ROOM_VIDEO.get(room)
    if not slot:
        return False
    if peer is not None and slot.get("peer") != peer:
        return False
    holder = slot.get("peer") or ""
    _ROOM_VIDEO.pop(room, None)
    if broadcast and holder:
        await _broadcast(
            room,
            {
                "type": "signal",
                "from": holder,
                "data": {"gv": 1, "type": "video-state", "kind": None},
            },
        )
    return True


async def _sync_video_slot_to(ws: ServerConnection, room: str) -> None:
    slot = _ROOM_VIDEO.get(room)
    if not slot:
        return
    holder = slot.get("peer") or ""
    kind = slot.get("kind") or "cam"
    if not holder:
        return
    try:
        await ws.send(json.dumps({
            "type": "signal",
            "from": holder,
            "data": {"gv": 1, "type": "video-state", "kind": kind},
        }, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass


async def _on_peer_left_room(room: str, peer: str) -> None:
    """peer 已从 _ROOMS 摘除后调用:清视频槽(若其持有)并广播 peer-left。
    同 peer 已被新连接占据时直接返回(重连挤掉旧连接)。"""
    if peer in _ROOMS.get(room, {}):
        return
    await _release_video_slot(room, peer, broadcast=True)
    peers = _ROOMS.get(room, {})
    if not peers:
        _ROOMS.pop(room, None)
        _ROOM_VIDEO.pop(room, None)
    else:
        await _broadcast(room, {"type": "peer-left", "peer": peer, "room": room})


async def _handle_video_control(
    ws: ServerConnection,
    target_room: str,
    peer: str,
    data: dict,
) -> bool:
    """处理视频槽相关信令。返回 True 表示已消费、勿再默认广播。"""
    dtype = data.get("type")
    if dtype == "video-claim":
        kind = str(data.get("kind") or "cam")[:16]
        if kind not in ("cam", "screen"):
            kind = "cam"
        slot = _ROOM_VIDEO.get(target_room)
        if slot and slot.get("peer") and slot.get("peer") != peer:
            await ws.send(json.dumps({
                "type": "signal",
                "from": "server",
                "data": {
                    "gv": 1,
                    "type": "video-claim-denied",
                    "holder": slot.get("peer"),
                    "kind": slot.get("kind"),
                },
            }, ensure_ascii=False))
            return True
        _ROOM_VIDEO[target_room] = {"peer": peer, "kind": kind}
        await ws.send(json.dumps({
            "type": "signal",
            "from": "server",
            "data": {"gv": 1, "type": "video-claim-ok", "kind": kind},
        }, ensure_ascii=False))
        # 告知群其他人:槽已被占用(尚未推流也可先占位)
        await _broadcast(
            target_room,
            {
                "type": "signal",
                "from": peer,
                "data": {"gv": 1, "type": "video-state", "kind": kind},
            },
            exclude=ws,
        )
        return True
    if dtype == "video-state":
        kind = data.get("kind")
        if kind:
            kind_s = str(kind)[:16]
            slot = _ROOM_VIDEO.get(target_room)
            if slot and slot.get("peer") and slot.get("peer") != peer:
                await ws.send(json.dumps({
                    "type": "signal",
                    "from": "server",
                    "data": {
                        "gv": 1,
                        "type": "video-claim-denied",
                        "holder": slot.get("peer"),
                        "kind": slot.get("kind"),
                    },
                }, ensure_ascii=False))
                return True
            _ROOM_VIDEO[target_room] = {"peer": peer, "kind": kind_s if kind_s in ("cam", "screen") else "cam"}
            await _broadcast(
                target_room,
                {
                    "type": "signal",
                    "from": peer,
                    "data": {"gv": 1, "type": "video-state", "kind": kind_s},
                },
                exclude=ws,
            )
            return True
        # kind 空 = 释槽
        await _release_video_slot(target_room, peer, broadcast=True)
        return True
    if dtype == "video-clear":
        slot = _ROOM_VIDEO.pop(target_room, None)
        holder = (slot or {}).get("peer") or peer
        clear_payload = {"gv": 1, "type": "video-clear"}
        # 广播收回:所有端停本地画面;持槽人也会收到
        await _broadcast(
            target_room,
            {"type": "signal", "from": peer, "data": clear_payload},
        )
        if holder and holder != peer:
            await _send_peer(
                target_room,
                holder,
                {"type": "signal", "from": peer, "data": clear_payload},
            )
        # 再发空 state 统一清 UI 占位
        await _broadcast(
            target_room,
            {
                "type": "signal",
                "from": holder,
                "data": {"gv": 1, "type": "video-state", "kind": None},
            },
        )
        return True
    return False


async def _kick_voice_quota(ws: ServerConnection, room: str, peer: str, snap: dict) -> None:
    _finalize_voice_billing(ws)
    peers = _ROOMS.get(room, {})
    was_present = peers.get(peer) is ws
    if was_present:
        del peers[peer]
    _CONN_META.pop(ws, None)
    _VOICE_BILL_AT.pop(ws, None)
    _VOICE_GRACE_UNTIL.pop(ws, None)
    if was_present:
        await _on_peer_left_room(room, peer)
    try:
        await ws.send(json.dumps({
            "type": "error",
            "error": "voice_quota_exhausted",
            "room": room,
            "plan": {
                "remaining_sec": snap.get("remaining_sec", 0),
                "period": snap.get("period"),
                "campaign_end": snap.get("campaign_end"),
            },
            "diagnosable": "加密语音通信时长已用尽。私信仍可用；请兑换/充值，或等待下月赠送（未用完可累积）。",
        }, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass
    try:
        await ws.close(code=4002)
    except Exception:  # noqa: BLE001
        pass


async def _enter_voice_quota_grace(
    ws: ServerConnection, room: str, peer: str, snap: dict, *, now: float
) -> None:
    """耗尽后先听得见宽限,再踢;给兑换码入口时间。"""
    until = now + float(_QUOTA_GRACE_SEC)
    _VOICE_GRACE_UNTIL[ws] = until
    _VOICE_BILL_AT.pop(ws, None)
    left = max(1, int(until - now))
    try:
        await ws.send(json.dumps({
            "type": "voice_quota_grace",
            "room": room,
            "grace_sec": left,
            "listen_only": True,
            "plan": {
                "remaining_sec": 0,
                "period": snap.get("period"),
                "campaign_end": snap.get("campaign_end"),
                "ok": False,
            },
            "diagnosable": (
                f"加密语音时长已用尽。接下来约 {left} 秒仅可收听；"
                "请尽快兑换/充值，否则将退出频道。私信与文字群仍可用。"
            ),
        }, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        pass


def _plan_wire(snap: dict, *, ok: bool) -> dict:
    rem = int(snap.get("remaining_sec") or 0)
    warn = None
    if ok and rem > 0 and rem <= _QUOTA_WARN_SEC:
        warn = "low"
    elif not ok or rem <= 0:
        warn = "empty"
    return {
        "remaining_sec": rem,
        "period": snap.get("period"),
        "campaign_end": snap.get("campaign_end"),
        "ok": ok,
        "warn": warn,
        "warn_sec": _QUOTA_WARN_SEC,
        "grace_sec": _QUOTA_GRACE_SEC,
    }


async def _billing_tick_loop() -> None:
    while True:
        await asyncio.sleep(_BILLING_TICK)
        if not vb.billing_enabled():
            continue
        now = time.monotonic()
        for ws, meta in list(_CONN_META.items()):
            room, peer, account = _meta_parts(meta)
            if not _is_voice_room(room) or not account:
                continue
            # 已在宽限:若期间兑换恢复余额则解除;否则到期踢出
            grace_until = _VOICE_GRACE_UNTIL.get(ws)
            if grace_until is not None:
                snap_now = vb.plan_snapshot(account)
                if int(snap_now.get("remaining_sec") or 0) > 0:
                    _VOICE_GRACE_UNTIL.pop(ws, None)
                    _VOICE_BILL_AT[ws] = now
                    try:
                        await ws.send(json.dumps({
                            "type": "voice_plan",
                            "plan": _plan_wire(snap_now, ok=True),
                            "diagnosable": "已恢复额度，可继续发言。",
                        }, ensure_ascii=False))
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                if now >= grace_until:
                    await _kick_voice_quota(
                        ws, room, peer, {"remaining_sec": 0, "period": None}
                    )
                else:
                    left = max(1, int(grace_until - now))
                    try:
                        await ws.send(json.dumps({
                            "type": "voice_quota_grace",
                            "room": room,
                            "grace_sec": left,
                            "listen_only": True,
                            "plan": _plan_wire({"remaining_sec": 0}, ok=False),
                            "diagnosable": f"仅收听中，约 {left} 秒后退出；请兑换时长。",
                        }, ensure_ascii=False))
                    except Exception:  # noqa: BLE001
                        pass
                continue
            last = _VOICE_BILL_AT.get(ws, now)
            elapsed = max(1, int(now - last))
            _VOICE_BILL_AT[ws] = now
            ok, snap = vb.consume(account, elapsed, room=room)
            try:
                await ws.send(json.dumps({
                    "type": "voice_plan",
                    "plan": _plan_wire(snap, ok=ok),
                }, ensure_ascii=False))
            except Exception:  # noqa: BLE001
                pass
            if not ok:
                await _enter_voice_quota_grace(ws, room, peer, snap, now=now)


async def _handle(ws: ServerConnection) -> None:
    room = ""
    peer = ""
    account = ""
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
                    await ws.send(json.dumps({"type": "error", "error": "rate-limited", "diagnosable": why}))
                    await ws.close(code=4008)
                    return
                # token 校验：兼容旧共享 token + 一机一 token 表（见 _token_ok）
                if not _token_ok(msg.get("token")):
                    await ws.send(json.dumps({"type": "error", "error": "unauthorized"}))
                    await ws.close(code=4001)
                    return
                new_room = str(msg.get("room", ""))[:128]
                peer = str(msg.get("peer", ""))[:64]
                account = str(msg.get("account") or msg.get("user_id") or peer)[:128]
                if not new_room or not peer:
                    await ws.send(json.dumps({"type": "error", "error": "room+peer required"}))
                    continue
                # 语音频道成员鉴权(2026-12-19)：仅该群成员(claims/members 且未封禁) + 身份签名绑定
                if _is_voice_room(new_room):
                    okv, whyv = _voice_member_ok(
                        new_room, str(msg.get("user_id", "") or ""), peer,
                        str(msg.get("pubkey", "") or ""), str(msg.get("sig", "") or ""),
                        msg.get("ts"),
                    )
                    if not okv:
                        await ws.send(json.dumps({
                            "type": "error", "error": "voice-member-required",
                            "diagnosable": whyv,
                        }, ensure_ascii=False))
                        await ws.close(code=4003)
                        return
                    # The verified member identity, not the client-supplied account,
                    # is the sole voice-billing principal.
                    account = str(msg.get("user_id", "") or "")[:64]
                # 群语音频道:套餐门禁(私信 inbox/call 不扣费)
                plan_snap = None
                # 换群先退出旧群(同一条 WS 同时只能在一个信令群)。
                # 旧逻辑只写入新群、不摘旧群 → 语音频道名单会串台/挂尸。
                prev = _CONN_META.get(ws)
                if prev:
                    old_room, old_peer, _old_acc = _meta_parts(prev)
                    if old_room != new_room or old_peer != peer or _old_acc != account:
                        _finalize_voice_billing(ws)
                        old_peers = _ROOMS.get(old_room, {})
                        was_present = old_peers.get(old_peer) is ws
                        if old_peers.get(old_peer) is ws:
                            del old_peers[old_peer]
                        _CONN_META.pop(ws, None)
                        _VOICE_GRACE_UNTIL.pop(ws, None)
                        room = ""
                        peer = ""
                        if was_present:
                            await _on_peer_left_room(old_room, old_peer)
                    else:
                        _finalize_voice_billing(ws)
                if _is_voice_room(new_room):
                    ok, plan_snap = vb.can_join(account)
                    if not ok:
                        if prev and _CONN_META.get(ws):
                            await _kick_voice_quota(ws, new_room, peer, plan_snap)
                        else:
                            await ws.send(json.dumps({
                                "type": "error",
                                "error": "voice_quota_exhausted",
                                "room": new_room,
                                "plan": plan_snap,
                                "diagnosable": "加密语音通信时长不足。私信与文字群仍可用；可兑换/充值（充值时长早期可用至年底）。",
                            }, ensure_ascii=False))
                        continue
                # 同 room+peer 的旧连接踢掉(防重连叠加)
                _ROOMS.setdefault(new_room, {})
                old = _ROOMS[new_room].get(peer)
                if old is not None and old is not ws:
                    _finalize_voice_billing(old)
                    _CONN_META.pop(old, None)
                    _VOICE_BILL_AT.pop(old, None)
                    _VOICE_GRACE_UNTIL.pop(old, None)
                    try:
                        await old.close(code=4000)
                    except Exception:  # noqa: BLE001
                        pass
                # 语音群:同 account 只保留一条(显示名变了也会挤掉旧临时 peer)
                if _is_voice_room(new_room) and account:
                    for pid, conn in list(_ROOMS.get(new_room, {}).items()):
                        if conn is ws or pid == peer:
                            continue
                        meta = _CONN_META.get(conn)
                        if not meta:
                            continue
                        _r, _p, acc = _meta_parts(meta)
                        if acc and acc == account:
                            _finalize_voice_billing(conn)
                            _CONN_META.pop(conn, None)
                            _VOICE_BILL_AT.pop(conn, None)
                            _VOICE_GRACE_UNTIL.pop(conn, None)
                            try:
                                await conn.close(code=4000)
                            except Exception:  # noqa: BLE001
                                pass
                            if _ROOMS.get(new_room, {}).get(pid) is conn:
                                del _ROOMS[new_room][pid]
                                await _on_peer_left_room(new_room, pid)
                _ROOMS[new_room][peer] = ws
                _CONN_META[ws] = (new_room, peer, account)
                ratelimit.acquire(ws)
                room = new_room
                _VOICE_GRACE_UNTIL.pop(ws, None)
                if _is_voice_room(new_room):
                    _VOICE_BILL_AT[ws] = time.monotonic()
                else:
                    _VOICE_BILL_AT.pop(ws, None)
                others = [p for p in _ROOMS[new_room] if p != peer]
                joined = {
                    "type": "joined", "room": new_room, "peer": peer, "peers": others,
                }
                if plan_snap is not None:
                    joined["plan"] = _plan_wire(plan_snap, ok=True)
                    joined["plan"]["remaining_minutes"] = plan_snap.get("remaining_minutes")
                    joined["plan"]["enabled"] = plan_snap.get("enabled")
                await ws.send(json.dumps(joined, ensure_ascii=False))
                # 通知群其他人:新 peer 加入
                await _broadcast(
                    new_room,
                    {"type": "peer-joined", "peer": peer, "room": new_room},
                    exclude=ws,
                )
                # 晚进者同步当前视频槽持有人
                await _sync_video_slot_to(ws, new_room)
            elif mtype == "signal":
                # 必须先 join(未 join 的连接 peer 为空,不能注入信令)
                if not room or not peer:
                    continue
                # 路由到 payload 指定的 room(信令可以跨群发:主叫发到对方收件群,
                # 不必自己也在那个群)。用 msg.room,不是连接当前 room。
                target_room = str(msg.get("room", ""))[:128] or room
                if not target_room:
                    continue
                # 语音房只允许同房成员互发(防跨房向 voice-* 注入 offer/视频槽控制)
                if _is_voice_room(target_room) and target_room != room:
                    continue
                # 安全加固(2026-12-19)：per-IP 信令限流；data 必须是 JSON 对象。
                if not ratelimit.allow_signal(ws):
                    continue
                data = msg.get("data", {})
                if not isinstance(data, dict):
                    continue
                if isinstance(data, dict) and await _handle_video_control(ws, target_room, peer, data):
                    continue
                # 转发给目标群间里的其他人
                await _broadcast(target_room, {"type": "signal", "from": peer, "data": data}, exclude=ws)
            elif mtype == "ping":
                await ws.send(json.dumps({"type": "pong"}))
    except websockets.exceptions.ConnectionClosed:  # noqa: BLE001
        pass
    finally:
        ratelimit.release(ws)
        # 连接断开:从群移除并通知其他人
        _finalize_voice_billing(ws)
        meta = _CONN_META.pop(ws, None)
        _VOICE_GRACE_UNTIL.pop(ws, None)
        if meta:
            room, peer, _acc = _meta_parts(meta)
            peers = _ROOMS.get(room, {})
            if peers.get(peer) is ws:
                del peers[peer]
                await _on_peer_left_room(room, peer)


async def main() -> None:
    # 短心跳:关窗未点离开时,约 10–20s 内判定死连接并广播 peer-left(清语音名单)
    ping_interval = int(os.environ.get("WS_SIGNAL_PING_INTERVAL", "10"))
    ping_timeout = int(os.environ.get("WS_SIGNAL_PING_TIMEOUT", "10"))
    bill_on = "on" if vb.billing_enabled() else "off"
    async with serve(
        _handle, WS_HOST, WS_PORT,
        ping_interval=ping_interval, ping_timeout=ping_timeout,
    ):
        asyncio.create_task(_billing_tick_loop())
        print(
            f"WS 信令服务器就绪: ws://{WS_HOST}:{WS_PORT}  "
            f"(token 认证,群转发,ping {ping_interval}/{ping_timeout}s, "
            f"voice_billing={bill_on}, tick={_BILLING_TICK}s)"
        )
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
