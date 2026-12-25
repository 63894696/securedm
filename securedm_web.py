"""securedm_web.py — Agent-First OS 阶段 3.A SecureDM 自研 1:1 IM 端(L4)

架构 §3.A:SimpleX 协议自有前端,1:1 E2E 加密私信。复用 simplex_runtime/tools/integrity,
做成"联系人列表 + 会话窗"的 IM 形态,交互仍只有对话/确认(架构 §7.4)。

与 l4_web 的关系:l4_web 是"人↔agent 对话反馈窗"(走 daemon 工具循环);SecureDM 是
"人↔人 / 人↔agent 的 1:1 私信端",直接驱动 simplex_runtime(不经 daemon ask)。

核心功能:
  - 联系人列表(simplex_list_contacts)+ 新建邀请(simplex_create_invitation 生成链接给人)
  - 会话窗:读消息(chat_texts 持久历史)+ 发消息(simplex_send_message)
  - 文件消息:列出待下载文件(simplex_list_incoming_files)+ 下载(simplex_receive_file)
  - **签名验证标**:收到的文件若带有效签名清单,显示"✓ 已验证来自 X"(simplex_verify_file_by_manifest);
    验证失败醒目提示。发送方可选 simplex_send_file_signed 发签名文件。
  - token 认证(与 l4_web 同一信任根文件)。
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import simplex_tools as st  # noqa: E402
import simplex_files as sf  # noqa: E402
# integrity 依赖 cryptography；便携包若漏装不能拖垮整站（异地曾因此 18801 永不监听）
try:
    import simplex_integrity as si  # noqa: E402
except Exception as _si_import_err:  # noqa: BLE001

    class _SiStub:
        @staticmethod
        def call_tool(name: str, args: Optional[dict] = None) -> dict[str, Any]:
            return {
                "ok": False,
                "error": "simplex_integrity 不可用",
                "diagnosable": (
                    "签名校验模块未加载（常见：内嵌 Python 缺 cryptography）。"
                    f" 原始错误: {_si_import_err!r}"
                ),
            }

    si = _SiStub()  # type: ignore[assignment]
import simplex_a2h as sa  # noqa: E402
import simplex_totp as stotp  # noqa: E402
import voice_billing as vb  # noqa: E402
# 免登录免 Key 联网检索（Bing RSS / DDG）；个人 key 调用时按需从用户环境变量读取。
try:
    import prisir_search as websearch  # noqa: E402
except Exception:  # noqa: BLE001
    websearch = None  # 缺模块时接口返回明确错误，不拖垮整站
# AnyTXT 新版官方 MCP 本地全文检索（127.0.0.1:9924，免登录免 Key，不上传）。
try:
    import prisir_anytxt_mcp as localsearch  # noqa: E402
except Exception:  # noqa: BLE001
    localsearch = None


def _web_api(kind: str, req: dict[str, Any] | None) -> dict[str, Any]:
    """UI/RPC 共用的检索入口：key 在 websearch 内部调用时按需读用户环境变量。"""
    if websearch is None:
        return {"ok": False, "error": "search module unavailable"}
    data = req or {}
    q = str(data.get("query") or "").strip()[:500]
    if not q:
        return {"ok": False, "error": "empty query"}
    try:
        limit = max(1, min(int(data.get("limit", 8) or 8), 30))
        r = (websearch.search(q, limit=limit, timeout=12.0) if kind == "search"
             else websearch.answer(q, limit=limit, timeout=20.0))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    out = dict(r)
    out.pop("answer", None) if kind == "search" else None
    return {"ok": bool(r.get("ok")), "output": out,
            "error": "" if r.get("ok") else "no_result"}


def _local_api(kind: str, req: dict[str, Any] | None) -> dict[str, Any]:
    """UI/RPC 共用的 AnyTXT MCP 本地检索入口；本地文件内容按不可信数据处理。"""
    if localsearch is None:
        return {"ok": False, "error": "anytxt module unavailable"}
    data = req or {}
    try:
        if kind == "status":
            out = localsearch.status()
        elif kind == "roots":
            out = {"ok": True, "roots": localsearch.list_index_roots()}
        elif kind == "search":
            q = str(data.get("query") or "").strip()[:500]
            if not q:
                return {"ok": False, "error": "empty query"}
            out = localsearch.search(
                q,
                limit=max(1, min(int(data.get("limit", 8) or 8), 100)),
                roots=data.get("roots") or None,
                filter_ext=str(data.get("filter_ext") or "*"),
            )
        elif kind == "fragment":
            out = localsearch.get_fragment(
                data.get("fid", ""), str(data.get("pattern") or ""))
        elif kind == "fragment_all":
            out = localsearch.get_fragment_all(
                data.get("fid", ""), str(data.get("pattern") or ""),
                top_k=max(1, min(int(data.get("top_k", 10) or 10), 300)))
        elif kind == "text":
            out = localsearch.get_text(data.get("fid", ""))
        elif kind == "sync":
            folder = str(data.get("folder") or "").strip()
            if not folder:
                return {"ok": False, "error": "empty folder"}
            out = localsearch.sync_index(folder)
        else:
            return {"ok": False, "error": f"unknown local action: {kind}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    ok = bool(out.get("ok", True))
    return {"ok": ok, "output": out, "error": "" if ok else "no_result"}
import securedm_i18n_pack as _i18n  # noqa: E402
import securedm_collab_bus as collab  # noqa: E402
from simplex_runtime import SimplexRuntime  # noqa: E402

DM_HOST = os.environ.get("DM_HOST", "127.0.0.1")
DM_PORT = int(os.environ.get("DM_PORT", "18801"))
# 实例身份(多实例部署时区分):DM_IDENTITY=显示名,DM_DB=该实例独立的 simplex 数据目录前缀
DM_IDENTITY = os.environ.get("DM_IDENTITY", "prisiragent")
DM_DB_PREFIX = os.environ.get("DM_DB_PREFIX", "")
# 托管站(SECUREDM_HOSTED=1)默认关闭文件:VPS 不做文件长期保存则不可开放传文件。
# SECUREDM_ALLOW_FILES 显式覆盖;SECUREDM_MAX_UPLOAD_BYTES 默认 10MiB(书/短音频/短视频)。
SECUREDM_HOSTED = os.environ.get("SECUREDM_HOSTED", "").strip().lower() in ("1", "true", "yes", "on")
_files_env = os.environ.get("SECUREDM_ALLOW_FILES", "").strip().lower()
if _files_env in ("1", "true", "yes", "on"):
    SECUREDM_ALLOW_FILES = True
elif _files_env in ("0", "false", "no", "off"):
    SECUREDM_ALLOW_FILES = False
else:
    SECUREDM_ALLOW_FILES = not SECUREDM_HOSTED
try:
    SECUREDM_MAX_UPLOAD_BYTES = int(os.environ.get("SECUREDM_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
except ValueError:
    SECUREDM_MAX_UPLOAD_BYTES = 10 * 1024 * 1024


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


def _state_file_path(env_name: str, filename: str) -> Path:
    """配置文件路径:优先环境变量,回退用户目录默认位置。

    同一台机器跑多个实例时,不设变量就会共写 ~/.local/share/aureon 下的同一份
    配置;给每个实例设自己的变量即可完全隔离。
    """
    _v = (os.environ.get(env_name) or "").strip()
    if _v:
        return Path(_v).expanduser()
    return Path.home() / ".local" / "share" / "aureon" / filename


_OPEN_API_CFG_PATH = _state_file_path("SECUREDM_OPEN_API_FILE", "securedm_open_api.json")
_NOTIFY_CFG_PATH = _state_file_path("SECUREDM_NOTIFY_FILE", "securedm_notify.json")
_NETWORK_CFG_PATH = _state_file_path("SECUREDM_NETWORK_FILE", "securedm_network.json")
_PREFS_CFG_PATH = _state_file_path("SECUREDM_PREFS_FILE", "securedm_prefs.json")
_GROUP_AGENT_KEY = _state_file_path("SECUREDM_GROUP_AGENT_KEY_FILE", "securedm_group_agent.key")


def _files_blocked_response() -> dict[str, Any]:
    return {
        "ok": False,
        "error": "files_disabled",
        "diagnosable": (
            "托管密信未开放文件传输:VPS 不做文件保存。"
            f"上限策略 SECUREDM_MAX_UPLOAD_BYTES={SECUREDM_MAX_UPLOAD_BYTES}。"
        ),
    }


def _token() -> str:
    try:
        if _TOKEN_FILE.exists():
            return _TOKEN_FILE.read_text(encoding="utf-8").strip()
    except Exception:  # noqa: BLE001
        pass
    return os.environ.get("L4_TOKEN", "")


_ACCESS_TOKEN = _token()


def _ok(o, **e):
    return {"ok": True, "output": o, **e}


def _err(r, d="", **e):
    return {"ok": False, "error": r, "diagnosable": d, **e}


def _open_api_cfg_defaults() -> dict[str, Any]:
    try:
        chat_port = int(os.environ.get("CHATROOM_PORT", "18811"))
    except ValueError:
        chat_port = 18811
    return {
        "enabled": False,  # 默认关:需显式打开才允许 agent 读明文
        "preferred_port": int(DM_PORT),
        "chatroom_port": chat_port,
    }


def load_open_api_cfg() -> dict[str, Any]:
    cfg = _open_api_cfg_defaults()
    env = os.environ.get("SECUREDM_OPEN_API", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        cfg["enabled"] = True
    elif env in ("0", "false", "no", "off"):
        cfg["enabled"] = False
    try:
        if _OPEN_API_CFG_PATH.is_file():
            raw = json.loads(_OPEN_API_CFG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "enabled" in raw:
                    cfg["enabled"] = bool(raw["enabled"])
                if "preferred_port" in raw:
                    try:
                        p = int(raw["preferred_port"])
                        if 1 <= p <= 65535:
                            cfg["preferred_port"] = p
                    except (TypeError, ValueError):
                        pass
                if "chatroom_port" in raw:
                    try:
                        p = int(raw["chatroom_port"])
                        if 1 <= p <= 65535:
                            cfg["chatroom_port"] = p
                    except (TypeError, ValueError):
                        pass
    except Exception:  # noqa: BLE001
        pass
    return cfg


def save_open_api_cfg(patch: dict[str, Any]) -> dict[str, Any]:
    cfg = load_open_api_cfg()
    if "enabled" in patch:
        cfg["enabled"] = bool(patch["enabled"])
    if "preferred_port" in patch and patch["preferred_port"] is not None:
        try:
            p = int(patch["preferred_port"])
            if not (1 <= p <= 65535):
                return _err("invalid_port", "端口须在 1–65535")
            cfg["preferred_port"] = p
        except (TypeError, ValueError):
            return _err("invalid_port", "端口须为数字")
    if "chatroom_port" in patch and patch["chatroom_port"] is not None:
        try:
            p = int(patch["chatroom_port"])
            if not (1 <= p <= 65535):
                return _err("invalid_port", "群聊端口须在 1–65535")
            cfg["chatroom_port"] = p
        except (TypeError, ValueError):
            return _err("invalid_port", "群聊端口须为数字")
    try:
        _OPEN_API_CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _OPEN_API_CFG_PATH.write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")
    note = "已保存。"
    if cfg["preferred_port"] != DM_PORT:
        note += f" HTTP 端口改到 {cfg['preferred_port']} 需重启密信后生效(当前仍是 {DM_PORT})。"
    return _ok(cfg, diagnosable=note)


def open_api_enabled() -> bool:
    return bool(load_open_api_cfg().get("enabled"))


def _notify_cfg_defaults() -> dict[str, Any]:
    # 未设铃声路径 = 不响。agent/设置写入本地音频绝对路径后才播放。
    return {
        "ringtone_path": "",
        "builtin": True,  # 内置轻提示音(默认开，私信可感知，无需用户配文件)
        "dm": True,       # 私信是否响
        "group": False,   # 普通群消息是否响（@我 另有强提醒，不受此限）
        "preview": False, # 系统通知是否显示消息正文（默认关：锁屏/通知栏隐私红线）
        "mute_all": False,# 全部静音（含 @我 与系统通知；仍计未读角标）
    }


def load_notify_cfg() -> dict[str, Any]:
    cfg = _notify_cfg_defaults()
    try:
        if _NOTIFY_CFG_PATH.is_file():
            raw = json.loads(_NOTIFY_CFG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "ringtone_path" in raw:
                    cfg["ringtone_path"] = str(raw.get("ringtone_path") or "").strip()
                for k in ("builtin", "dm", "group", "preview", "mute_all"):
                    if k in raw:
                        cfg[k] = bool(raw[k])
    except Exception:  # noqa: BLE001
        pass
    return cfg


def save_notify_cfg(patch: dict[str, Any]) -> dict[str, Any]:
    cfg = load_notify_cfg()
    if "ringtone_path" in patch:
        path = str(patch.get("ringtone_path") or "").strip()
        if path:
            p = Path(path)
            if not p.is_file():
                return _err("ringtone_missing", f"找不到铃声文件: {path}")
            if p.suffix.lower() not in (".wav", ".mp3", ".ogg", ".m4a", ".aac", ".webm"):
                return _err("ringtone_type", "仅支持 wav/mp3/ogg/m4a/aac/webm")
            cfg["ringtone_path"] = str(p.resolve())
        else:
            cfg["ringtone_path"] = ""
    for k in ("builtin", "dm", "group", "preview", "mute_all"):
        if k in patch:
            cfg[k] = bool(patch[k])
    try:
        _NOTIFY_CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _NOTIFY_CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")
    note = "已保存提醒设置。"
    if cfg["mute_all"]:
        note += " 已全部静音（含 @我），仍计未读角标。"
    else:
        note += " 内置提示音已开。" if cfg["builtin"] else " 内置提示音已关。"
    note += " 通知正文默认隐藏。" if not cfg["preview"] else " 通知正文已显示（锁屏可见）。"
    if cfg["ringtone_path"]:
        note += f" 自定义铃声: {cfg['ringtone_path']}"
    return _ok(cfg, diagnosable=note)


def api_notify_settings_get() -> dict[str, Any]:
    cfg = load_notify_cfg()
    path = cfg.get("ringtone_path") or ""
    return _ok({
        **cfg,
        "configured": bool(path),
        "exists": bool(path and Path(path).is_file()),
        "audio_url": "/dm/api/ringtone_audio" if path else "",
        "builtin_audio_url": "/dm/api/builtin_chime",
        "config_path": str(_NOTIFY_CFG_PATH),
        "note": "内置提示音默认开启；通知正文默认隐藏。自定义 ringtone_path 优先于内置音，全部仅本机生效。",
    })


def api_notify_settings_set(ringtone_path=None, dm=None, group=None, builtin=None, preview=None, mute_all=None) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    if ringtone_path is not None:
        patch["ringtone_path"] = ringtone_path
    if dm is not None:
        patch["dm"] = dm
    if group is not None:
        patch["group"] = group
    if builtin is not None:
        patch["builtin"] = builtin
    if preview is not None:
        patch["preview"] = preview
    if mute_all is not None:
        patch["mute_all"] = mute_all
    return save_notify_cfg(patch)


def _builtin_chime_wav(tier: str = "dm") -> bytes:
    """本地合成短提示音（纯内存 WAV，无外部资产、无网络请求）。"""
    import io
    import math
    import struct
    import wave

    notes = [(660, 0.09), (880, 0.12)] if tier != "mention" else [(784, 0.08), (1046, 0.08), (1318, 0.12)]
    rate = 22050
    frames = bytearray()
    for freq, dur in notes:
        n = int(rate * dur)
        for i in range(n):
            t = i / rate
            env = min(1.0, i / (rate * 0.008)) * max(0.0, 1.0 - i / n)
            # 轻正弦 + 少量二次谐波，柔和低侵入
            v = 0.24 * env * (math.sin(2 * math.pi * freq * t) + 0.18 * math.sin(4 * math.pi * freq * t))
            frames += struct.pack("<h", int(max(-1.0, min(1.0, v)) * 32767))
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(frames))
    return buf.getvalue()


def _network_cfg_defaults() -> dict[str, Any]:
    try:
        from simplex_runtime import DEFAULT_SMP_SERVER, DEFAULT_XFTP_SERVER
        smp, xftp = DEFAULT_SMP_SERVER, DEFAULT_XFTP_SERVER
    except Exception:  # noqa: BLE001
        smp = os.environ.get("SECUREDM_SMP_SERVER", "").strip()
        xftp = os.environ.get("SECUREDM_XFTP_SERVER", "").strip()
    return {
        "smp_server": smp,
        "xftp_server": xftp,
        "socks_proxy": "",  # empty = direct; else host:port
        # 群聊 / 语音信令公网中继（异地必须一致）
        "chatroom_public_host": "wss://signal.dreamproject.qzz.io/chat",
        "ws_signal_public_host": "wss://signal.dreamproject.qzz.io/ws",
        # ICE/TURN 服务器数组(标准 RTCPeerConnection iceServers 格式)。
        # 空 = 前端沿用默认 STUN;填 TURN 可跨对称 NAT/企业防火墙。
        "ice_servers": [],
    }


def load_network_cfg() -> dict[str, Any]:
    cfg = _network_cfg_defaults()
    try:
        if _NETWORK_CFG_PATH.is_file():
            raw = json.loads(_NETWORK_CFG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if raw.get("smp_server"):
                    cfg["smp_server"] = str(raw["smp_server"]).strip()
                if "xftp_server" in raw and str(raw.get("xftp_server") or "").strip():
                    cfg["xftp_server"] = str(raw["xftp_server"]).strip()
                if "socks_proxy" in raw:
                    cfg["socks_proxy"] = str(raw.get("socks_proxy") or "").strip()
                if raw.get("chatroom_public_host"):
                    cfg["chatroom_public_host"] = str(raw["chatroom_public_host"]).strip()
                if raw.get("ws_signal_public_host"):
                    cfg["ws_signal_public_host"] = str(raw["ws_signal_public_host"]).strip()
                if "ice_servers" in raw:
                    v = raw.get("ice_servers")
                    if isinstance(v, list):
                        clean = []
                        for item in v:
                            if not isinstance(item, dict) or not item.get("urls"):
                                continue
                            entry = {"urls": str(item["urls"]).strip()}
                            # 凭据只放这里,不写日志/不回显到普通 API
                            if item.get("username"):
                                entry["username"] = str(item["username"]).strip()
                            if item.get("credential"):
                                entry["credential"] = str(item["credential"]).strip()
                            if item.get("credentialType"):
                                entry["credentialType"] = str(item["credentialType"]).strip()
                            clean.append(entry)
                        cfg["ice_servers"] = clean
    except Exception:  # noqa: BLE001
        pass
    # env overrides (installer / advanced)
    env_smp = os.environ.get("SECUREDM_SMP_SERVER", "").strip()
    env_xftp = os.environ.get("SECUREDM_XFTP_SERVER", "").strip()
    env_socks = os.environ.get("SECUREDM_SOCKS_PROXY", "").strip()
    if env_smp and not _NETWORK_CFG_PATH.is_file():
        cfg["smp_server"] = env_smp
    if env_xftp and not _NETWORK_CFG_PATH.is_file():
        cfg["xftp_server"] = env_xftp
    if env_socks and not _NETWORK_CFG_PATH.is_file():
        cfg["socks_proxy"] = env_socks
    env_chat = os.environ.get("CHATROOM_PUBLIC_HOST", "").strip()
    env_ws = os.environ.get("WS_SIGNAL_PUBLIC_HOST", "").strip()
    if env_chat:
        cfg["chatroom_public_host"] = env_chat
    if env_ws:
        cfg["ws_signal_public_host"] = env_ws
    # SECUREDM_ICE_SERVERS: JSON 数组字符串,格式同 RTCPeerConnection iceServers。
    env_ice = os.environ.get("SECUREDM_ICE_SERVERS", "").strip()
    if env_ice:
        try:
            parsed = json.loads(env_ice)
            if isinstance(parsed, list) and all(isinstance(x, dict) and x.get("urls") for x in parsed):
                cfg["ice_servers"] = [
                    {k: str(v).strip() for k, v in x.items() if k in ("urls", "username", "credential", "credentialType")}
                    for x in parsed
                ]
        except Exception:  # noqa: BLE001
            pass
    return cfg


def _validate_socks(socks: str) -> str | None:
    s = (socks or "").strip()
    if not s:
        return None
    # host:port  or  [ipv6]:port — keep simple: host:port with digits port
    if s.lower() in ("off", "none", "direct"):
        return None
    if "://" in s:
        return "SOCKS 只需 host:port，例如 127.0.0.1:1080（不要写 socks5://）"
    if ":" not in s:
        return "SOCKS 格式应为 host:port"
    host, _, port = s.rpartition(":")
    if not host or not port.isdigit() or not (1 <= int(port) <= 65535):
        return "SOCKS 端口无效"
    return None


def save_network_cfg(patch: dict[str, Any], *, apply_live: bool = True) -> dict[str, Any]:
    cfg = load_network_cfg()
    if "smp_server" in patch:
        smp = str(patch.get("smp_server") or "").strip()
        if not smp:
            return _err("smp_empty", "SMP 地址不能为空")
        if not smp.lower().startswith("smp://"):
            return _err("smp_format", "SMP 地址须以 smp:// 开头")
        cfg["smp_server"] = smp
    if "xftp_server" in patch:
        xftp = str(patch.get("xftp_server") or "").strip()
        if xftp and not xftp.lower().startswith("xftp://"):
            return _err("xftp_format", "XFTP 地址须以 xftp:// 开头（可留空用默认）")
        if xftp:
            cfg["xftp_server"] = xftp
        else:
            cfg["xftp_server"] = _network_cfg_defaults()["xftp_server"]
    if "socks_proxy" in patch:
        socks = str(patch.get("socks_proxy") or "").strip()
        err = _validate_socks(socks)
        if err:
            return _err("socks_format", err)
        if socks.lower() in ("off", "none", "direct"):
            socks = ""
        cfg["socks_proxy"] = socks
    if "chatroom_public_host" in patch:
        ch = str(patch.get("chatroom_public_host") or "").strip()
        if not ch:
            ch = _network_cfg_defaults()["chatroom_public_host"]
        cfg["chatroom_public_host"] = ch
    if "ws_signal_public_host" in patch:
        wh = str(patch.get("ws_signal_public_host") or "").strip()
        if not wh:
            wh = _network_cfg_defaults()["ws_signal_public_host"]
        cfg["ws_signal_public_host"] = wh
    try:
        _NETWORK_CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _NETWORK_CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")

    live: dict[str, Any] = {"applied": False}
    if apply_live:
        try:
            rt = _rt()
            live = rt.apply_network_config(
                smp_server=cfg["smp_server"],
                xftp_server=cfg["xftp_server"],
                socks_proxy=cfg["socks_proxy"],
            )
        except Exception as e:  # noqa: BLE001
            live = {"applied": False, "note": f"热更新失败: {e!r}（已落盘，重启后生效）"}

    note = "网络设置已保存。"
    if live.get("applied"):
        note += " 已热更新 SMP/XFTP。"
    elif live.get("note"):
        note += " " + str(live["note"])
    if "chatroom_public_host" in patch or "ws_signal_public_host" in patch:
        note += " 群/信令中继改动请刷新页面后生效。"
    return _ok({**cfg, "live": live, "config_path": str(_NETWORK_CFG_PATH)}, diagnosable=note)


def api_network_settings_get() -> dict[str, Any]:
    cfg = load_network_cfg()
    defaults = _network_cfg_defaults()
    live_smp = live_xftp = live_socks = None
    try:
        rt = _rt()
        if rt._thread and rt._thread.is_alive():
            st_ = rt.status()
            live_smp = st_.get("smp_server")
            live_xftp = st_.get("xftp_server")
            live_socks = st_.get("socks_proxy")
    except Exception:  # noqa: BLE001
        pass
    return _ok({
        **cfg,
        "defaults": defaults,
        "live_smp": live_smp,
        "live_xftp": live_xftp,
        "live_socks": live_socks,
        "config_path": str(_NETWORK_CFG_PATH),
        "note": "改 SMP/XFTP/SOCKS 后保存即可；已运行时会热更新。清空 SOCKS = 直连。",
    })


def api_network_settings_set(
    smp_server=None,
    xftp_server=None,
    socks_proxy=None,
    chatroom_public_host=None,
    ws_signal_public_host=None,
    reset: bool = False,
) -> dict[str, Any]:
    if reset:
        defaults = _network_cfg_defaults()
        return save_network_cfg({
            "smp_server": defaults["smp_server"],
            "xftp_server": defaults["xftp_server"],
            "socks_proxy": "",
            "chatroom_public_host": defaults["chatroom_public_host"],
            "ws_signal_public_host": defaults["ws_signal_public_host"],
        }, apply_live=True)
    patch: dict[str, Any] = {}
    if smp_server is not None:
        patch["smp_server"] = smp_server
    if xftp_server is not None:
        patch["xftp_server"] = xftp_server
    if socks_proxy is not None:
        patch["socks_proxy"] = socks_proxy
    if chatroom_public_host is not None:
        patch["chatroom_public_host"] = chatroom_public_host
    if ws_signal_public_host is not None:
        patch["ws_signal_public_host"] = ws_signal_public_host
    if not patch:
        return api_network_settings_get()
    return save_network_cfg(patch, apply_live=True)


def _prefs_cfg_defaults() -> dict[str, Any]:
    return {
        "auto_accept_contacts": False,  # 长期地址连入自动接受
        "auto_receive_files": False,    # 对方发文件自动下载
    }


def load_prefs_cfg() -> dict[str, Any]:
    cfg = _prefs_cfg_defaults()
    try:
        if _PREFS_CFG_PATH.is_file():
            raw = json.loads(_PREFS_CFG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "auto_accept_contacts" in raw:
                    cfg["auto_accept_contacts"] = bool(raw["auto_accept_contacts"])
                if "auto_receive_files" in raw:
                    cfg["auto_receive_files"] = bool(raw["auto_receive_files"])
    except Exception:  # noqa: BLE001
        pass
    return cfg


def save_prefs_cfg(patch: dict[str, Any], *, apply_live: bool = True) -> dict[str, Any]:
    cfg = load_prefs_cfg()
    if "auto_accept_contacts" in patch:
        cfg["auto_accept_contacts"] = bool(patch["auto_accept_contacts"])
    if "auto_receive_files" in patch:
        cfg["auto_receive_files"] = bool(patch["auto_receive_files"])
    try:
        _PREFS_CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _PREFS_CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")

    live: dict[str, Any] = {"applied": False}
    if apply_live:
        try:
            rt = _rt()
            live = rt.apply_prefs(
                auto_accept_contacts=cfg["auto_accept_contacts"],
                auto_receive_files=cfg["auto_receive_files"],
            )
        except Exception as e:  # noqa: BLE001
            live = {"applied": False, "note": f"热更新失败: {e!r}（已落盘）"}

    note = "偏好已保存。"
    if live.get("applied"):
        note += " 已热更新。"
    elif live.get("note"):
        note += " " + str(live["note"])
    return _ok({**cfg, "live": live, "config_path": str(_PREFS_CFG_PATH)}, diagnosable=note)


def api_prefs_get() -> dict[str, Any]:
    cfg = load_prefs_cfg()
    return _ok({
        **cfg,
        "config_path": str(_PREFS_CFG_PATH),
        "note": "自动接受仅对「长期地址」连入生效；自动下载仅私信文件。默认均关闭。",
    })


def api_prefs_set(auto_accept_contacts=None, auto_receive_files=None) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    if auto_accept_contacts is not None:
        patch["auto_accept_contacts"] = auto_accept_contacts
    if auto_receive_files is not None:
        patch["auto_receive_files"] = auto_receive_files
    if not patch:
        return api_prefs_get()
    return save_prefs_cfg(patch, apply_live=True)


def api_collab_get(room: str = "") -> dict[str, Any]:
    """设置页 / 输入框 @ 补全用：不依赖开放 API 总开关。"""
    seats_r = collab.list_seats()
    packs_r = collab.list_packs()
    hub_id = ""
    if seats_r.get("ok"):
        hub_id = str((seats_r.get("output") or {}).get("active_pack_id") or "")
    policy = collab.load_mention_policy(room)
    rp = collab.resolve_room_pack(room) if room else {
        "pack_id": hub_id or collab.default_pack_id(),
        "source": "hub",
        "hub_pack_id": hub_id or collab.default_pack_id(),
    }
    active_id = str(rp.get("pack_id") or hub_id or collab.default_pack_id())
    pack_r = collab.load_pack(active_id)
    aliases: list[str] = []
    for s in ((seats_r.get("output") or {}).get("seats") or []):
        for a in (s.get("aliases") or []):
            if a and a not in aliases:
                aliases.append(str(a))
        for a in (s.get("seat_id"), s.get("display_name"), s.get("slot")):
            if a and str(a) not in aliases:
                aliases.append(str(a))
    pack_aliases: list[dict[str, Any]] = []
    _can_recv = getattr(collab, "can_receive_dispatch", None)
    if pack_r.get("ok"):
        for slot, sdef in (((pack_r.get("output") or {}).get("pack") or {}).get("slots") or {}).items():
            try:
                recv_ok = bool(_can_recv(slot)) if callable(_can_recv) else True
            except Exception:  # noqa: BLE001
                recv_ok = True
            pack_aliases.append({
                "slot": slot,
                "aliases": list((sdef or {}).get("aliases") or []) + [slot],
                "can_receive_dispatch": recv_ok,
            })
    seats_out = (seats_r.get("output") or {}).get("seats") or []
    closer = collab.resolve_room_closer(room).get("output") or {}
    closer_id = str(closer.get("seat_id") or "")
    for s in seats_out:
        if not isinstance(s, dict):
            continue
        if closer_id and str(s.get("seat_id") or "") == closer_id:
            s["is_room_closer"] = True
        env_name = str(s.get("api_key_env") or ((s.get("endpoint") or {}).get("api_key_env") if isinstance(s.get("endpoint"), dict) else "") or "").strip()
        s["has_env_key"] = bool(env_name and _env_api_key(env_name))
        # Key✓：本机密钥文件或环境变量已有值
        s["key_ready"] = bool(s.get("has_api_key") or s.get("has_env_key"))
        if s.get("endpoint_ready") and not s.get("key_ready"):
            s["endpoint_ready"] = False
    lead_only = bool(policy.get("lead_only_agent_dispatch", True))
    dispatchable = [
        str(s.get("display_name") or s.get("seat_id") or "")
        for s in seats_out
        if isinstance(s, dict) and s.get("can_receive_dispatch")
    ]
    if lead_only:
        at_hint = (
            "lead_only：仅领队或群 closer 可向专家派活。"
            + (" 可派：" + "、".join(dispatchable[:6]) if dispatchable else " 先登记 worker/advisor/reviewer 席位。")
        )
    else:
        at_hint = "任意 Agent 可互相 @。" + (
            (" 可派：" + "、".join(dispatchable[:6])) if dispatchable else ""
        )
    return _ok({
        "active_pack_id": hub_id or collab.default_pack_id(),
        "room_pack_id": str(policy.get("pack_id") or "") or None,
        "resolved_pack_id": active_id,
        "pack_source": rp.get("source") or "hub",
        "pack": (pack_r.get("output") or {}) if pack_r.get("ok") else None,
        "pack_ok": bool(pack_r.get("ok")),
        "pack_error": None if pack_r.get("ok") else (pack_r.get("diagnosable") or pack_r.get("error")),
        "packs": (packs_r.get("output") or {}).get("packs") or [],
        "packs_dir": (packs_r.get("output") or {}).get("packs_dir"),
        "seats": seats_out,
        "mention_policy": policy,
        "room_closer": closer,
        "at_aliases": aliases,
        "pack_slot_aliases": pack_aliases,
        "at_dispatch_hint": at_hint.strip(),
        "room": room or None,
        "room_status": (collab.room_collab_status(room).get("output") or {}) if room else None,
        "flow": ((pack_r.get("output") or {}).get("pack") or {}).get("flow") if pack_r.get("ok") else None,
        "pack_summary": ((pack_r.get("output") or {}).get("pack") or {}).get("summary") if pack_r.get("ok") else None,
        "note": "选流程图即选协作方式；点泳道绑定人或 Agent。自定义流程用「导入」。并行派活写不同「目标:」或「新开任务」。",
    })

def _collab_emit_task(action: str, out: Any, **extra: Any) -> None:
    """任务线程变更 → 唤醒正在长轮询的 Agent（非 mention，不过滤）。"""
    try:
        if not isinstance(out, dict):
            return
        emit_agent_event(
            "task",
            action=action,
            room=out.get("room"),
            task_id=out.get("task_id"),
            status=out.get("status"),
            assignee_seat_id=out.get("assignee_seat_id"),
            actor_seat_id=out.get("last_actor_seat_id"),
            **extra,
        )
    except Exception:  # noqa: BLE001
        pass


def _env_api_key(name: str) -> str:
    """读进程环境变量；Windows 下再回落 User 环境（密信常以服务方式起、未继承 User env）。"""
    name = str(name or "").strip()
    if not name:
        return ""
    val = (os.environ.get(name) or "").strip()
    if val:
        return val
    # 常见别名
    aliases = {
        "DEEPSEEK_API_KEY2": ("DEEPSEEK_API_KEY",),
        "DEEPSEEK_API_KEY": ("DEEPSEEK_API_KEY2",),
        "GLM_API_KEY": ("ZAI_API_KEY", "ZHIPU_API_KEY"),
        "BAILIAN_API_KEY": ("DASHSCOPE_API_KEY",),
        "MOONSHOT_API_KEY": ("KIMI_API_KEY",),
        "KIMI_API_KEY": ("MOONSHOT_API_KEY",),
    }
    for alt in aliases.get(name, ()):
        val = (os.environ.get(alt) or "").strip()
        if val:
            return val
    if os.name == "nt":
        try:
            import winreg  # noqa: PLC0415

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as key:
                for cand in (name, *aliases.get(name, ())):
                    try:
                        raw, _ = winreg.QueryValueEx(key, cand)
                        if raw:
                            return str(raw).strip()
                    except OSError:
                        continue
        except Exception:  # noqa: BLE001
            pass
    return ""


def _seat_llm_review_note(task: dict[str, Any], *, seat: dict[str, Any]) -> tuple[bool, str]:
    """用席位 endpoint 调一次 chat，生成验收结论（A3 DeepSeek 真审）。"""
    from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

    ep = seat.get("endpoint") if isinstance(seat.get("endpoint"), dict) else {}
    model = str(ep.get("model") or "").strip()
    api_base = str(ep.get("api_base") or "").strip()
    api_key_env = str(ep.get("api_key_env") or "").strip()
    if not model or not api_base or not api_key_env:
        return False, "席位未绑定 api_base/api_key_env，无法 LLM 验收"
    key = _env_api_key(api_key_env)
    if not key:
        return False, f"缺少环境变量 {api_key_env}"
    arts = task.get("artifacts") if isinstance(task.get("artifacts"), list) else []
    last = arts[-1] if arts and isinstance(arts[-1], dict) else {}
    prompt = (
        "你是密信群 closer/领队。根据任务与产物写一句验收结论。\n"
        "只输出一行：对得上写「已核对：…」，对不上写「未通过：…」。不要其它前缀。\n\n"
        f"目标：{task.get('goal') or ''}\n"
        f"验收标准：{task.get('acceptance') or ''}\n"
        f"产物摘要：{last.get('summary') or ''}\n"
        f"如何验收：{last.get('how_to_verify') or ''}\n"
    )
    ok, text = _openai_compat_complete(
        model, prompt, max_tokens=400, api_base=api_base, api_key=key,
    )
    if not ok:
        return False, text
    note = (text or "").strip().splitlines()[0].strip()[:400]
    if not note:
        return False, "empty llm review"
    return True, note


def api_collab_set(req: dict[str, Any] | None = None) -> dict[str, Any]:
    """POST: set_active_pack | mention_policy/room_roles | seat_* | pack_export/import | emit_mention | task_*。"""
    req = req if isinstance(req, dict) else {}
    action = str(req.get("action") or req.get("op") or "").strip()
    if action in ("set_active_pack", "active_pack"):
        return collab.set_active_pack(str(req.get("pack_id") or req.get("id") or ""))
    if action in ("mention_policy", "policy", "room_roles"):
        return collab.save_mention_policy(
            allow_agent_mention_agent=(
                bool(req["allow_agent_mention_agent"])
                if "allow_agent_mention_agent" in req else None
            ),
            lead_only_agent_dispatch=(
                bool(req["lead_only_agent_dispatch"])
                if "lead_only_agent_dispatch" in req else None
            ),
            require_brief_on_dispatch=(
                bool(req["require_brief_on_dispatch"])
                if "require_brief_on_dispatch" in req else None
            ),
            closer_seat_id=req.get("closer_seat_id") if "closer_seat_id" in req else None,
            reviewer_seat_id=req.get("reviewer_seat_id") if "reviewer_seat_id" in req else None,
            pack_id=req.get("pack_id") if "pack_id" in req else None,
            room=str(req.get("room") or ""),
        )
    if action in ("set_room_pack", "room_pack"):
        return collab.set_room_pack(
            str(req.get("room") or ""),
            str(req.get("pack_id") or req.get("id") or ""),
        )
    if action in ("seat_upsert", "upsert_seat"):
        aliases = req.get("aliases")
        if aliases is not None and not isinstance(aliases, list):
            aliases = [str(aliases)]
        ep = req.get("endpoint")
        if not isinstance(ep, dict):
            ep = {}
        # 允许扁平字段覆盖 endpoint
        if req.get("model") or req.get("api_base") or req.get("api_key_env") or req.get("endpoint_label"):
            ep = dict(ep)
            if req.get("model"):
                ep["model"] = str(req.get("model") or "")
            if req.get("endpoint_label") or req.get("label"):
                ep["label"] = str(req.get("endpoint_label") or req.get("label") or "")
            if "api_base" in req:
                ep["api_base"] = str(req.get("api_base") or "").rstrip("/")
            if "api_key_env" in req:
                ep["api_key_env"] = str(req.get("api_key_env") or "")
        api_key = req.get("api_key") if "api_key" in req else None
        clear_key = bool(req.get("clear_api_key"))
        return collab.upsert_seat(
            str(req.get("seat_id") or req.get("id") or ""),
            display_name=str(req.get("display_name") or req.get("name") or ""),
            slot=str(req.get("slot") or ""),
            kind=str(req.get("kind") or "agent"),
            vendor=str(req.get("vendor") or ""),
            aliases=aliases,
            mcp_endpoint=str(req.get("mcp_endpoint") or ""),
            acl=req.get("acl") if isinstance(req.get("acl"), dict) else None,
            endpoint=ep or None,
            api_key=str(api_key) if api_key is not None else None,
            clear_api_key=clear_key,
        )
    if action in ("seat_test_endpoint", "test_endpoint", "test_seat_llm"):
        return _seat_test_endpoint(req)
    if action in ("seat_apply_presets", "apply_presets", "apply_production_seats"):
        # A1：一键登记生产 Agent + 人席；可选把当前群 closer 设为人席
        from securedm_seat_presets import human_seats, production_seats  # noqa: PLC0415

        tier = str(req.get("tier") or "smoke").strip() or "smoke"
        include_humans = bool(req.get("include_humans", True))
        room = str(req.get("room") or "")
        closer = str(req.get("closer_seat_id") or "").strip()
        if include_humans and not closer:
            closer = "human-alice"
        applied: list[dict[str, Any]] = []
        seats = list(human_seats()) if include_humans else []
        seats.extend(production_seats(tier=tier))
        for s in seats:
            r = collab.upsert_seat(
                str(s.get("seat_id") or ""),
                display_name=str(s.get("display_name") or ""),
                slot=str(s.get("slot") or ""),
                kind=str(s.get("kind") or "agent"),
                vendor=str(s.get("vendor") or ""),
                aliases=list(s.get("aliases") or []),
                endpoint=s.get("endpoint"),
            )
            applied.append({
                "seat_id": s.get("seat_id"),
                "ok": bool(r.get("ok")),
                "kind": s.get("kind"),
                "slot": s.get("slot"),
                "error": None if r.get("ok") else (r.get("error") or r.get("diagnosable")),
            })
        policy_out = None
        if room and closer:
            pr = collab.save_mention_policy(
                room=room,
                closer_seat_id=closer,
                lead_only_agent_dispatch=True,
                allow_agent_mention_agent=True,
            )
            policy_out = pr.get("output") if pr.get("ok") else {"ok": False, "error": pr.get("error")}
        ok_n = sum(1 for a in applied if a.get("ok"))
        return _ok({
            "applied": applied,
            "count": ok_n,
            "tier": tier,
            "include_humans": include_humans,
            "closer_seat_id": closer or None,
            "room": room or None,
            "policy": policy_out,
        }, diagnosable=f"已登记 {ok_n}/{len(applied)} 个预设席位"
           + (f"；群 closer={closer}" if room and closer else ""))
    if action in ("seat_apply_backup", "apply_backup", "apply_aihubmix_backup"):
        # C3：仅 AIHubMix 备用席；不进生产一键、不改 closer
        from securedm_seat_presets import backup_aihubmix_seats, backup_hint_zh  # noqa: PLC0415

        vendor = str(req.get("vendor") or "aihubmix").strip().lower() or "aihubmix"
        if vendor not in ("aihubmix", "ah"):
            return _err(
                "backup_vendor_unsupported",
                "C3 备用目前仅支持 vendor=aihubmix（见 docs/securedm-aihubmix-backup.md）",
            )
        tier = str(req.get("tier") or "smoke").strip() or "smoke"
        slot = str(req.get("slot") or "worker").strip() or "worker"
        applied: list[dict[str, Any]] = []
        for s in backup_aihubmix_seats(tier=tier, slot=slot):
            r = collab.upsert_seat(
                str(s.get("seat_id") or ""),
                display_name=str(s.get("display_name") or ""),
                slot=str(s.get("slot") or ""),
                kind=str(s.get("kind") or "agent"),
                vendor=str(s.get("vendor") or ""),
                aliases=list(s.get("aliases") or []),
                endpoint=s.get("endpoint"),
            )
            applied.append({
                "seat_id": s.get("seat_id"),
                "ok": bool(r.get("ok")),
                "kind": s.get("kind"),
                "slot": s.get("slot"),
                "backup": True,
                "error": None if r.get("ok") else (r.get("error") or r.get("diagnosable")),
            })
        ok_n = sum(1 for a in applied if a.get("ok"))
        return _ok({
            "applied": applied,
            "count": ok_n,
            "tier": tier,
            "vendor": "aihubmix",
            "hint": backup_hint_zh(tier=tier),
        }, diagnosable=f"已登记 {ok_n} 个 AIHubMix 备用席（不进生产默认）")
    if action in ("seat_remove", "remove_seat"):
        return collab.remove_seat(str(req.get("seat_id") or req.get("id") or ""))
    if action in ("pack_export", "export_pack"):
        return collab.export_pack_zip(
            str(req.get("pack_id") or req.get("id") or ""),
            str(req.get("dest_path") or req.get("path") or ""),
        )
    if action in ("pack_import", "import_pack"):
        return collab.import_pack_zip(
            str(req.get("zip_path") or req.get("path") or ""),
            str(req.get("pack_id") or req.get("id") or ""),
            activate=bool(req.get("activate", False)),
        )
    if action in ("emit_mention", "notify_mention"):
        text = str(req.get("text") or "")
        room = str(req.get("room") or "")
        sender_name = str(req.get("sender_name") or req.get("name") or DM_IDENTITY)
        sender_seat_id = str(req.get("sender_seat_id") or "")
        channel = str(req.get("channel") or ("group" if room else "dm"))
        parsed = collab.parse_mentions(text, room=room)
        resolved = list((parsed.get("output") or {}).get("resolved") or [])
        if not resolved:
            return _ok({"emitted": False, "mentions": []}, diagnosable="正文无已登记 @")
        sender = collab.resolve_sender_seat(sender_name, sender_seat_id)
        allowed = collab.check_mention_allowed(sender, resolved, room=room)
        if not allowed.get("ok"):
            return allowed
        brief_chk = collab.check_dispatch_brief(text, resolved, room=room)
        if not brief_chk.get("ok"):
            return brief_chk
        # 先开任务再推事件，保证长轮询 peer 能从 mention.task_id 直接取卡（P3b.1）
        force_new = bool(req.get("force_new") or req.get("parallel"))
        task_r = collab.open_task_from_mention(
            room=room,
            text=text,
            mentions=resolved,
            sender_seat_id=str(sender.get("seat_id") or ""),
            sender_name=sender_name,
            force_new=force_new,
        ) if room else _ok({"created": False})
        task_out = task_r.get("output") if task_r.get("ok") else None
        # @领队 / @参谋 / @专家 一律开任务：专家卡优先；仅 @领队则开编排卡
        lead_hits = [
            m for m in resolved
            if str(m.get("slot") or "") == "lead"
            or str(m.get("seat_id") or "").startswith("lead")
        ]
        if room and lead_hits and not (isinstance(task_out, dict) and task_out.get("task_id")):
            lead_sid = str(lead_hits[0].get("seat_id") or "")
            if not lead_sid:
                for s in (collab.list_seats().get("output") or {}).get("seats") or []:
                    if str((s or {}).get("slot") or "") == "lead":
                        lead_sid = str(s.get("seat_id") or "")
                        break
            lead_task = collab.open_lead_orchestration_task(
                room=room,
                text=text,
                lead_seat_id=lead_sid,
                sender_seat_id=str(sender.get("seat_id") or ""),
                sender_name=sender_name,
            )
            if lead_task.get("ok") and isinstance(lead_task.get("output"), dict):
                task_out = lead_task["output"]
        task_id = ""
        if isinstance(task_out, dict):
            task_id = str(task_out.get("task_id") or "")
        payload = collab.build_mention_event(
            channel=channel,
            text=text,
            mentions=resolved,
            sender_seat_id=str(sender.get("seat_id") or ""),
            sender_name=sender_name,
            room=room,
            contact_id=str(req.get("contact_id") or ""),
        )
        if task_id:
            payload["task_id"] = task_id
        seq = emit_agent_event("mention", **payload)
        return _ok({
            "emitted": True,
            "seq": seq,
            "mentions": resolved,
            "brief_check": brief_chk.get("output") or brief_chk,
            "task": task_out,
            **payload,
        }, diagnosable=brief_chk.get("diagnosable") or "mention 已推送")
    if action in ("parse_brief", "brief_parse"):
        return collab.parse_brief(str(req.get("text") or ""), pack_id=str(req.get("pack_id") or ""))
    if action in ("check_brief", "dispatch_brief"):
        text = str(req.get("text") or "")
        room = str(req.get("room") or "")
        parsed = collab.parse_mentions(text, room=room)
        resolved = list((parsed.get("output") or {}).get("resolved") or [])
        return collab.check_dispatch_brief(text, resolved, room=room)
    if action in ("task_get", "get_task"):
        return collab.get_task(str(req.get("task_id") or req.get("id") or ""))
    if action in ("task_list", "list_tasks"):
        return collab.list_tasks(
            str(req.get("room") or ""),
            status=str(req.get("status") or ""),
            limit=int(req.get("limit") or 40),
        )
    if action in ("task_upsert", "upsert_task"):
        return collab.upsert_task(
            str(req.get("task_id") or req.get("id") or ""),
            room=str(req.get("room") or ""),
            goal=str(req.get("goal") or ""),
            scope=str(req.get("scope") or ""),
            acceptance=str(req.get("acceptance") or ""),
            forbidden=str(req.get("forbidden") or ""),
            status=str(req.get("status") or ""),
            assignee_seat_id=str(req.get("assignee_seat_id") or ""),
            assignee_slot=str(req.get("assignee_slot") or ""),
            source_text=str(req.get("source_text") or req.get("text") or ""),
            sender_seat_id=str(req.get("sender_seat_id") or ""),
            sender_name=str(req.get("sender_name") or ""),
        )
    if action in ("task_set_status", "set_task_status"):
        res = collab.set_task_status(
            str(req.get("task_id") or req.get("id") or ""),
            str(req.get("status") or ""),
            actor_seat_id=str(req.get("actor_seat_id") or ""),
            note=str(req.get("note") or ""),
        )
        if res.get("ok"):
            _collab_emit_task("status", res.get("output"), note=str(req.get("note") or ""))
        return res
    if action in ("task_add_artifact", "add_artifact"):
        res = collab.add_task_artifact(
            str(req.get("task_id") or req.get("id") or ""),
            summary=str(req.get("summary") or ""),
            how_to_verify=str(req.get("how_to_verify") or ""),
            from_seat_id=str(req.get("from_seat_id") or ""),
            set_awaiting_review=bool(req.get("set_awaiting_review", True)),
            path=str(req.get("path") or ""),
            verify_cmd=str(req.get("verify_cmd") or ""),
        )
        if res.get("ok"):
            _collab_emit_task("artifact", res.get("output"), summary=str(req.get("summary") or ""))
        return res
    if action in ("task_verify_artifacts", "verify_artifacts"):
        return collab.verify_task_artifacts(str(req.get("task_id") or req.get("id") or ""))
    if action in ("task_add_blocker", "add_blocker"):
        res = collab.add_task_blocker(
            str(req.get("task_id") or req.get("id") or ""),
            text=str(req.get("text") or req.get("blocker") or ""),
            from_seat_id=str(req.get("from_seat_id") or ""),
        )
        if res.get("ok"):
            _collab_emit_task("blocker", res.get("output"), text=str(req.get("text") or req.get("blocker") or ""))
        return res
    if action in ("task_clear_blocker", "clear_blocker", "resolve_blocker", "unblock"):
        idx = req.get("index")
        try:
            idx_i = int(idx) if idx is not None and str(idx) != "" else None
        except (TypeError, ValueError):
            idx_i = None
        res = collab.clear_task_blocker(
            str(req.get("task_id") or req.get("id") or ""),
            index=idx_i,
            note=str(req.get("note") or ""),
            actor_seat_id=str(req.get("actor_seat_id") or req.get("from_seat_id") or ""),
            clear_all=bool(req.get("clear_all", True if idx_i is None else False)),
        )
        if res.get("ok"):
            _collab_emit_task(
                "unblock",
                res.get("output"),
                note=str(req.get("note") or ""),
                cleared=(res.get("output") or {}).get("cleared"),
            )
        return res
    if action in ("task_review", "review_task"):
        res = collab.review_task(
            str(req.get("task_id") or req.get("id") or ""),
            str(req.get("decision") or req.get("status") or ""),
            actor_seat_id=str(req.get("actor_seat_id") or ""),
            note=str(req.get("note") or ""),
            room=str(req.get("room") or ""),
        )
        if res.get("ok"):
            _collab_emit_task(
                "review",
                res.get("output"),
                decision=str(req.get("decision") or ""),
                note=str(req.get("note") or ""),
            )
        return res
    if action in ("task_llm_review", "llm_review", "llm_accept"):
        # A3：用领队 DeepSeek（或指定席位）先写验收结论，再走 closer 门禁 review
        task_id = str(req.get("task_id") or req.get("id") or "").strip()
        room = str(req.get("room") or "")
        actor = str(req.get("actor_seat_id") or "").strip()
        reviewer = str(req.get("reviewer_seat_id") or req.get("llm_seat_id") or "lead-ds").strip()
        decision = str(req.get("decision") or "accept").strip().lower() or "accept"
        if decision not in ("accept", "reject", "revise"):
            decision = "accept"
        if not task_id:
            return _err("missing_task_id", "需要 task_id")
        st = collab.list_tasks()
        if not st.get("ok"):
            return st
        tasks = (st.get("output") or {}).get("tasks") or []
        task = next((t for t in tasks if isinstance(t, dict) and str(t.get("task_id") or "") == task_id), None)
        if not task:
            return _err("task_not_found", f"任务不存在: {task_id}")
        seats_r = collab.list_seats()
        seats = (seats_r.get("output") or {}).get("seats") or [] if seats_r.get("ok") else []
        seat = next((s for s in seats if isinstance(s, dict) and str(s.get("seat_id") or "") == reviewer), None)
        if not seat:
            return _err("reviewer_seat_missing", f"审稿席位不存在: {reviewer}，请先一键登记生产席位")
        llm_ok, note = _seat_llm_review_note(task, seat=seat)
        if not llm_ok:
            return _err("llm_review_failed", note)
        # 若模型写了「未通过」且调用方未强制 decision，默认 reject
        force = bool(req.get("force_decision"))
        if not force and decision == "accept" and ("未通过" in note or note.lower().startswith("reject")):
            decision = "reject"
        if not actor:
            # 优先群 closer，否则 human-alice，否则 reviewer 本人
            pol = collab.load_mention_policy(room)
            actor = str((pol or {}).get("closer_seat_id") or "").strip() or "human-alice"
        res = collab.review_task(
            task_id, decision, actor_seat_id=actor, note=f"[LLM:{reviewer}] {note}", room=room,
        )
        if res.get("ok"):
            _collab_emit_task(
                "review",
                res.get("output"),
                decision=decision,
                note=note,
                llm_seat_id=reviewer,
            )
        out = dict(res) if isinstance(res, dict) else {"ok": False, "error": "bad_review"}
        if isinstance(out.get("output"), dict):
            out["output"] = {**out["output"], "llm_note": note, "llm_seat_id": reviewer, "decision": decision}
        else:
            out["llm_note"] = note
            out["llm_seat_id"] = reviewer
        return out
    if action in ("room_status", "collab_status"):
        return collab.room_collab_status(str(req.get("room") or ""))
    if action in ("task_delete", "delete_task"):
        res = collab.delete_task(
            str(req.get("task_id") or req.get("id") or ""),
            hard=bool(req.get("hard", True)),
        )
        if res.get("ok"):
            _collab_emit_task("deleted", res.get("output"), note="delete")
        return res
    if action in ("task_clear_room", "clear_room_tasks"):
        res = collab.clear_room_tasks(
            str(req.get("room") or ""),
            mode=str(req.get("mode") or "closed"),
        )
        if res.get("ok"):
            emit_agent_event(
                "task",
                action="clear_room",
                room=str(req.get("room") or ""),
                mode=str(req.get("mode") or "closed"),
                count=int((res.get("output") or {}).get("count") or 0),
                no_auto_reply=True,
            )
        return res
    if action in ("task_request_gate", "request_human_gate", "request_gate"):
        res = collab.request_human_gate(
            str(req.get("task_id") or req.get("id") or ""),
            summary=str(req.get("summary") or ""),
            question=str(req.get("question") or ""),
            actor_seat_id=str(req.get("actor_seat_id") or ""),
        )
        if res.get("ok"):
            _collab_emit_task("gate_request", res.get("output"), note=str(req.get("summary") or "")[:200])
        return res
    if action in ("task_human_decide", "human_decide", "human_gate"):
        res = collab.human_decide(
            str(req.get("task_id") or req.get("id") or ""),
            str(req.get("decision") or ""),
            note=str(req.get("note") or ""),
            actor_name=str(req.get("actor_name") or req.get("sender_name") or ""),
        )
        if res.get("ok"):
            out = res.get("output") if isinstance(res.get("output"), dict) else {}
            _collab_emit_task(
                "human_decide",
                out,
                decision=str((out or {}).get("human_gate", {}).get("decision") or req.get("decision") or ""),
                note=str(req.get("note") or ""),
            )
            # 拍板后继续领队工具环
            try:
                _schedule_lead_resume_after_gate(out or {}, room=str(req.get("room") or ""))
            except Exception:  # noqa: BLE001
                pass
        return res
    if action in ("coding_brief", "task_coding_brief", "format_coding_brief"):
        tid = str(req.get("task_id") or req.get("id") or "").strip()
        return collab.format_coding_brief(task_id=tid)
    if action in ("handoff_coding", "task_handoff_coding", "open_coding"):
        # Slice 3t: Task → T3 coding draft context only (R4; no auto-send)
        tid = str(req.get("task_id") or req.get("id") or "").strip()
        res = collab.handoff_coding(tid)
        if res.get("ok"):
            _collab_emit_task(
                "coding_handoff",
                res.get("output"),
                note="context_only",
            )
        return res
    return _err(
        "unknown_action",
        "action 须为 set_active_pack / mention_policy / room_roles / seat_* / seat_test_endpoint "
        "/ pack_export / pack_import / emit_mention / parse_brief / task_* / task_llm_review "
        "/ task_request_gate / task_human_decide / task_delete / task_clear_room / room_status "
        "/ coding_brief / handoff_coding",
    )


def api_open_api_settings_get() -> dict[str, Any]:
    cfg = load_open_api_cfg()
    return _ok({
        **cfg,
        "listening_port": DM_PORT,
        "listening_host": DM_HOST,
        "config_path": str(_OPEN_API_CFG_PATH),
        "base_now": f"http://127.0.0.1:{DM_PORT}",
        "base_after_restart": f"http://127.0.0.1:{cfg['preferred_port']}",
        "group_ws": f"ws://127.0.0.1:{cfg['chatroom_port']}",
    })


def api_open_api_settings_set(enabled=None, preferred_port=None, chatroom_port=None) -> dict[str, Any]:
    patch: dict[str, Any] = {}
    if enabled is not None:
        patch["enabled"] = enabled
    if preferred_port is not None:
        patch["preferred_port"] = preferred_port
    if chatroom_port is not None:
        patch["chatroom_port"] = chatroom_port
    return save_open_api_cfg(patch)


def _chatroom_ws_url() -> str:
    pub = os.environ.get("CHATROOM_PUBLIC_HOST", "").strip()
    if not pub:
        try:
            pub = str((load_network_cfg() or {}).get("chatroom_public_host") or "").strip()
        except Exception:  # noqa: BLE001
            pub = ""
    if not pub:
        pub = "wss://signal.dreamproject.qzz.io/chat"
    if pub.startswith("ws://") or pub.startswith("wss://"):
        return pub
    return f"ws://{pub}"


def _group_agent_identity():
    """持久 agent 群身份(与 UI 共用 chatroom 协议)。"""
    import chatroom_client as cc  # noqa: WPS433
    _GROUP_AGENT_KEY.parent.mkdir(parents=True, exist_ok=True)
    if _GROUP_AGENT_KEY.is_file():
        try:
            return cc.Identity.load(_GROUP_AGENT_KEY)
        except Exception:  # noqa: BLE001
            pass
    ident = cc.Identity.generate()
    try:
        ident.save(_GROUP_AGENT_KEY)
    except Exception:  # noqa: BLE001
        pass
    return ident


def _agent_e2e_state() -> dict[str, Any]:
    """agent/席位短连接用 suite=2 E2E 材料(本机文件):x25519 私钥 + 房间钥账本。"""
    import base64 as _b64
    import secrets as _secrets
    p = _GROUP_AGENT_KEY.with_name(_GROUP_AGENT_KEY.name + ".e2e.json")
    st: dict[str, Any] = {"x25519_priv": "", "rooms": {}}
    try:
        if p.is_file():
            raw_st = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw_st, dict):
                st = raw_st
    except Exception:  # noqa: BLE001
        st = {"x25519_priv": "", "rooms": {}}
    if not st.get("x25519_priv"):
        st["x25519_priv"] = _b64.b64encode(_secrets.token_bytes(32)).decode()
        _agent_e2e_save(st)
    return st


def _agent_e2e_save(st: dict[str, Any]) -> None:
    p = _GROUP_AGENT_KEY.with_name(_GROUP_AGENT_KEY.name + ".e2e.json")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(st), encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    except Exception:  # noqa: BLE001
        pass


def _agent_x25519(priv32: bytes):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    return X25519PrivateKey.from_private_bytes(priv32)


def _agent_x25519_pub(priv32: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization as _ser
    return _agent_x25519(priv32).public_key().public_bytes(
        _ser.Encoding.Raw, _ser.PublicFormat.Raw)


def _agent_hkdf_key(shared: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes as _h
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=_h.SHA256(), length=32,
                salt=b"\x00" * 32, info=b"securedm-roomkey-v1").derive(shared)


def _agent_unwrap_roomkey(priv32: bytes, eph_b64: str, nonce_b64: str, ct_b64: str) -> bytes:
    import base64 as _b64
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    shared = _agent_x25519(priv32).exchange(
        X25519PublicKey.from_public_bytes(_b64.b64decode(eph_b64)))
    return AESGCM(_agent_hkdf_key(shared)).decrypt(
        _b64.b64decode(nonce_b64), _b64.b64decode(ct_b64), None)


def _agent_seal_text(key32: bytes, text: str) -> tuple[str, str]:
    import base64 as _b64
    import secrets as _secrets
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = _secrets.token_bytes(12)
    ct = AESGCM(key32).encrypt(nonce, text.encode("utf-8"), None)
    return _b64.b64encode(nonce).decode(), _b64.b64encode(ct).decode()


def _agent_open_text(key32: bytes, nonce_b64: str, ct_b64: str) -> str:
    import base64 as _b64
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key32).decrypt(
        _b64.b64decode(nonce_b64), _b64.b64decode(ct_b64), None).decode("utf-8")


def _agent_room_key(st: dict[str, Any], room: str, epoch: int | None = None) -> bytes | None:
    import base64 as _b64
    ent = (st.get("rooms") or {}).get(room)
    if not isinstance(ent, dict):
        return None
    try:
        ep = int(ent.get("cur", -1)) if epoch is None else int(epoch)
    except (TypeError, ValueError):
        return None
    kb = (ent.get("keys") or {}).get(str(ep))
    if not kb:
        return None
    try:
        return _b64.b64decode(kb)
    except Exception:  # noqa: BLE001
        return None


def _agent_set_room_key(st: dict[str, Any], room: str, epoch: int, key32: bytes) -> None:
    import base64 as _b64
    rooms = st.setdefault("rooms", {})
    ent = rooms.setdefault(room, {"cur": -1, "keys": {}})
    ent.setdefault("keys", {})[str(int(epoch))] = _b64.b64encode(key32).decode()
    if int(epoch) > int(ent.get("cur", -1)):
        ent["cur"] = int(epoch)
    _agent_e2e_save(st)


def _group_oneshot(
    room: str,
    display_name: str,
    *,
    text: str | None = None,
    mentions: list | None = None,
    since_seq: int = 0,
    invite: str = "",
    want_history: bool = False,
    want_members: bool = False,
    leave: bool = True,
    timeout_sec: float = 12.0,
    admin_action: str = "",
    admin_target: str = "",
    admin_invite: str = "",
) -> dict[str, Any]:
    """短连接:join → 可选 history/members/send/kick/mute/invite/transfer → leave。供 agent RPC。

    E2E(suite=2，2026-12-19 接入)：text/history 场景 join 公告 e2e_x25519，等待群主/持钥者
    下发 key-dist 后用房间钥加密发言(ctext)、按 epoch 解历史；拿不到钥则拒绝发送(不回落明文)。
    """
    try:
        import websocket  # noqa: WPS433
    except Exception as e:  # noqa: BLE001
        return _err("websocket_missing", f"需要 websocket-client: {e}")
    import base64 as _b64
    import hashlib as _hl
    import chatroom_client as cc  # noqa: WPS433

    room = (room or "").strip()
    name = (display_name or "").strip() or DM_IDENTITY
    if not room:
        return _err("need_room", "请提供 room")
    ident = _group_agent_identity()
    url = _chatroom_ws_url()
    joined = None
    history: list[dict] = []
    members: list[dict] = []
    errors: list[str] = []
    need_e2e = (text is not None) or bool(want_history)
    est = _agent_e2e_state()
    try:
        xpriv = _b64.b64decode(est["x25519_priv"])
        xpub_b64 = _b64.b64encode(_agent_x25519_pub(xpriv)).decode()
    except Exception as e:  # noqa: BLE001
        return _err("group_e2e_init_failed", f"群 E2E 密钥初始化失败: {e!r}")
    pub_b64 = _b64.b64encode(ident.pub_bytes).decode()
    text_sent = False
    history_received = False
    grace_until: float | None = None
    await_key_until: float | None = None
    try:
        ws = websocket.create_connection(url, timeout=timeout_sec)
    except Exception as e:  # noqa: BLE001
        return _err("group_connect_failed", f"连不上群中继 {url}: {e}")

    def _post_text(txt: str) -> bool:
        nonlocal text_sent
        body = None
        if need_e2e:
            key = _agent_room_key(est, room)
            if key is None:
                return False
            ent = (est.get("rooms") or {}).get(room) or {}
            epoch = int(ent.get("cur", 0))
            nonce_b64, ct_b64 = _agent_seal_text(key, txt)
            body = {"kind": "ctext", "suite": 2, "epoch": epoch, "room": room,
                    "nonce": nonce_b64, "ct": ct_b64}
        else:
            body = {"kind": "text", "text": txt}
        mention_payload = mentions if isinstance(mentions, list) else []
        sig = ident.sign(cc._canonical({  # noqa: SLF001
            "room": room, "body": body, "user_id": ident.user_id,
        }))
        ws.send(json.dumps({
            "type": "post", "room": room, "user_id": ident.user_id,
            "display_name": name, "body": body,
            "pubkey": pub_b64, "sig": sig,
        }, ensure_ascii=False))
        text_sent = True
        return True

    def _maybe_take_keydist(msg: dict) -> bool:
        b = msg.get("body") or {}
        if not isinstance(b, dict) or b.get("kind") != "key-dist" or int(b.get("suite") or 0) != 2:
            return False
        # 只认验签通过且指纹==user_id 的 key-dist(与 Web 端一致，防投毒)
        pk, sg, uid = str(msg.get("pubkey", "")), str(msg.get("sig", "")), str(msg.get("user_id", ""))
        if not pk or not sg:
            return False
        try:
            fp = _b64.urlsafe_b64encode(_hl.sha256(_b64.b64decode(pk)).digest()).decode().rstrip("=")[:16]
            if fp != uid:
                return False
            if not cc.verify(pk, cc._canonical({"room": room, "body": b, "user_id": uid}), sg):  # noqa: SLF001
                return False
        except Exception:  # noqa: BLE001
            return False
        to_uid = str(b.get("to_user_id") or "")
        if to_uid and to_uid != ident.user_id:
            return False
        try:
            key = _agent_unwrap_roomkey(xpriv, str(b.get("eph", "")), str(b.get("nonce", "")), str(b.get("ct", "")))
            _agent_set_room_key(est, room, int(b.get("epoch") or 0), key)
            return True
        except Exception:  # noqa: BLE001
            return False

    try:
        join = {
            "type": "join",
            "room": room,
            "user_id": ident.user_id,
            "display_name": name,
            "token": _ACCESS_TOKEN or _token(),
            "is_bot": True,
            "pubkey": pub_b64,
            # 身份凭据(防同 user_id 顶号):确定性 Ed25519 签名 → relay 存 sha256
            "join_secret": ident.sign(b"join-claim:" + room.encode("utf-8")),
        }
        if need_e2e:
            join["e2e_x25519"] = xpub_b64
            join["suites"] = [2]
            # e2e-key 身份绑定：用 Ed25519 身份私钥签 canon({type:'e2e-key',...})
            join["e2e_x25519_sig"] = ident.sign(cc._canonical({  # noqa: SLF001
                "type": "e2e-key", "room": room,
                "user_id": ident.user_id, "x25519": xpub_b64,
            }))
        if invite:
            join["invite"] = invite
        ws.send(json.dumps(join, ensure_ascii=False))
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            # 历史已收到且过了等钥宽限 → 结束；等钥超时 → 结束
            if history_received and grace_until is not None and time.time() >= grace_until:
                break
            if await_key_until is not None and time.time() >= await_key_until:
                break
            try:
                ws.settimeout(max(0.1, deadline - time.time()))
                raw = ws.recv()
            except Exception:  # noqa: BLE001
                break
            try:
                msg = json.loads(raw)
            except Exception:  # noqa: BLE001
                continue
            t = msg.get("type")
            if t == "joined":
                joined = msg
                members = list(msg.get("members") or [])
                if admin_action in ("kick", "mute", "unmute", "transfer") and admin_target:
                    ws.send(json.dumps({
                        "type": admin_action, "room": room, "user_id": ident.user_id,
                        "target": admin_target,
                    }, ensure_ascii=False))
                elif admin_action == "set-invite":
                    ws.send(json.dumps({
                        "type": "set-invite", "room": room, "user_id": ident.user_id,
                        "invite": admin_invite,
                    }, ensure_ascii=False))
                elif admin_action == "revoke-invite":
                    ws.send(json.dumps({
                        "type": "revoke-invite", "room": room, "user_id": ident.user_id,
                    }, ensure_ascii=False))
                elif want_history:
                    ws.send(json.dumps({"type": "read", "room": room, "since_seq": int(since_seq or 0)}))
                elif want_members and not members:
                    ws.send(json.dumps({"type": "members", "room": room}))
                elif text is not None:
                    if _post_text(text):
                        break
                    await_key_until = time.time() + min(3.0, max(0.5, timeout_sec - 0.5))
                else:
                    break
            elif t == "msg":
                if need_e2e:
                    _maybe_take_keydist(msg)
                    if text is not None and not text_sent and _agent_room_key(est, room) is not None:
                        if _post_text(text):
                            break
                    if want_history and isinstance(msg.get("body"), dict) and (msg.get("body") or {}).get("kind") == "ctext":
                        history.append(msg)
            elif t == "history":
                history = list(msg.get("msgs") or [])
                history_received = True
                grace_until = time.time() + 0.9  # 留窗口等群主随后到的 key-dist
            elif t == "members":
                members = list(msg.get("members") or [])
                break
            elif t in ("kicked-ok", "mute-ok", "unmute-ok", "invite-set", "invite-revoked", "transfer-ok"):
                break
            elif t == "error":
                errors.append(str(msg.get("error") or msg.get("diagnosable") or msg))
                break
        if leave and joined is not None:
            try:
                ws.send(json.dumps({"type": "leave", "room": room, "user_id": ident.user_id}))
            except Exception:  # noqa: BLE001
                pass
    finally:
        try:
            ws.close()
        except Exception:  # noqa: BLE001
            pass
    if errors and joined is None:
        return _err("group_error", errors[0])
    if joined is None:
        return _err("group_timeout", f"加入 {room} 超时({url})")
    if text is not None and not text_sent:
        return _err(
            "group_no_room_key",
            "未能取得群房间密钥（需群主/持钥成员在线一次以分发密钥）；已拒绝回落明文发送。",
        )
    # 历史摘要供 agent/前端阅读:ctext 按 epoch 解密(无钥→None),旧明文 body.text 保留兼容
    plain = []
    for m in history:
        body = m.get("body") or {}
        txt = None
        if isinstance(body, dict):
            if body.get("kind") == "ctext":
                key = _agent_room_key(est, room, body.get("epoch"))
                if key is not None:
                    try:
                        txt = _agent_open_text(key, str(body.get("nonce", "")), str(body.get("ct", "")))
                    except Exception:  # noqa: BLE001
                        txt = None
            else:
                txt = body.get("text")
        plain.append({
            "seq": m.get("seq"),
            "user_id": m.get("user_id"),
            "display_name": m.get("display_name"),
            "ts": m.get("ts"),
            "text": txt,
            "body": body,
        })
    return _ok({
        "room": room,
        "user_id": ident.user_id,
        "display_name": name,
        "owner": (joined or {}).get("owner"),
        "members": members,
        "history": plain if want_history else None,
        "sent": text if text_sent else None,
        "admin_action": admin_action or None,
        "admin_target": admin_target or None,
        "ws": url,
        "note": "agent 经短连接读写群;UI 壳内为长连接。",
    })


def api_group_join(room: str, name: str = "", invite: str = "") -> dict[str, Any]:
    return _group_oneshot(room, name or DM_IDENTITY, invite=invite, want_members=True, leave=True)


def api_group_history(room: str, name: str = "", since_seq: int = 0, invite: str = "") -> dict[str, Any]:
    return _group_oneshot(
        room, name or DM_IDENTITY, since_seq=since_seq, invite=invite,
        want_history=True, leave=True,
    )


def api_group_send(
    room: str,
    text: str,
    name: str = "",
    invite: str = "",
    sender_seat_id: str = "",
) -> dict[str, Any]:
    if not (text or "").strip():
        return _err("empty", "消息不能为空")
    text = text.strip()
    sender_name = name or DM_IDENTITY
    parsed = collab.parse_mentions(text, room=room)
    resolved = list((parsed.get("output") or {}).get("resolved") or [])
    sender = collab.resolve_sender_seat(sender_name, sender_seat_id)
    brief_chk: dict[str, Any] | None = None
    if resolved:
        allowed = collab.check_mention_allowed(sender, resolved, room=room)
        if not allowed.get("ok"):
            return allowed
        brief_chk = collab.check_dispatch_brief(text, resolved, room=room)
        if not brief_chk.get("ok"):
            return brief_chk
    mention_wire = []
    for m in resolved:
        if m.get("virtual"):
            mention_wire.append({"slot": m.get("slot"), "handle": m.get("handle")})
        else:
            mention_wire.append({
                "seat_id": m.get("seat_id"),
                "slot": m.get("slot"),
                "handle": m.get("handle"),
                "display_name": m.get("display_name"),
            })
    r = _group_oneshot(
        room, sender_name, text=text, mentions=mention_wire, invite=invite,
        want_history=False, leave=True,
    )
    if isinstance(r, dict) and r.get("ok"):
        task_out = None
        try:
            emit_agent_event(
                "group_sent",
                room=room,
                text=(text or "")[:200],
                name=sender_name,
                mentions=mention_wire,
            )
            if resolved:
                task_r = collab.open_task_from_mention(
                    room=room,
                    text=text,
                    mentions=resolved,
                    sender_seat_id=str(sender.get("seat_id") or ""),
                    sender_name=sender_name,
                )
                if task_r.get("ok"):
                    task_out = task_r.get("output")
                payload = collab.build_mention_event(
                    channel="group",
                    text=text,
                    mentions=resolved,
                    sender_seat_id=str(sender.get("seat_id") or ""),
                    sender_name=sender_name,
                    room=room,
                )
                if isinstance(task_out, dict) and task_out.get("task_id"):
                    payload["task_id"] = str(task_out.get("task_id") or "")
                emit_agent_event("mention", **payload)
        except Exception:  # noqa: BLE001
            pass
        if isinstance(r.get("output"), dict):
            r["output"]["mentions"] = mention_wire
            r["output"]["mention_parse"] = parsed.get("output")
            if brief_chk is not None:
                r["output"]["brief_check"] = brief_chk.get("output") or brief_chk
            if task_out is not None:
                r["output"]["task"] = task_out
    return r


def api_group_members(room: str, name: str = "", invite: str = "") -> dict[str, Any]:
    return _group_oneshot(room, name or DM_IDENTITY, invite=invite, want_members=True, leave=True)


def api_group_kick(room: str, target: str, name: str = "", invite: str = "") -> dict[str, Any]:
    if not (target or "").strip():
        return _err("need_target", "请提供 target=被踢成员 user_id")
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=invite,
        admin_action="kick", admin_target=target.strip(), leave=True,
    )


def api_group_mute(room: str, target: str, name: str = "", invite: str = "") -> dict[str, Any]:
    if not (target or "").strip():
        return _err("need_target", "请提供 target=被禁言成员 user_id")
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=invite,
        admin_action="mute", admin_target=target.strip(), leave=True,
    )


def api_group_unmute(room: str, target: str, name: str = "", invite: str = "") -> dict[str, Any]:
    if not (target or "").strip():
        return _err("need_target", "请提供 target=user_id")
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=invite,
        admin_action="unmute", admin_target=target.strip(), leave=True,
    )


def api_group_set_invite(room: str, invite_key: str, name: str = "", join_invite: str = "") -> dict[str, Any]:
    """群主设置/更换进群密码。"""
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=join_invite,
        admin_action="set-invite", admin_invite=str(invite_key or "")[:128], leave=True,
    )


def api_group_revoke_invite(room: str, name: str = "", invite: str = "") -> dict[str, Any]:
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=invite,
        admin_action="revoke-invite", leave=True,
    )


def api_group_transfer(room: str, target: str, name: str = "", invite: str = "") -> dict[str, Any]:
    if not (target or "").strip():
        return _err("need_target", "请提供 target=新群主 user_id")
    return _group_oneshot(
        room, name or DM_IDENTITY, invite=invite,
        admin_action="transfer", admin_target=target.strip(), leave=True,
    )


# ── Agent 事件长订阅(长轮询)──────────────────────────────────────────
_EVENT_SEQ = 0
_EVENT_BUF: list[dict[str, Any]] = []
_EVENT_LOCK = threading.Lock()
_EVENT_CV = threading.Condition(_EVENT_LOCK)
_EVENT_MAX = 400
_SEAT_WAKE_RECENT: dict[str, float] = {}
_SEAT_WAKE_LOCK = threading.Lock()
# 无席位 api_base 时回落本机 seat-endpoints 代理（KeyStore / 按量 env）
_SEAT_LOCAL_PROXY = (os.environ.get("SECUREDM_SEAT_PROXY") or "http://127.0.0.1:18766/v1").rstrip("/")


def _resolve_seat_llm(seat: dict[str, Any], *, seat_id: str = "", api_key_override: str = "") -> tuple[str, str, str, str]:
    """返回 (model, api_base, api_key, err)。err 非空表示无法调用。

    密钥优先级：显式 override → 本机席位密钥文件 → api_key_env 环境变量 → 本地代理。
    """
    ep = seat.get("endpoint") if isinstance(seat.get("endpoint"), dict) else {}
    ep = collab.enrich_endpoint_from_alias(dict(ep))
    model = str(ep.get("model") or "").strip()
    api_base = str(ep.get("api_base") or "").strip().rstrip("/")
    api_key_env = str(ep.get("api_key_env") or "").strip()
    if not model or model.startswith("stub:"):
        return "", "", "", "席位未绑定可用模型（在设置里填 model / URL）"
    sid = str(seat_id or seat.get("seat_id") or "").strip()
    key = (
        str(api_key_override or "").strip()
        or (collab.get_seat_api_key(sid) if sid else "")
        or (_env_api_key(api_key_env) if api_key_env else "")
    )
    if not api_base:
        api_base = _SEAT_LOCAL_PROXY
    if not key:
        if api_base.startswith("http://127.0.0.1:") or api_base.startswith("http://localhost:"):
            key = "local"
        else:
            hint = api_key_env or "API Key"
            return model, api_base, "", f"缺少密钥（请在席位设置填 API Key，或配置环境变量 {hint}）"
    return model, api_base, key, ""


def _seat_test_endpoint(req: dict[str, Any]) -> dict[str, Any]:
    """测通席位 OpenAI 兼容端点：发一句 ping，不写密钥到响应。"""
    seat_id = str(req.get("seat_id") or req.get("id") or "").strip()
    seat: dict[str, Any] = {}
    if seat_id:
        seat = dict((collab.load_seats_cfg().get("seats") or {}).get(seat_id) or {})
        seat["seat_id"] = seat_id
    ep = seat.get("endpoint") if isinstance(seat.get("endpoint"), dict) else {}
    ep = dict(ep)
    if req.get("model"):
        ep["model"] = str(req.get("model") or "").strip()
    if "api_base" in req:
        ep["api_base"] = str(req.get("api_base") or "").strip().rstrip("/")
    if req.get("api_key_env"):
        ep["api_key_env"] = str(req.get("api_key_env") or "").strip()
    seat["endpoint"] = ep
    override = str(req.get("api_key") or "").strip()
    model, api_base, key, err = _resolve_seat_llm(seat, seat_id=seat_id, api_key_override=override)
    if err:
        return _err("endpoint_not_ready", err, model=model or None, api_base=api_base or None)
    try:
        from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

        ok, body = _openai_compat_complete(
            model, "只回复一个词：pong", max_tokens=32, api_base=api_base, api_key=key,
        )
    except Exception as e:  # noqa: BLE001
        return _err("llm_call_failed", f"{type(e).__name__}: {e}", model=model, api_base=api_base)
    preview = (body or "").strip()[:240]
    if ok:
        return _ok(
            {"live": True, "model": model, "api_base": api_base, "preview": preview},
            diagnosable=f"端点可用 · {model} → {preview or '（空正文）'}",
        )
    return _err("llm_failed", preview or "调用失败", model=model, api_base=api_base)


def _group_recent_transcript(room: str, *, limit: int = 40, exclude_text: str = "") -> str:
    """拉取群近期明文，供席位唤醒当上下文（参谋/专家才能看到领队等人说过什么）。"""
    room = str(room or "").strip()
    if not room:
        return ""
    try:
        hist = _group_oneshot(
            room, "席位旁听", want_history=True, leave=True, timeout_sec=12.0,
        )
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(hist, dict) or not hist.get("ok"):
        return ""
    rows = (hist.get("output") or {}).get("history") or []
    if not isinstance(rows, list):
        return ""
    excl = str(exclude_text or "").strip()
    lines: list[str] = []
    for m in rows[-max(1, int(limit or 40)):]:
        if not isinstance(m, dict):
            continue
        body = m.get("body") if isinstance(m.get("body"), dict) else {}
        t = str((body or {}).get("text") or m.get("text") or "").strip()
        if not t:
            continue
        if excl and t == excl:
            continue
        who = str(m.get("display_name") or m.get("user_id") or "?").strip() or "?"
        # 单行压缩，避免把整段日志撑爆
        one = " ".join(t.split())
        if len(one) > 280:
            one = one[:280] + "…"
        lines.append(f"{who}: {one}")
    if not lines:
        return ""
    return "\n".join(lines[-limit:])


def _group_post_as_seat(room: str, display: str, text: str) -> dict[str, Any]:
    try:
        return _group_oneshot(room, display, text=text, leave=True, timeout_sec=25.0) or {}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def _emit_dispatch_as_lead(room: str, text: str, *, lead_seat_id: str, lead_name: str) -> dict[str, Any]:
    """领队工具环内 @专家：走与人手动相同的 emit_mention 门禁。"""
    return api_collab_set({
        "action": "emit_mention",
        "channel": "group",
        "room": room,
        "text": text,
        "sender_name": lead_name or lead_seat_id,
        "sender_seat_id": lead_seat_id,
    })


def _run_lead_wake(
    *,
    room: str,
    seat_id: str,
    seat: dict[str, Any],
    model: str,
    api_base: str,
    key: str,
    text: str,
    task_id: str = "",
    human_decision: str = "",
    human_note: str = "",
) -> None:
    display = str(seat.get("display_name") or seat_id)
    transcript = _group_recent_transcript(room, limit=36, exclude_text=text)
    try:
        from securedm_lead_loop import run_lead_orchestrator  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001
        _group_post_as_seat(room, display, f"[{display}] 领队编排未加载：{type(e).__name__}: {e}")
        return

    def _post(name: str, body: str) -> dict[str, Any]:
        return _group_post_as_seat(room, name or display, body)

    def _dispatch(body: str) -> dict[str, Any]:
        return _emit_dispatch_as_lead(room, body, lead_seat_id=seat_id, lead_name=display)

    result = run_lead_orchestrator(
        room=room,
        seat_id=seat_id,
        display_name=display,
        model=model,
        api_base=api_base,
        api_key=key,
        trigger_text=text,
        task_id=task_id,
        human_decision=human_decision,
        human_note=human_note,
        group_post=_post,
        emit_dispatch=_dispatch,
        transcript=transcript,
        max_steps=8,
    )
    emit_agent_event(
        "lead_orchestrated",
        room=room,
        seat_id=seat_id,
        ok=bool(result.get("ok")),
        task_id=str(result.get("task_id") or task_id or ""),
        awaiting_human=bool(result.get("awaiting_human")),
        step_count=int(result.get("step_count") or 0),
        no_auto_reply=True,
    )


def _schedule_lead_resume_after_gate(task_row: dict[str, Any], *, room: str = "") -> None:
    """人拍板后唤醒领队继续工具环。"""
    tid = str(task_row.get("task_id") or "").strip()
    room = str(room or task_row.get("room") or "").strip()
    lead_sid = str(task_row.get("assignee_seat_id") or "").strip()
    gate = task_row.get("human_gate") if isinstance(task_row.get("human_gate"), dict) else {}
    decision = str(gate.get("decision") or "")
    note = str(gate.get("note") or "")
    if not lead_sid:
        closer = (collab.resolve_room_closer(room).get("output") or {})
        lead_sid = str(closer.get("seat_id") or "")
    if not lead_sid:
        for s in (collab.list_seats().get("output") or {}).get("seats") or []:
            if str((s or {}).get("slot") or "") == "lead":
                lead_sid = str(s.get("seat_id") or "")
                break
    if not room or not lead_sid:
        return
    ev = {
        "kind": "human_gate_resolved",
        "room": room,
        "text": f"人已{('拍板' if decision == 'approve' else '提出修改')}：{note or decision}",
        "task_id": tid,
        "for_seats": [lead_sid],
        "human_decision": decision,
        "human_note": note,
        "sender_name": str(gate.get("actor_name") or "人"),
        "no_auto_reply": False,
    }
    threading.Thread(
        target=_seat_wake_worker, args=(ev, lead_sid),
        name=f"lead-resume-{lead_sid}", daemon=True,
    ).start()


def _seat_wake_worker(ev: dict[str, Any], seat_id: str) -> None:
    """hub 内置席位唤醒：领队走工具环；专家单次回复并自动记产物。"""
    room = str(ev.get("room") or "").strip()
    text = str(ev.get("text") or "")
    if not room or not seat_id:
        return
    kind = str(ev.get("kind") or "mention")
    dedupe = f"{room}|{seat_id}|{kind}|{hash(text) & 0xFFFFFFFF}|{ev.get('human_decision') or ''}"
    now = time.time()
    with _SEAT_WAKE_LOCK:
        for k, ts in list(_SEAT_WAKE_RECENT.items()):
            if now - ts > 90:
                _SEAT_WAKE_RECENT.pop(k, None)
        if dedupe in _SEAT_WAKE_RECENT:
            return
        _SEAT_WAKE_RECENT[dedupe] = now
    cfg = collab.load_seats_cfg()
    seat = (cfg.get("seats") or {}).get(seat_id) or {}
    if not isinstance(seat, dict):
        return
    if str(seat.get("kind") or "agent").lower() == "human":
        return
    display = str(seat.get("display_name") or seat_id)
    slot = str(seat.get("slot") or "")
    model, api_base, key, err = _resolve_seat_llm(seat, seat_id=seat_id)
    if err:
        reply = f"[{display}] 暂未就绪：{err}。请在设置里为该席位绑定模型/密钥。"
        try:
            _group_oneshot(room, display, text=reply, leave=True, timeout_sec=15.0)
        except Exception:  # noqa: BLE001
            pass
        emit_agent_event(
            "seat_replied", room=room, seat_id=seat_id, ok=False, error=err, no_auto_reply=True,
        )
        return

    # 领队 / 群 closer：工具环（说需求→拍板→继续）
    closer_id = str((collab.resolve_room_closer(room).get("output") or {}).get("seat_id") or "")
    is_lead = slot == "lead" or (closer_id and seat_id == closer_id)
    if is_lead and kind in ("mention", "human_gate_resolved"):
        _run_lead_wake(
            room=room,
            seat_id=seat_id,
            seat=seat,
            model=model,
            api_base=api_base,
            key=key,
            text=text,
            task_id=str(ev.get("task_id") or ""),
            human_decision=str(ev.get("human_decision") or ""),
            human_note=str(ev.get("human_note") or ""),
        )
        return

    sender = str(ev.get("sender_name") or "") or "有人"
    transcript = _group_recent_transcript(room, limit=36, exclude_text=text)
    ctx_block = (
        f"群内近期对话（按时间，供你回答「别人说了什么」类问题；勿编造未出现的内容）：\n{transcript}\n\n"
        if transcript else
        "（未能拉取到群历史；若被问及他人说过什么，请如实说看不到上文。）\n\n"
    )
    prompt = (
        f"你是密信协作席位「{display}」（槽位 {slot or '—'}，模型 {model}）。\n"
        f"{sender} 在群里 @ 了你。请用简洁中文直接回复（可多句），不要提工具，不要再 @ 别人。\n"
        f"若问题涉及领队/参谋/他人刚才说了什么，必须依据下方群对话摘要作答；摘要没有就说没有，不要瞎编。\n\n"
        f"{ctx_block}"
        f"当前 @ 原文：\n{text[:1500]}\n"
    )
    try:
        from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

        ok, body = _openai_compat_complete(
            model, prompt, max_tokens=1200, api_base=api_base, api_key=key,
        )
    except Exception as e:  # noqa: BLE001
        ok, body = False, f"{type(e).__name__}: {e}"
    if ok:
        reply = (body or "").strip()[:3500] or f"[{display}] 已收到。"
        if len(reply) <= 2 and ("说了什么" in text or "回了什么" in text or "什么" in text):
            reply = (
                f"{reply}\n\n[{display}提示] 回复过短。若仍答不出上文，请再 @ 一次；"
                "系统已改为唤醒时附带群近期对话。"
            )
    else:
        reply = f"[{display}] 调用模型失败：{(body or '')[:240]}"
    try:
        posted = _group_oneshot(room, display, text=reply, leave=True, timeout_sec=20.0)
    except Exception as e:  # noqa: BLE001
        emit_agent_event(
            "seat_replied", room=room, seat_id=seat_id, ok=False,
            error=f"group_post:{type(e).__name__}: {e}", no_auto_reply=True,
        )
        return
    if not isinstance(posted, dict) or not posted.get("ok"):
        emit_agent_event(
            "seat_replied", room=room, seat_id=seat_id, ok=False, model=model,
            error=f"group_post:{(posted or {}).get('error') or (posted or {}).get('diagnosable') or 'failed'}",
            llm_ok=ok, no_auto_reply=True,
        )
        return
    # 专家回帖自动记产物（口头不算 → 这里落库）
    task_id = str(ev.get("task_id") or "").strip()
    if ok and task_id and slot in ("worker", "advisor", "reviewer"):
        try:
            art = collab.add_task_artifact(
                task_id,
                summary=reply[:800],
                how_to_verify="见群内本席回复；领队核对后验收或合成方案",
                from_seat_id=seat_id,
                set_awaiting_review=(slot == "worker"),
            )
            if art.get("ok"):
                _collab_emit_task("artifact", art.get("output"), note="auto_from_wake")
        except Exception:  # noqa: BLE001
            pass
    emit_agent_event(
        "seat_replied", room=room, seat_id=seat_id, ok=ok,
        model=model, no_auto_reply=True,
    )


def _schedule_seat_wake(ev: dict[str, Any]) -> None:
    if ev.get("no_auto_reply"):
        return
    if str(ev.get("kind") or "") != "mention":
        return
    if not str(ev.get("room") or "").strip():
        return
    seats = [str(s).strip() for s in (ev.get("for_seats") or []) if str(s).strip()]
    # 虚拟槽：按 slot 找已绑定席位
    if not seats:
        cfg = collab.load_seats_cfg()
        want_slots = {str(s).strip() for s in (ev.get("for_slots") or []) if str(s).strip()}
        for sid, s in (cfg.get("seats") or {}).items():
            if str((s or {}).get("slot") or "").strip() in want_slots:
                seats.append(sid)
    for sid in seats:
        threading.Thread(
            target=_seat_wake_worker, args=(ev, sid),
            name=f"seat-wake-{sid}", daemon=True,
        ).start()


def emit_agent_event(kind: str, **payload: Any) -> int:
    """推一条事件给 agent 长轮询;返回 seq。mention 且带 room 时唤醒本机已绑定端点的席位。"""
    global _EVENT_SEQ
    with _EVENT_CV:
        _EVENT_SEQ += 1
        ev = {"seq": _EVENT_SEQ, "ts": time.time(), "kind": kind}
        ev.update(payload)
        _EVENT_BUF.append(ev)
        if len(_EVENT_BUF) > _EVENT_MAX:
            del _EVENT_BUF[: len(_EVENT_BUF) - _EVENT_MAX]
        _EVENT_CV.notify_all()
        seq = _EVENT_SEQ
    if kind == "mention" and not payload.get("no_auto_reply"):
        try:
            _schedule_seat_wake(dict(ev))
        except Exception:  # noqa: BLE001
            pass
    return seq


def api_events_poll(
    since_seq: int = 0,
    timeout_sec: float = 25.0,
    for_seat: str = "",
    for_slot: str = "",
) -> dict[str, Any]:
    """长轮询:返回 since_seq 之后的事件;无新事件则最多等 timeout_sec。

    for_seat / for_slot: 仅过滤 kind=mention 的目标;其它事件仍原样返回。
    """
    try:
        since = int(since_seq or 0)
    except Exception:  # noqa: BLE001
        since = 0
    try:
        timeout = max(0.0, min(float(timeout_sec or 0), 60.0))
    except Exception:  # noqa: BLE001
        timeout = 25.0
    seat = str(for_seat or "").strip()
    slot = str(for_slot or "").strip()
    deadline = time.time() + timeout
    with _EVENT_CV:
        while True:
            batch = [e for e in _EVENT_BUF if int(e.get("seq") or 0) > since]
            if seat or slot:
                batch = collab.filter_events_for_seat(batch, seat_id=seat, slot=slot)
            if batch or timeout <= 0:
                return _ok({
                    "events": batch,
                    "last_seq": _EVENT_SEQ,
                    "since": since,
                    "for_seat": seat or None,
                    "for_slot": slot or None,
                    "note": "agent 用 events / subscribe 长轮询;可加 for_seat/for_slot 收提及。",
                })
            remain = deadline - time.time()
            if remain <= 0:
                return _ok({
                    "events": [],
                    "last_seq": _EVENT_SEQ,
                    "since": since,
                    "for_seat": seat or None,
                    "for_slot": slot or None,
                })
            _EVENT_CV.wait(timeout=min(remain, 1.0))


# ────────────────────────────────────────────────────────────────────── #
# QR Code Generator for JavaScript — 内联进 _PAGE 的离线 QR 库
# 来源: Kazuhiko Arase <qrcode-generator> v1.4.4 (单文件零依赖)
#   https://github.com/kazuhikoarase/qrcode-generator (js/qrcode.js)
# License: MIT (http://www.opensource.org/licenses/mit-license.php)
# Copyright (c) 2009 Kazuhiko Arase。'QR Code' 为 DENSO WAVE 注册商标。
# 全文内联,无任何外部 script/img/fetch,符合 SecureDM 离线匿名约束。
# ────────────────────────────────────────────────────────────────────── #
_QRCODE_LIB = r"""
//---------------------------------------------------------------------
//
// QR Code Generator for JavaScript
//
// Copyright (c) 2009 Kazuhiko Arase
//
// URL: http://www.d-project.com/
//
// Licensed under the MIT license:
//  http://www.opensource.org/licenses/mit-license.php
//
// The word 'QR Code' is registered trademark of
// DENSO WAVE INCORPORATED
//  http://www.denso-wave.com/qrcode/faqpatent-e.html
//
//---------------------------------------------------------------------

var qrcode = function() {

  //---------------------------------------------------------------------
  // qrcode
  //---------------------------------------------------------------------

  /**
   * qrcode
   * @param typeNumber 1 to 40
   * @param errorCorrectionLevel 'L','M','Q','H'
   */
  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    _this.addData = function(data, mode) {

      mode = mode || 'Byte';

      var newData = null;

      switch(mode) {
      case 'Numeric' :
        newData = qrNumber(data);
        break;
      case 'Alphanumeric' :
        newData = qrAlphaNum(data);
        break;
      case 'Byte' :
        newData = qr8BitByte(data);
        break;
      case 'Kanji' :
        newData = qrKanji(data);
        break;
      default :
        throw 'mode:' + mode;
      }

      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    _this.createTableTag = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var qrHtml = '';

      qrHtml += '<table style="';
      qrHtml += ' border-width: 0px; border-style: none;';
      qrHtml += ' border-collapse: collapse;';
      qrHtml += ' padding: 0px; margin: ' + margin + 'px;';
      qrHtml += '">';
      qrHtml += '<tbody>';

      for (var r = 0; r < _this.getModuleCount(); r += 1) {

        qrHtml += '<tr>';

        for (var c = 0; c < _this.getModuleCount(); c += 1) {
          qrHtml += '<td style="';
          qrHtml += ' border-width: 0px; border-style: none;';
          qrHtml += ' border-collapse: collapse;';
          qrHtml += ' padding: 0px; margin: 0px;';
          qrHtml += ' width: ' + cellSize + 'px;';
          qrHtml += ' height: ' + cellSize + 'px;';
          qrHtml += ' background-color: ';
          qrHtml += _this.isDark(r, c)? '#12395b' : '#ffffff';
          qrHtml += ';';
          qrHtml += '"/>';
        }

        qrHtml += '</tr>';
      }

      qrHtml += '</tbody>';
      qrHtml += '</table>';

      return qrHtml;
    };

    _this.createSvgTag = function(cellSize, margin, alt, title) {

      var opts = {};
      if (typeof arguments[0] == 'object') {
        // Called by options.
        opts = arguments[0];
        // overwrite cellSize and margin.
        cellSize = opts.cellSize;
        margin = opts.margin;
        alt = opts.alt;
        title = opts.title;
      }

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      // Compose alt property surrogate
      alt = (typeof alt === 'string') ? {text: alt} : alt || {};
      alt.text = alt.text || null;
      alt.id = (alt.text) ? alt.id || 'qrcode-description' : null;

      // Compose title property surrogate
      title = (typeof title === 'string') ? {text: title} : title || {};
      title.text = title.text || null;
      title.id = (title.text) ? title.id || 'qrcode-title' : null;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var c, mc, r, mr, qrSvg='', rect;

      rect = 'l' + cellSize + ',0 0,' + cellSize +
        ' -' + cellSize + ',0 0,-' + cellSize + 'z ';

      qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
      qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : '';
      qrSvg += ' viewBox="0 0 ' + size + ' ' + size + '" ';
      qrSvg += ' preserveAspectRatio="xMinYMin meet"';
      qrSvg += (title.text || alt.text) ? ' role="img" aria-labelledby="' +
          escapeXml([title.id, alt.id].join(' ').trim() ) + '"' : '';
      qrSvg += '>';
      qrSvg += (title.text) ? '<title id="' + escapeXml(title.id) + '">' +
          escapeXml(title.text) + '</title>' : '';
      qrSvg += (alt.text) ? '<description id="' + escapeXml(alt.id) + '">' +
          escapeXml(alt.text) + '</description>' : '';
      qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
      qrSvg += '<path d="';

      for (r = 0; r < _this.getModuleCount(); r += 1) {
        mr = r * cellSize + margin;
        for (c = 0; c < _this.getModuleCount(); c += 1) {
          if (_this.isDark(r, c) ) {
            mc = c*cellSize+margin;
            qrSvg += 'M' + mc + ',' + mr + rect;
          }
        }
      }

      qrSvg += '" stroke="transparent" fill="black"/>';
      qrSvg += '</svg>';

      return qrSvg;
    };

    _this.createDataURL = function(cellSize, margin) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      return createDataURL(size, size, function(x, y) {
        if (min <= x && x < max && min <= y && y < max) {
          var c = Math.floor( (x - min) / cellSize);
          var r = Math.floor( (y - min) / cellSize);
          return _this.isDark(r, c)? 0 : 1;
        } else {
          return 1;
        }
      } );
    };

    _this.createImgTag = function(cellSize, margin, alt) {

      cellSize = cellSize || 2;
      margin = (typeof margin == 'undefined')? cellSize * 4 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;

      var img = '';
      img += '<img';
      img += '\u0020src="';
      img += _this.createDataURL(cellSize, margin);
      img += '"';
      img += '\u0020width="';
      img += size;
      img += '"';
      img += '\u0020height="';
      img += size;
      img += '"';
      if (alt) {
        img += '\u0020alt="';
        img += escapeXml(alt);
        img += '"';
      }
      img += '/>';

      return img;
    };

    var escapeXml = function(s) {
      var escaped = '';
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charAt(i);
        switch(c) {
        case '<': escaped += '&lt;'; break;
        case '>': escaped += '&gt;'; break;
        case '&': escaped += '&amp;'; break;
        case '"': escaped += '&quot;'; break;
        default : escaped += c; break;
        }
      }
      return escaped;
    };

    var _createHalfASCII = function(margin) {
      var cellSize = 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r1, r2, p;

      var blocks = {
        '██': '█',
        '█ ': '▀',
        ' █': '▄',
        '  ': ' '
      };

      var blocksLastLineNoMargin = {
        '██': '▀',
        '█ ': '▀',
        ' █': ' ',
        '  ': ' '
      };

      var ascii = '';
      for (y = 0; y < size; y += 2) {
        r1 = Math.floor((y - min) / cellSize);
        r2 = Math.floor((y + 1 - min) / cellSize);
        for (x = 0; x < size; x += 1) {
          p = '█';

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
            p = ' ';
          }

          if (min <= x && x < max && min <= y+1 && y+1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
            p += ' ';
          }
          else {
            p += '█';
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          ascii += (margin < 1 && y+1 >= max) ? blocksLastLineNoMargin[p] : blocks[p];
        }

        ascii += '\n';
      }

      if (size % 2 && margin > 0) {
        return ascii.substring(0, ascii.length - size - 1) + Array(size+1).join('▀');
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.createASCII = function(cellSize, margin) {
      cellSize = cellSize || 1;

      if (cellSize < 2) {
        return _createHalfASCII(margin);
      }

      cellSize -= 1;
      margin = (typeof margin == 'undefined')? cellSize * 2 : margin;

      var size = _this.getModuleCount() * cellSize + margin * 2;
      var min = margin;
      var max = size - margin;

      var y, x, r, p;

      var white = Array(cellSize+1).join('██');
      var black = Array(cellSize+1).join('  ');

      var ascii = '';
      var line = '';
      for (y = 0; y < size; y += 1) {
        r = Math.floor( (y - min) / cellSize);
        line = '';
        for (x = 0; x < size; x += 1) {
          p = 1;

          if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
            p = 0;
          }

          // Output 2 characters per pixel, to create full square. 1 character per pixels gives only half width of square.
          line += p ? white : black;
        }

        for (r = 0; r < cellSize; r += 1) {
          ascii += line + '\n';
        }
      }

      return ascii.substring(0, ascii.length-1);
    };

    _this.renderTo2dContext = function(context, cellSize) {
      cellSize = cellSize || 2;
      var length = _this.getModuleCount();
      for (var row = 0; row < length; row++) {
        for (var col = 0; col < length; col++) {
          context.fillStyle = _this.isDark(row, col) ? 'black' : 'white';
          context.fillRect(row * cellSize, col * cellSize, cellSize, cellSize);
        }
      }
    }

    return _this;
  };

  //---------------------------------------------------------------------
  // qrcode.stringToBytes
  //---------------------------------------------------------------------

  qrcode.stringToBytesFuncs = {
    'default' : function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        bytes.push(c & 0xff);
      }
      return bytes;
    }
  };

  qrcode.stringToBytes = qrcode.stringToBytesFuncs['default'];

  //---------------------------------------------------------------------
  // qrcode.createStringToBytes
  //---------------------------------------------------------------------

  /**
   * @param unicodeData base64 string of byte array.
   * [16bit Unicode],[16bit Bytes], ...
   * @param numChars
   */
  qrcode.createStringToBytes = function(unicodeData, numChars) {

    // create conversion map.

    var unicodeMap = function() {

      var bin = base64DecodeInputStream(unicodeData);
      var read = function() {
        var b = bin.read();
        if (b == -1) throw 'eof';
        return b;
      };

      var count = 0;
      var unicodeMap = {};
      while (true) {
        var b0 = bin.read();
        if (b0 == -1) break;
        var b1 = read();
        var b2 = read();
        var b3 = read();
        var k = String.fromCharCode( (b0 << 8) | b1);
        var v = (b2 << 8) | b3;
        unicodeMap[k] = v;
        count += 1;
      }
      if (count != numChars) {
        throw count + ' != ' + numChars;
      }

      return unicodeMap;
    }();

    var unknownChar = '?'.charCodeAt(0);

    return function(s) {
      var bytes = [];
      for (var i = 0; i < s.length; i += 1) {
        var c = s.charCodeAt(i);
        if (c < 128) {
          bytes.push(c);
        } else {
          var b = unicodeMap[s.charAt(i)];
          if (typeof b == 'number') {
            if ( (b & 0xff) == b) {
              // 1byte
              bytes.push(b);
            } else {
              // 2bytes
              bytes.push(b >>> 8);
              bytes.push(b & 0xff);
            }
          } else {
            bytes.push(unknownChar);
          }
        }
      }
      return bytes;
    };
  };

  //---------------------------------------------------------------------
  // QRMode
  //---------------------------------------------------------------------

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  //---------------------------------------------------------------------
  // QRErrorCorrectionLevel
  //---------------------------------------------------------------------

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  //---------------------------------------------------------------------
  // QRMaskPattern
  //---------------------------------------------------------------------

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  //---------------------------------------------------------------------
  // QRUtil
  //---------------------------------------------------------------------

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        // 1 - 9

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        // 10 - 26

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        // 27 - 40

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // QRMath
  //---------------------------------------------------------------------

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrPolynomial
  //---------------------------------------------------------------------

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // QRRSBlock
  //---------------------------------------------------------------------

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  //---------------------------------------------------------------------
  // qrBitBuffer
  //---------------------------------------------------------------------

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrNumber
  //---------------------------------------------------------------------

  var qrNumber = function(data) {

    var _mode = QRMode.MODE_NUMBER;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var data = _data;

      var i = 0;

      while (i + 2 < data.length) {
        buffer.put(strToNum(data.substring(i, i + 3) ), 10);
        i += 3;
      }

      if (i < data.length) {
        if (data.length - i == 1) {
          buffer.put(strToNum(data.substring(i, i + 1) ), 4);
        } else if (data.length - i == 2) {
          buffer.put(strToNum(data.substring(i, i + 2) ), 7);
        }
      }
    };

    var strToNum = function(s) {
      var num = 0;
      for (var i = 0; i < s.length; i += 1) {
        num = num * 10 + chatToNum(s.charAt(i) );
      }
      return num;
    };

    var chatToNum = function(c) {
      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      }
      throw 'illegal char :' + c;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrAlphaNum
  //---------------------------------------------------------------------

  var qrAlphaNum = function(data) {

    var _mode = QRMode.MODE_ALPHA_NUM;
    var _data = data;

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _data.length;
    };

    _this.write = function(buffer) {

      var s = _data;

      var i = 0;

      while (i + 1 < s.length) {
        buffer.put(
          getCode(s.charAt(i) ) * 45 +
          getCode(s.charAt(i + 1) ), 11);
        i += 2;
      }

      if (i < s.length) {
        buffer.put(getCode(s.charAt(i) ), 6);
      }
    };

    var getCode = function(c) {

      if ('0' <= c && c <= '9') {
        return c.charCodeAt(0) - '0'.charCodeAt(0);
      } else if ('A' <= c && c <= 'Z') {
        return c.charCodeAt(0) - 'A'.charCodeAt(0) + 10;
      } else {
        switch (c) {
        case ' ' : return 36;
        case '$' : return 37;
        case '%' : return 38;
        case '*' : return 39;
        case '+' : return 40;
        case '-' : return 41;
        case '.' : return 42;
        case '/' : return 43;
        case ':' : return 44;
        default :
          throw 'illegal char :' + c;
        }
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qr8BitByte
  //---------------------------------------------------------------------

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _data = data;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // qrKanji
  //---------------------------------------------------------------------

  var qrKanji = function(data) {

    var _mode = QRMode.MODE_KANJI;
    var _data = data;

    var stringToBytes = qrcode.stringToBytesFuncs['SJIS'];
    if (!stringToBytes) {
      throw 'sjis not supported.';
    }
    !function(c, code) {
      // self test for sjis support.
      var test = stringToBytes(c);
      if (test.length != 2 || ( (test[0] << 8) | test[1]) != code) {
        throw 'sjis not supported.';
      }
    }('\u53cb', 0x9746);

    var _bytes = stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function(buffer) {
      return ~~(_bytes.length / 2);
    };

    _this.write = function(buffer) {

      var data = _bytes;

      var i = 0;

      while (i + 1 < data.length) {

        var c = ( (0xff & data[i]) << 8) | (0xff & data[i + 1]);

        if (0x8140 <= c && c <= 0x9FFC) {
          c -= 0x8140;
        } else if (0xE040 <= c && c <= 0xEBBF) {
          c -= 0xC140;
        } else {
          throw 'illegal char at ' + (i + 1) + '/' + c;
        }

        c = ( (c >>> 8) & 0xff) * 0xC0 + (c & 0xff);

        buffer.put(c, 13);

        i += 2;
      }

      if (i < data.length) {
        throw 'illegal char at ' + (i + 1);
      }
    };

    return _this;
  };

  //=====================================================================
  // GIF Support etc.
  //

  //---------------------------------------------------------------------
  // byteArrayOutputStream
  //---------------------------------------------------------------------

  var byteArrayOutputStream = function() {

    var _bytes = [];

    var _this = {};

    _this.writeByte = function(b) {
      _bytes.push(b & 0xff);
    };

    _this.writeShort = function(i) {
      _this.writeByte(i);
      _this.writeByte(i >>> 8);
    };

    _this.writeBytes = function(b, off, len) {
      off = off || 0;
      len = len || b.length;
      for (var i = 0; i < len; i += 1) {
        _this.writeByte(b[i + off]);
      }
    };

    _this.writeString = function(s) {
      for (var i = 0; i < s.length; i += 1) {
        _this.writeByte(s.charCodeAt(i) );
      }
    };

    _this.toByteArray = function() {
      return _bytes;
    };

    _this.toString = function() {
      var s = '';
      s += '[';
      for (var i = 0; i < _bytes.length; i += 1) {
        if (i > 0) {
          s += ',';
        }
        s += _bytes[i];
      }
      s += ']';
      return s;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64EncodeOutputStream
  //---------------------------------------------------------------------

  var base64EncodeOutputStream = function() {

    var _buffer = 0;
    var _buflen = 0;
    var _length = 0;
    var _base64 = '';

    var _this = {};

    var writeEncoded = function(b) {
      _base64 += String.fromCharCode(encode(b & 0x3f) );
    };

    var encode = function(n) {
      if (n < 0) {
        // error.
      } else if (n < 26) {
        return 0x41 + n;
      } else if (n < 52) {
        return 0x61 + (n - 26);
      } else if (n < 62) {
        return 0x30 + (n - 52);
      } else if (n == 62) {
        return 0x2b;
      } else if (n == 63) {
        return 0x2f;
      }
      throw 'n:' + n;
    };

    _this.writeByte = function(n) {

      _buffer = (_buffer << 8) | (n & 0xff);
      _buflen += 8;
      _length += 1;

      while (_buflen >= 6) {
        writeEncoded(_buffer >>> (_buflen - 6) );
        _buflen -= 6;
      }
    };

    _this.flush = function() {

      if (_buflen > 0) {
        writeEncoded(_buffer << (6 - _buflen) );
        _buffer = 0;
        _buflen = 0;
      }

      if (_length % 3 != 0) {
        // padding
        var padlen = 3 - _length % 3;
        for (var i = 0; i < padlen; i += 1) {
          _base64 += '=';
        }
      }
    };

    _this.toString = function() {
      return _base64;
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // base64DecodeInputStream
  //---------------------------------------------------------------------

  var base64DecodeInputStream = function(str) {

    var _str = str;
    var _pos = 0;
    var _buffer = 0;
    var _buflen = 0;

    var _this = {};

    _this.read = function() {

      while (_buflen < 8) {

        if (_pos >= _str.length) {
          if (_buflen == 0) {
            return -1;
          }
          throw 'unexpected end of file./' + _buflen;
        }

        var c = _str.charAt(_pos);
        _pos += 1;

        if (c == '=') {
          _buflen = 0;
          return -1;
        } else if (c.match(/^\s$/) ) {
          // ignore if whitespace.
          continue;
        }

        _buffer = (_buffer << 6) | decode(c.charCodeAt(0) );
        _buflen += 6;
      }

      var n = (_buffer >>> (_buflen - 8) ) & 0xff;
      _buflen -= 8;
      return n;
    };

    var decode = function(c) {
      if (0x41 <= c && c <= 0x5a) {
        return c - 0x41;
      } else if (0x61 <= c && c <= 0x7a) {
        return c - 0x61 + 26;
      } else if (0x30 <= c && c <= 0x39) {
        return c - 0x30 + 52;
      } else if (c == 0x2b) {
        return 62;
      } else if (c == 0x2f) {
        return 63;
      } else {
        throw 'c:' + c;
      }
    };

    return _this;
  };

  //---------------------------------------------------------------------
  // gifImage (B/W)
  //---------------------------------------------------------------------

  var gifImage = function(width, height) {

    var _width = width;
    var _height = height;
    var _data = new Array(width * height);

    var _this = {};

    _this.setPixel = function(x, y, pixel) {
      _data[y * _width + x] = pixel;
    };

    _this.write = function(out) {

      //---------------------------------
      // GIF Signature

      out.writeString('GIF87a');

      //---------------------------------
      // Screen Descriptor

      out.writeShort(_width);
      out.writeShort(_height);

      out.writeByte(0x80); // 2bit
      out.writeByte(0);
      out.writeByte(0);

      //---------------------------------
      // Global Color Map

      // black
      out.writeByte(0x00);
      out.writeByte(0x00);
      out.writeByte(0x00);

      // white
      out.writeByte(0xff);
      out.writeByte(0xff);
      out.writeByte(0xff);

      //---------------------------------
      // Image Descriptor

      out.writeString(',');
      out.writeShort(0);
      out.writeShort(0);
      out.writeShort(_width);
      out.writeShort(_height);
      out.writeByte(0);

      //---------------------------------
      // Local Color Map

      //---------------------------------
      // Raster Data

      var lzwMinCodeSize = 2;
      var raster = getLZWRaster(lzwMinCodeSize);

      out.writeByte(lzwMinCodeSize);

      var offset = 0;

      while (raster.length - offset > 255) {
        out.writeByte(255);
        out.writeBytes(raster, offset, 255);
        offset += 255;
      }

      out.writeByte(raster.length - offset);
      out.writeBytes(raster, offset, raster.length - offset);
      out.writeByte(0x00);

      //---------------------------------
      // GIF Terminator
      out.writeString(';');
    };

    var bitOutputStream = function(out) {

      var _out = out;
      var _bitLength = 0;
      var _bitBuffer = 0;

      var _this = {};

      _this.write = function(data, length) {

        if ( (data >>> length) != 0) {
          throw 'length over';
        }

        while (_bitLength + length >= 8) {
          _out.writeByte(0xff & ( (data << _bitLength) | _bitBuffer) );
          length -= (8 - _bitLength);
          data >>>= (8 - _bitLength);
          _bitBuffer = 0;
          _bitLength = 0;
        }

        _bitBuffer = (data << _bitLength) | _bitBuffer;
        _bitLength = _bitLength + length;
      };

      _this.flush = function() {
        if (_bitLength > 0) {
          _out.writeByte(_bitBuffer);
        }
      };

      return _this;
    };

    var getLZWRaster = function(lzwMinCodeSize) {

      var clearCode = 1 << lzwMinCodeSize;
      var endCode = (1 << lzwMinCodeSize) + 1;
      var bitLength = lzwMinCodeSize + 1;

      // Setup LZWTable
      var table = lzwTable();

      for (var i = 0; i < clearCode; i += 1) {
        table.add(String.fromCharCode(i) );
      }
      table.add(String.fromCharCode(clearCode) );
      table.add(String.fromCharCode(endCode) );

      var byteOut = byteArrayOutputStream();
      var bitOut = bitOutputStream(byteOut);

      // clear code
      bitOut.write(clearCode, bitLength);

      var dataIndex = 0;

      var s = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;

      while (dataIndex < _data.length) {

        var c = String.fromCharCode(_data[dataIndex]);
        dataIndex += 1;

        if (table.contains(s + c) ) {

          s = s + c;

        } else {

          bitOut.write(table.indexOf(s), bitLength);

          if (table.size() < 0xfff) {

            if (table.size() == (1 << bitLength) ) {
              bitLength += 1;
            }

            table.add(s + c);
          }

          s = c;
        }
      }

      bitOut.write(table.indexOf(s), bitLength);

      // end code
      bitOut.write(endCode, bitLength);

      bitOut.flush();

      return byteOut.toByteArray();
    };

    var lzwTable = function() {

      var _map = {};
      var _size = 0;

      var _this = {};

      _this.add = function(key) {
        if (_this.contains(key) ) {
          throw 'dup key:' + key;
        }
        _map[key] = _size;
        _size += 1;
      };

      _this.size = function() {
        return _size;
      };

      _this.indexOf = function(key) {
        return _map[key];
      };

      _this.contains = function(key) {
        return typeof _map[key] != 'undefined';
      };

      return _this;
    };

    return _this;
  };

  var createDataURL = function(width, height, getPixel) {
    var gif = gifImage(width, height);
    for (var y = 0; y < height; y += 1) {
      for (var x = 0; x < width; x += 1) {
        gif.setPixel(x, y, getPixel(x, y) );
      }
    }

    var b = byteArrayOutputStream();
    gif.write(b);

    var base64 = base64EncodeOutputStream();
    var bytes = b.toByteArray();
    for (var i = 0; i < bytes.length; i += 1) {
      base64.writeByte(bytes[i]);
    }
    base64.flush();

    return 'data:image/gif;base64,' + base64;
  };

  //---------------------------------------------------------------------
  // returns qrcode function.

  return qrcode;
}();

// multibyte support
!function() {

  qrcode.stringToBytesFuncs['UTF-8'] = function(s) {
    // http://stackoverflow.com/questions/18729405/how-to-convert-utf8-string-to-byte-array
    function toUTF8Array(str) {
      var utf8 = [];
      for (var i=0; i < str.length; i++) {
        var charcode = str.charCodeAt(i);
        if (charcode < 0x80) utf8.push(charcode);
        else if (charcode < 0x800) {
          utf8.push(0xc0 | (charcode >> 6),
              0x80 | (charcode & 0x3f));
        }
        else if (charcode < 0xd800 || charcode >= 0xe000) {
          utf8.push(0xe0 | (charcode >> 12),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
        // surrogate pair
        else {
          i++;
          // UTF-16 encodes 0x10000-0x10FFFF by
          // subtracting 0x10000 and splitting the
          // 20 bits of 0x0-0xFFFFF into two halves
          charcode = 0x10000 + (((charcode & 0x3ff)<<10)
            | (str.charCodeAt(i) & 0x3ff));
          utf8.push(0xf0 | (charcode >>18),
              0x80 | ((charcode>>12) & 0x3f),
              0x80 | ((charcode>>6) & 0x3f),
              0x80 | (charcode & 0x3f));
        }
      }
      return utf8;
    }
    return toUTF8Array(s);
  };

}();

(function (factory) {
  if (typeof define === 'function' && define.amd) {
      define([], factory);
  } else if (typeof exports === 'object') {
      module.exports = factory();
  }
}(function () {
    return qrcode;
}));

"""


def _rt() -> SimplexRuntime:
    return SimplexRuntime.instance()


# ────────────────────────────────────────────────────────────────────── #
# 后端 API 实现
# ────────────────────────────────────────────────────────────────────── #

def _app_version() -> str:
    """VERSION.txt next to securedm_web.py (written by pack), else 0.1.0."""
    try:
        p = Path(__file__).resolve().parent / "VERSION.txt"
        if p.is_file():
            v = p.read_text(encoding="utf-8", errors="replace").strip()
            if v:
                return v.splitlines()[0].strip()
    except Exception:
        pass
    return "0.1.0"


def api_about() -> dict[str, Any]:
    """客户端关于信息：版本、官网、充值、本机数据目录。"""
    prefix = str(_db_prefix_path())
    data_root = str(Path.home() / ".local" / "share" / "aureon")
    return _ok({
        "product": "密信",
        "version": _app_version(),
        "site": "https://dm.babelspan.com/",
        "topup": "https://dm.babelspan.com/voice-pay/",
        "db_prefix": prefix,
        "data_root": data_root,
        "privacy": "会话与密钥只存在本机；网站不存你的会话明文。",
    })


def api_status() -> dict[str, Any]:
    caps = {
        "hosted": SECUREDM_HOSTED,
        "allow_files": SECUREDM_ALLOW_FILES,
        "max_upload_bytes": SECUREDM_MAX_UPLOAD_BYTES,
    }
    rt = _rt()
    running = rt._thread is not None and rt._thread.is_alive()
    if not running:
        return _ok({"running": False, **caps})
    st_ = rt.status()
    contacts = rt.list_contacts()
    # 右上角"命名.信令✔"/窗口标题取 runtime 当前显示名(_display_name,改 ID 实时更新),
    # 不用 st_.active_user(SimpleX profile,setup 后改名不同步),否则右上角停在启动身份。
    current_name = (rt._display_name or st_.get("active_user") or "")
    return _ok({
        "running": True,
        "active_user": current_name,
        "server": st_.get("smp_server"),
        "contacts": contacts,
        **caps,
    })


def api_setup(display_name: str = "") -> dict[str, Any]:
    rt = _rt()
    if rt._thread and rt._thread.is_alive():
        return _ok({"running": True, "note": "已在运行"})
    name = display_name or DM_IDENTITY
    args: dict[str, Any] = {"display_name": name}
    if DM_DB_PREFIX:
        args["db_prefix"] = DM_DB_PREFIX
    net = load_network_cfg()
    prefs = load_prefs_cfg()
    if net.get("smp_server"):
        args["smp_server"] = net["smp_server"]
    if net.get("xftp_server"):
        args["xftp_server"] = net["xftp_server"]
    args["socks_proxy"] = net.get("socks_proxy") or ""
    args["auto_accept_contacts"] = bool(prefs.get("auto_accept_contacts"))
    args["auto_receive_files"] = bool(prefs.get("auto_receive_files"))
    r = st.call_tool("simplex_setup", args)
    return r


def api_create_invite() -> dict[str, Any]:
    return st.call_tool("simplex_create_invitation", {})


def api_get_identity() -> dict[str, Any]:
    """返回当前身份显示名(自定义 ID)。runtime 未启动时回落本机称呼。"""
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        name = getattr(rt, "_display_name", None) or DM_IDENTITY
        return _ok({"display_name": name, "simplex": False}, display_name=name)
    try:
        stt = rt.status()
        name = stt.get("active_user") or rt._display_name
    except Exception:  # noqa: BLE001
        name = rt._display_name
    return _ok({"display_name": name, "simplex": True}, display_name=name)


def api_set_identity(new_name: str) -> dict[str, Any]:
    """改自己的显示名(自定义 ID)。对方端需要刷新/重连后看到新名。

    私信 runtime 未启动时仍接受本机称呼（群聊/壳用），不再报「先 setup」。
    """
    new_name = (new_name or "").strip()
    if not new_name:
        return _err("名为空", "填一个非空的显示名。")
    if len(new_name) > 48:
        return _err("名太长", "显示名建议 ≤48 字符。")
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        try:
            rt._display_name = new_name
        except Exception:  # noqa: BLE001
            pass
        global DM_IDENTITY
        DM_IDENTITY = new_name
        return _ok(
            {"display_name": new_name, "simplex": False},
            display_name=new_name,
            diagnosable="已改本机显示名（私信 runtime 未启动；群聊用此名）。需要私信时再点解锁/setup。",
        )
    try:
        rt.update_display_name(new_name)
        return _ok({"display_name": new_name, "simplex": True}, display_name=new_name, diagnosable="已改名;对方端刷新后显示新名。")
    except Exception as e:  # noqa: BLE001
        return _err("改名失败", f"{e!r}")


def _db_key_path() -> Path:
    prefix = DM_DB_PREFIX or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    return Path(prefix).parent / (Path(prefix).name + ".key")


def api_db_password_status() -> dict[str, Any]:
    """是否已设聊天记录口令(密钥文件是否已生成)。"""
    return _ok({"encrypted": _db_key_path().exists()}, encrypted=_db_key_path().exists())


def _db_migrate_plaintext_to_encrypted(key_hex: str) -> dict[str, Any]:
    """把【已存在的明文 simplex 库】原地迁移为 SQLCipher 加密库(sqlcipher_export)。

    背景:用户可能先在明文库里聊过、再设口令。若不迁移,库里已有明文数据 + 又写了
    key 文件,下次解锁时 libsimplex 拿密钥去开明文库 → ChatInitError(任务 #6 的坑)。
    此处对已存在的明文 *_agent.db / *_chat.db 逐个做 sqlcipher_export 原地加密。
    明文备份仅在【迁移途中失败】时用于回滚;全部迁移成功后立即删除,不留明文副本
    (避免明文落盘被窃/被杀软误报)。回滚窗口 = 迁移期间;迁完即不可回滚(已加密)。

    返回 {"migrated": [文件名...]};无明文库可迁时 migrated 为空列表(正常)。
    任一库迁移失败立即返回 _err,且已迁的库会被回滚成明文,保证不半成品。
    """
    import shutil
    import time
    try:
        from sqlcipher3 import dbapi2 as _sqlcipher
    except Exception as e:  # noqa: BLE001
        return _err(
            "缺少 SQLCipher 组件(sqlcipher3)",
            f"此安装包未附带 sqlcipher3，无法把明文库加密迁移: {e!r}。口令未设置，库保持明文可用。",
        )

    prefix = DM_DB_PREFIX or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    parent = Path(prefix).parent
    base = Path(prefix).name
    ts = time.strftime("%Y%m%d-%H%M%S")

    # 先停 runtime 释放 db 文件句柄(若活着)
    rt = _rt()
    try:
        if rt._thread and rt._thread.is_alive():
            rt.shutdown()
    except Exception:  # noqa: BLE001
        pass

    targets = []
    for f in sorted(parent.glob(base + "_*.db")):
        try:
            if open(f, "rb").read(8).startswith(b"SQLite"):
                targets.append(f)  # 仅迁明文库;已是加密库的跳过
        except Exception:  # noqa: BLE001
            pass
    if not targets:
        return {"migrated": []}

    migrated: list[str] = []
    done: list[tuple[Path, Path]] = []  # (原库, 明文备份) 供回滚
    try:
        for f in targets:
            enc = f.with_name(f.name + ".enc")
            bak = f.with_name(f.name + f".pre-encrypt-{ts}")
            conn = _sqlcipher.connect(str(f))          # 明文库,无 key
            # simplex 用 PRAGMA key='<hex>'(passphrase 形式),sqlcipher_export 保持同参
            enc_fwd = str(enc).replace(os.sep, "/")
            conn.execute("ATTACH DATABASE '%s' AS encrypted KEY '%s'" % (enc_fwd, key_hex))
            conn.execute("SELECT sqlcipher_export('encrypted')")
            conn.execute("DETACH DATABASE encrypted")
            conn.close()
            shutil.move(str(f), str(bak))              # 明文 → 备份
            shutil.move(str(enc), str(f))              # 加密库 → 原位
            done.append((f, bak))
            migrated.append(f.name)
    except Exception as e:  # noqa: BLE001
        # 回滚:已替换的库恢复成明文备份,删半成品 enc
        for orig, bak in done:
            try:
                if bak.exists():
                    shutil.move(str(bak), str(orig))
            except Exception:  # noqa: BLE001
                pass
        for f in targets:
            try:
                enc = f.with_name(f.name + ".enc")
                if enc.exists():
                    enc.unlink()
            except Exception:  # noqa: BLE001
                pass
        return _err("明文库加密迁移失败", f"{e!r}。已回滚为明文库,口令未生效;可重试或检查磁盘/权限。")
    # 全部迁移成功:立即删除明文备份,不留明文副本(防窃取/防杀软误报)。
    # 删除失败仅记诊断,不影响已完成的加密迁移。
    for _orig, bak in done:
        try:
            if bak.exists():
                bak.unlink()
        except Exception:  # noqa: BLE001
            pass
    return {"migrated": migrated}


def api_db_set_password(password: str) -> dict[str, Any]:
    """设置聊天记录口令:生成 DB 加密密钥(口令派生),下次启动需输入口令解锁。
    对已存在的明文库,先用 sqlcipher_export 原地迁移为加密库(见 _db_migrate_*),
    避免"明文库 + key 文件 → 解锁 ChatInitError"的不一致(任务 #6/#8)。"""
    import hashlib
    import secrets
    password = password or ""
    if len(password) < 4:
        return _err("口令太短", "口令至少 4 位。")
    kp = _db_key_path()
    if kp.exists():
        return _err("已设过口令", "该身份已设口令。要改口令请先验证旧口令(改密功能后续)。")
    # 口令派生 DB 密钥:scrypt(口令, 随机 salt) → 32B hex;文件 0600 存 salt+hash
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    key_hex = key.hex()
    # 先迁移已存在的明文库(失败则整体中止,不落 key 文件,保持明文可用状态)
    mig = _db_migrate_plaintext_to_encrypted(key_hex)
    if isinstance(mig, dict) and mig.get("ok") is False:
        return mig
    kp.parent.mkdir(parents=True, exist_ok=True)
    kp.write_text(salt.hex() + ":" + key_hex, encoding="utf-8")
    try:
        os.chmod(kp, 0o600)
    except Exception:  # noqa: BLE001
        pass
    _rt()._db_key = key_hex  # 内存注入(不落 env);下次 _boot 以加密库打开
    moved = mig.get("migrated") if isinstance(mig, dict) else []
    extra = ("已把现有明文聊天记录加密迁移(%s)。" % "、".join(moved)) if moved else ""
    return _ok({"encrypted": True, "migrated": moved}, diagnosable="口令已设置。" + extra + "重启后会要求输入口令解锁聊天记录;请务必记牢,丢失无法恢复。")


def api_db_unlock(password: str, totp_code: str = "") -> dict[str, Any]:
    """用口令解锁:校验口令是否匹配已存密钥;启用 2FA 时还需 TOTP 码。
    匹配则把密钥注入【进程内存】(rt._db_key,不落 env)并(按需)以加密库重启 runtime。"""
    import hashlib
    kp = _db_key_path()
    if not kp.exists():
        return _err("未设口令", "该身份未设口令,无需解锁。")
    salt_hex, key_hex = kp.read_text(encoding="utf-8").strip().split(":")
    key = hashlib.scrypt((password or "").encode("utf-8"), salt=bytes.fromhex(salt_hex), n=16384, r=8, p=1, dklen=32)
    if key.hex() != key_hex:
        return _err("口令错误", "口令不对,无法解锁聊天记录。")
    # 2FA:已启用 TOTP 则必须再过一道动态码(口令=知识 + TOTP=持有)
    if api_2fa_status()["output"].get("totp_enabled"):
        if not totp_code:
            return _err("需要动态码", "已启用 2FA,请再输入验证器 App 显示的 6 位动态码。")
        if not stotp.verify_totp(_totp_read_secret() or "", totp_code):
            return _err("动态码错误", "6 位动态码不对或已过期,请对照验证器 App 重输。")
    rt = _rt()
    rt._db_key = key_hex  # 进程内存注入(不落 env;清内存即锁死自身)
    # 若 runtime 已在跑(之前以空 key 打不开加密库而启动失败/或明文库),以新 key 重启到加密库
    if rt._thread and rt._thread.is_alive():
        try:
            rt.shutdown()
        except Exception:  # noqa: BLE001
            pass
    # 解锁后走 api_setup 完整启动参数(含自定义 SMP/XFTP/代理/偏好),避免解锁后退回默认配置
    r = api_setup(DM_IDENTITY)
    if not r.get("ok"):
        return _err("解锁成功但打开加密库失败", r.get("diagnosable", r.get("error", "")))
    return _ok({"unlocked": True}, diagnosable="已解锁,聊天记录已加密打开。")


def api_db_lock_status() -> dict[str, Any]:
    """密码门状态:页面加载据此决定先弹口令框还是直接进对话页。

    needs_unlock = 设了口令但本进程尚无内存密钥(每次重启后端后都需要重新解锁)。
    first_run   = 库文件尚不存在(全新实例)→ 前端据此弹「首启设口令」页。
    """
    rt = _rt()
    has_password = _db_key_path().exists()
    running = rt._thread is not None and rt._thread.is_alive()
    prefix = DM_DB_PREFIX or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    db_exists = any(Path(prefix).parent.glob(Path(prefix).name + "*"))
    return _ok({
        "has_password": has_password,
        "needs_unlock": has_password and rt._db_key is None,
        "running": running,
        "first_run": not db_exists,
        "totp_enabled": api_2fa_status()["output"].get("totp_enabled", False),
    })


# ── 2FA(TOTP,知识+持有)─────────────────────────────────────────────
def _totp_secret_path() -> Path:
    prefix = DM_DB_PREFIX or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    return Path(prefix).parent / (Path(prefix).name + ".totp")


def _totp_enabled_path() -> Path:
    return _totp_secret_path().with_name(_totp_secret_path().name + ".enabled")


def _totp_read_secret() -> str | None:
    p = _totp_secret_path()
    if not p.exists():
        return None
    try:
        return p.read_text(encoding="utf-8").strip() or None
    except Exception:  # noqa: BLE001
        return None


def api_2fa_status() -> dict[str, Any]:
    return _ok({"totp_enabled": _totp_enabled_path().exists() and _totp_read_secret() is not None,
                "totp_provisioned": _totp_read_secret() is not None})


def api_2fa_setup() -> dict[str, Any]:
    """生成 TOTP 共享密钥并落盘(0600,未启用态),返回密钥+otpauth URI 供扫码/手输。"""
    if not _db_key_path().exists():
        return _err("先设口令", "2FA 是在口令之上再加一道动态码;请先设置聊天记录口令。")
    secret = stotp.generate_secret()
    p = _totp_secret_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(secret, encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except Exception:  # noqa: BLE001
        pass
    uri = stotp.totp_uri(secret, account=DM_IDENTITY)
    return _ok({"secret": secret, "otpauth_uri": uri}, secret=secret, otpauth_uri=uri,
               diagnosable="用验证器 App(Google Authenticator / 2FAS 等)扫码或手输密钥,然后输入它显示的 6 位码完成启用。")


def api_2fa_enable(code: str) -> dict[str, Any]:
    """验证一次动态码通过后正式启用 2FA。"""
    secret = _totp_read_secret()
    if not secret:
        return _err("未生成密钥", "请先点「生成 2FA 密钥」。")
    if not stotp.verify_totp(secret, code):
        return _err("动态码错误", "6 位动态码不对或已过期,请对照验证器 App 重输。")
    _totp_enabled_path().write_text("1", encoding="utf-8")
    try:
        os.chmod(_totp_enabled_path(), 0o600)
    except Exception:  # noqa: BLE001
        pass
    return _ok({"totp_enabled": True}, diagnosable="2FA 已启用。今后解锁需口令 + 动态码。")


def api_2fa_disable(code: str) -> dict[str, Any]:
    """验证动态码通过后关闭 2FA 并删除密钥。"""
    secret = _totp_read_secret()
    if not secret:
        return _err("未启用", "当前未配置 2FA。")
    if not stotp.verify_totp(secret, code):
        return _err("动态码错误", "6 位动态码不对,无法关闭 2FA。")
    for p in (_totp_secret_path(), _totp_enabled_path()):
        try:
            p.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
    return _ok({"totp_enabled": False}, diagnosable="2FA 已关闭,解锁只需口令。")


def api_db_change_password(old_password: str, new_password: str) -> dict[str, Any]:
    """变更口令:先验证旧口令,再写入新口令派生的密钥。

    说明:这是「派生密钥」层面的变更 —— 与首次设口令同一条 scrypt 派生路径,
    新密钥写回密钥文件并注入环境。真正的 SQLCipher 库 rekey(sqlcipher_export
    整库迁移)留作后续;当前对「下次启动用新口令派生的密钥」生效。
    """
    import hashlib
    import secrets
    kp = _db_key_path()
    if not kp.exists():
        return _err("未设口令", "该身份未设口令,请直接「设置口令」。")
    new_password = new_password or ""
    if len(new_password) < 4:
        return _err("新口令太短", "新口令至少 4 位。")
    # 验证旧口令
    salt_hex, key_hex = kp.read_text(encoding="utf-8").strip().split(":")
    old_key = hashlib.scrypt((old_password or "").encode("utf-8"), salt=bytes.fromhex(salt_hex), n=16384, r=8, p=1, dklen=32)
    if old_key.hex() != key_hex:
        return _err("旧口令错误", "旧口令不对,无法变更。")
    # 写入新口令派生的密钥
    new_salt = secrets.token_bytes(16)
    new_key = hashlib.scrypt(new_password.encode("utf-8"), salt=new_salt, n=16384, r=8, p=1, dklen=32)
    kp.write_text(new_salt.hex() + ":" + new_key.hex(), encoding="utf-8")
    try:
        os.chmod(kp, 0o600)
    except Exception:  # noqa: BLE001
        pass
    os.environ["DM_DB_KEY"] = new_key.hex()  # 兼容旧路径;进程内存优先
    _rt()._db_key = new_key.hex()
    return _ok({"changed": True}, diagnosable="口令已变更。下次启动用新口令解锁;请务必记牢新口令。")


def _db_prefix_path() -> Path:
    return Path(
        DM_DB_PREFIX
        or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    )


# ── 反轰炸:本机忽略名单 + 每联系人入站限流 ───────────────────────────── #
try:
    _FLOOD_MAX = int(os.environ.get("SECUREDM_FLOOD_MAX", "20"))
except ValueError:
    _FLOOD_MAX = 20
try:
    _FLOOD_WINDOW_SEC = int(os.environ.get("SECUREDM_FLOOD_WINDOW_SEC", "60"))
except ValueError:
    _FLOOD_WINDOW_SEC = 60
try:
    _FLOOD_MUTE_SEC = int(os.environ.get("SECUREDM_FLOOD_MUTE_SEC", "300"))
except ValueError:
    _FLOOD_MUTE_SEC = 300

_flood_hits: dict[str, list[float]] = {}
_flood_muted_until: dict[str, float] = {}
_flood_last_item_id: dict[str, int] = {}


# ── B2：开放 API HTTP 限流（按 token 指纹 + 客户端 IP；防公网反代裸奔轰炸）── #
try:
    _API_RL_POST_MAX = int(os.environ.get("SECUREDM_API_RL_POST_MAX", "60"))
except ValueError:
    _API_RL_POST_MAX = 60
try:
    _API_RL_GET_MAX = int(os.environ.get("SECUREDM_API_RL_GET_MAX", "240"))
except ValueError:
    _API_RL_GET_MAX = 240
try:
    _API_RL_WINDOW_SEC = float(os.environ.get("SECUREDM_API_RL_WINDOW_SEC", "60"))
except ValueError:
    _API_RL_WINDOW_SEC = 60.0
_API_RL_ENABLED = (os.environ.get("SECUREDM_API_RL", "1") or "1").strip() not in ("0", "false", "off", "no")
_api_rl_hits: dict[str, list[float]] = {}
_api_rl_lock = threading.Lock()


def _api_rl_client_ip(handler: Any) -> str:
    """优先反代头；再回落 peer。"""
    try:
        xff = (handler.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        if xff:
            return xff[:64]
        xri = (handler.headers.get("X-Real-IP") or "").strip()
        if xri:
            return xri[:64]
    except Exception:  # noqa: BLE001
        pass
    try:
        return str(handler.client_address[0] or "")[:64]
    except Exception:  # noqa: BLE001
        return ""


def _api_rl_bucket(handler: Any, *, method: str) -> str:
    tok = (handler.headers.get("X-L4-Token") or "").strip()
    if not tok:
        try:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(handler.path).query)
            tok = (q.get("token") or [""])[0]
        except Exception:  # noqa: BLE001
            tok = ""
    # 只留指纹，避免日志/键里塞全文 token
    import hashlib  # noqa: PLC0415

    tip = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16] if tok else "anon"
    return f"{method}:{tip}:{_api_rl_client_ip(handler)}"


def _api_rate_limit_ok(handler: Any, *, method: str, path: str) -> tuple[bool, dict[str, Any]]:
    """True=放行。仅闸 /dm/api/*（health 豁免，避免探活被掐）。"""
    if not _API_RL_ENABLED:
        return True, {}
    if not path.startswith("/dm/api/"):
        return True, {}
    if path in ("/dm/api/health",):
        return True, {}
    m = (method or "GET").upper()
    limit = _API_RL_POST_MAX if m == "POST" else _API_RL_GET_MAX
    if limit <= 0:
        return True, {}
    key = _api_rl_bucket(handler, method=m)
    now = time.time()
    with _api_rl_lock:
        hits = [t for t in _api_rl_hits.get(key, []) if now - t <= _API_RL_WINDOW_SEC]
        if len(hits) >= limit:
            _api_rl_hits[key] = hits
            retry = max(1, int(_API_RL_WINDOW_SEC - (now - hits[0]) + 0.5)) if hits else int(_API_RL_WINDOW_SEC)
            return False, {
                "ok": False,
                "error": "rate_limited",
                "diagnosable": f"开放 API 限流：{m} ≤{limit}/{int(_API_RL_WINDOW_SEC)}s（按 token+IP）",
                "retry_after_sec": retry,
                "limit": limit,
                "window_sec": _API_RL_WINDOW_SEC,
            }
        hits.append(now)
        _api_rl_hits[key] = hits[-max(limit * 2, 32):]
        # 偶发清理过大 dict
        if len(_api_rl_hits) > 4000:
            stale = [k for k, v in _api_rl_hits.items() if not v or now - v[-1] > _API_RL_WINDOW_SEC * 2]
            for k in stale[:2000]:
                _api_rl_hits.pop(k, None)
    return True, {}


def _ignore_store_path() -> Path:
    p = _db_prefix_path()
    return p.parent / f"{p.name}.ignore.json"


def _ignore_load() -> dict[str, Any]:
    path = _ignore_store_path()
    if not path.exists():
        return {"entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"entries": []}
        data.setdefault("entries", [])
        return data
    except Exception:  # noqa: BLE001
        return {"entries": []}


def _ignore_save(data: dict[str, Any]) -> None:
    path = _ignore_store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except Exception:  # noqa: BLE001
        pass


def _ignore_key(name: str) -> str:
    return (name or "").strip().casefold()


def _ignore_match(display_name: str = "", peer_profile_name: str = "") -> Optional[dict[str, Any]]:
    data = _ignore_load()
    keys = {_ignore_key(display_name), _ignore_key(peer_profile_name)} - {""}
    for ent in data.get("entries") or []:
        ek = {
            _ignore_key(str(ent.get("display_name") or "")),
            _ignore_key(str(ent.get("peer_profile_name") or "")),
        } - {""}
        if keys & ek:
            return ent
    return None


def _ignore_add(contact: dict[str, Any], reason: str = "ignore_delete") -> dict[str, Any]:
    data = _ignore_load()
    entry = {
        "display_name": contact.get("display_name") or "",
        "peer_profile_name": contact.get("peer_profile_name") or contact.get("display_name") or "",
        "contact_id": contact.get("contact_id"),
        "ignored_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "reason": reason,
    }
    new_keys = {_ignore_key(entry["display_name"]), _ignore_key(entry["peer_profile_name"])} - {""}
    kept = []
    for ent in data.get("entries") or []:
        old_keys = {
            _ignore_key(str(ent.get("display_name") or "")),
            _ignore_key(str(ent.get("peer_profile_name") or "")),
        } - {""}
        if old_keys & new_keys:
            continue
        kept.append(ent)
    kept.append(entry)
    data["entries"] = kept
    _ignore_save(data)
    return entry


def _flood_cid(cid: Any) -> str:
    return str(cid)


def _flood_note_inbound(cid: Any, count: int = 1) -> dict[str, Any]:
    """记录入站消息;超限则静音。返回 {muted, muted_until, hits}。"""
    key = _flood_cid(cid)
    now = time.time()
    until = _flood_muted_until.get(key, 0.0)
    if until > now:
        return {"muted": True, "muted_until": until, "hits": 0, "auto_muted": False}
    hits = [t for t in _flood_hits.get(key, []) if now - t <= _FLOOD_WINDOW_SEC]
    hits.extend([now] * max(1, int(count)))
    _flood_hits[key] = hits
    auto = False
    if len(hits) >= _FLOOD_MAX:
        until = now + _FLOOD_MUTE_SEC
        _flood_muted_until[key] = until
        _flood_hits[key] = []
        auto = True
    return {
        "muted": until > now if until else False,
        "muted_until": _flood_muted_until.get(key, 0.0),
        "hits": len(_flood_hits.get(key, [])),
        "auto_muted": auto,
        "window_sec": _FLOOD_WINDOW_SEC,
        "max": _FLOOD_MAX,
        "mute_sec": _FLOOD_MUTE_SEC,
    }


def _flood_status(cid: Any) -> dict[str, Any]:
    key = _flood_cid(cid)
    now = time.time()
    until = float(_flood_muted_until.get(key, 0.0) or 0.0)
    hits = [t for t in _flood_hits.get(key, []) if now - t <= _FLOOD_WINDOW_SEC]
    _flood_hits[key] = hits
    return {
        "muted": until > now,
        "muted_until": until if until > now else 0.0,
        "hits": len(hits),
        "window_sec": _FLOOD_WINDOW_SEC,
        "max": _FLOOD_MAX,
        "mute_sec": _FLOOD_MUTE_SEC,
    }


def api_ignore_list() -> dict[str, Any]:
    data = _ignore_load()
    return _ok({"entries": data.get("entries") or [], "path": str(_ignore_store_path())})


def api_unignore(name: str) -> dict[str, Any]:
    key = _ignore_key(name)
    if not key:
        return _err("缺少名称", "传 display_name 或 peer_profile_name。")
    data = _ignore_load()
    before = len(data.get("entries") or [])
    data["entries"] = [
        ent for ent in (data.get("entries") or [])
        if key not in {
            _ignore_key(str(ent.get("display_name") or "")),
            _ignore_key(str(ent.get("peer_profile_name") or "")),
        }
    ]
    _ignore_save(data)
    return _ok({"removed": before - len(data["entries"])}, diagnosable=f"已从拒收名单移除 {name}。")


def api_ignore_contact(contact: str, delete: bool = True) -> dict[str, Any]:
    """忽略并(默认)删除:写入本机拒收名单,阻止同名再连。"""
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    resolved = rt.resolve_contact(contact)
    if resolved is None:
        return _err(f"没有联系人 {contact}", "先选中联系人")
    entry = _ignore_add(resolved, reason="ignore_delete")
    deleted = None
    if delete:
        deleted = st.call_tool("simplex_delete_contact", {"contact": str(resolved["contact_id"])})
    # 清限流状态
    _flood_hits.pop(_flood_cid(resolved["contact_id"]), None)
    _flood_muted_until.pop(_flood_cid(resolved["contact_id"]), None)
    ok_del = True if not delete else bool(deleted and deleted.get("ok"))
    return _ok(
        {"ignored": entry, "deleted": deleted.get("output") if isinstance(deleted, dict) else deleted},
        diagnosable=(
            f"已忽略「{resolved.get('display_name') or contact}」"
            + ("并删除联系人。" if ok_del else "（删除联系人可能失败,但已加入拒收名单。）")
        ),
    )


def api_new_user_id() -> dict[str, Any]:
    """忘记口令 → 新建用户ID:把打不开的加密库归档到一边,以全新空库重启。

    旧库不删除,改名加 .locked-<时间戳> 后缀保留(万一以后想起口令可手动恢复)。
    新库不带口令(除非用户再设)。旧聊天记录在新库里不可见 —— 这是用户已接受的取舍。
    """
    return api_wipe_local_db(confirm="新建用户ID", purge=False)


def api_wipe_local_db(confirm: str = "", purge: bool = False) -> dict[str, Any]:
    """一键清空本地密信库。

    confirm 必须为「清空」或「新建用户ID」(兼容忘记口令入口)。
    purge=False:归档为 .locked-<ts>(可手回);purge=True:删除归档与当前库文件(不可恢复)。
    """
    import shutil

    confirm = (confirm or "").strip()
    if confirm not in ("清空", "新建用户ID"):
        return _err("需确认", "请传 confirm=「清空」以清空本地数据库。")
    kp = _db_key_path()
    prefix = str(_db_prefix_path())
    rt = _rt()
    ts = time.strftime("%Y%m%d-%H%M%S")
    moved: list[str] = []
    deleted: list[str] = []
    try:
        try:
            if rt._thread and rt._thread.is_alive():
                rt.shutdown()
        except Exception:  # noqa: BLE001
            pass
        os.environ.pop("DM_DB_KEY", None)
        rt._db_key = None
        parent = Path(prefix).parent
        base = Path(prefix).name
        parent.mkdir(parents=True, exist_ok=True)
        for f in list(parent.glob(base + "*")):
            if purge:
                try:
                    if f.is_file():
                        f.unlink()
                        deleted.append(f.name)
                    elif f.is_dir():
                        shutil.rmtree(f, ignore_errors=True)
                        deleted.append(f.name + "/")
                except Exception:  # noqa: BLE001
                    pass
            else:
                if f.name == base + ".key":
                    continue
                dest = f.with_name(f.name + f".locked-{ts}")
                try:
                    shutil.move(str(f), str(dest))
                    moved.append(dest.name)
                except Exception:  # noqa: BLE001
                    pass
        if not purge and kp.exists():
            try:
                shutil.move(str(kp), str(kp.with_name(kp.name + f".locked-{ts}")))
                moved.append(kp.name + f".locked-{ts}")
            except Exception:  # noqa: BLE001
                pass
        # 可选:清掉本身份相关的文件传输缓存
        files_root = parent / "simplex_files_root"
        if purge and files_root.is_dir():
            try:
                shutil.rmtree(files_root, ignore_errors=True)
                deleted.append("simplex_files_root/")
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        return _err("清空本地库失败", f"{e!r}。可手动处理 {prefix}* 。")

    name = DM_IDENTITY
    args: dict[str, Any] = {"display_name": name}
    if DM_DB_PREFIX:
        args["db_prefix"] = DM_DB_PREFIX
    r = st.call_tool("simplex_setup", args)
    if not r.get("ok"):
        return _err("库已处理但重建失败", r.get("diagnosable", r.get("error", "")))
    if purge:
        return _ok(
            {"restarted": True, "purged": True, "deleted": deleted},
            diagnosable="本地数据库已永久清空并重建空身份。",
        )
    return _ok(
        {"restarted": True, "purged": False, "archived": moved},
        diagnosable=f"本地库已清空并重建;旧数据归档为 .locked-{ts}(未永久删除)。",
    )


def _agent_capabilities() -> dict[str, bool]:
    """开放 API agent 能力真值。health 与 open-api 能力清单共用,避免两处漂移。"""
    return {
        "can_read_dm": True,
        "can_send_dm": True,
        "can_read_group_plaintext": True,
        "can_files": bool(SECUREDM_ALLOW_FILES),
        "can_call_signal": True,
    }


def api_health(minimal: bool = False) -> dict[str, Any]:
    rt = _rt()
    running = rt._thread is not None and rt._thread.is_alive()
    if minimal:
        # 未鉴权调用方只看到存活状态，不暴露 identity/端口/文件开关等配置
        return _ok({"service": "mixin", "product": "密信", "running": running})
    caps = _agent_capabilities()
    return _ok({
        "service": "mixin",
        "product": "密信",
        "running": running,
        "identity": DM_IDENTITY,
        "port": DM_PORT,
        "hosted": SECUREDM_HOSTED,
        "allow_files": SECUREDM_ALLOW_FILES,
        "max_upload_bytes": SECUREDM_MAX_UPLOAD_BYTES,
        "open_api_enabled": open_api_enabled(),
        "agent_read_dm": caps["can_read_dm"],
        "agent_read_group_plaintext": caps["can_read_group_plaintext"],
        "voice_billing": vb.billing_enabled(),
    })


def api_open_external(url: str = "") -> dict[str, Any]:
    """用系统默认浏览器打开 http(s)。WebView/Tauri 的 target=_blank 常无反应时作兜底。"""
    import subprocess

    u = (url or "").strip()
    if not (u.startswith("http://") or u.startswith("https://")):
        return _err("bad_url", "仅允许 http(s) 链接")
    if any(c in u for c in "\n\r\"'|;&"):
        return _err("bad_url", "链接含非法字符")
    try:
        if sys.platform.startswith("win"):
            # 禁止 cmd /C start：会闪一下黑窗。ShellExecuteW / startfile 无控制台。
            opened = False
            try:
                import ctypes

                rc = int(ctypes.windll.shell32.ShellExecuteW(None, "open", u, None, None, 1))
                opened = rc > 32
            except Exception:  # noqa: BLE001
                opened = False
            if not opened:
                try:
                    os.startfile(u)  # type: ignore[attr-defined]
                    opened = True
                except Exception:  # noqa: BLE001
                    opened = False
            if not opened:
                # 最后兜底仍避免弹窗：CREATE_NO_WINDOW
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                subprocess.Popen(
                    ["cmd", "/C", "start", "", u],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                )
        elif sys.platform == "darwin":
            subprocess.Popen(
                ["open", u],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            subprocess.Popen(
                ["xdg-open", u],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except Exception as e:  # noqa: BLE001
        return _err("open_failed", f"打开浏览器失败: {e}")
    return _ok({"opened": True, "url": u}, diagnosable="已在系统浏览器打开")


def api_voice_plan(account: str = "") -> dict[str, Any]:
    """查询群语音套餐剩余(私信不扣费)。"""
    account = (account or "").strip()
    if not account:
        return _err("need_account", "请提供 account=密信 user_id")
    snap = vb.plan_snapshot(account)
    return _ok(snap, diagnosable=(
        "群语音每月赠送可累积;充值时长早期可用至活动截止日(默认当年 12-31)。"
        "私信文字与 1:1 通话免费。"
        if snap.get("enabled") else
        "语音计费门禁已关闭(VOICE_BILLING_ENABLED=0)。"
    ))


def api_voice_redeem(account: str = "", code: str = "") -> dict[str, Any]:
    """兑换码入账。若设 VOICE_REDEEM_REMOTE_URL(发码站),先在远端核销再写入本机额度。"""
    account = (account or "").strip()
    code = (code or "").strip()
    remote = os.environ.get("VOICE_REDEEM_REMOTE_URL", "").strip().rstrip("/")
    if remote:
        try:
            import urllib.error
            import urllib.request

            req = urllib.request.Request(
                remote + "/api/code/consume",
                data=json.dumps({"code": code, "account": account}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "Mozilla/5.0 SecureDM-VoiceRedeem/1.0",
                    "Accept": "application/json",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as he:
                raw = he.read().decode("utf-8", errors="replace")
                try:
                    body = json.loads(raw)
                except Exception:  # noqa: BLE001
                    return _err("remote_redeem_failed", f"远端 HTTP {he.code}: {raw[:200]}")
        except Exception as e:  # noqa: BLE001
            return _err("remote_redeem_failed", f"远端核销失败: {e}")
        if not body.get("ok"):
            return _err(
                str(body.get("error") or "redeem_failed"),
                str(body.get("diagnosable") or "远端兑换码无效"),
            )
        seconds = int(body.get("seconds") or 0)
        if seconds <= 0:
            return _err("empty_code", "远端返回额度为 0")
        snap = vb.grant_seconds(
            account,
            seconds,
            note=f"remote-redeem:{code}",
            source="remote_portal",
        )
        snap["ok"] = True
        snap["redeemed_sec"] = seconds
        snap["redeemed_minutes"] = round(seconds / 60.0, 1)
        snap["remote"] = True
        return _ok(snap, diagnosable=f"已从发码站核销并入账约 {snap['redeemed_minutes']} 分钟")
    ok, snap = vb.redeem(account, code)
    if not ok:
        return _err(str(snap.get("error") or "redeem_failed"), str(snap.get("diagnosable") or ""))
    return _ok(snap, diagnosable=f"已兑换约 {snap.get('redeemed_minutes')} 分钟到预付余额")


def api_open_api_catalog() -> dict[str, Any]:
    """灵犀式开放 API 发现文档(本机 + L4 token)。"""
    cfg = load_open_api_cfg()
    return _ok({
        "service": "mixin-open-api",
        "product": "密信",
        "enabled": bool(cfg.get("enabled")),
        "auth": {"header": "X-L4-Token", "query": "token", "file": str(_TOKEN_FILE)},
        "base": f"http://127.0.0.1:{DM_PORT}",
        "preferred_port": cfg.get("preferred_port"),
        "endpoints": {
            "catalog": "GET /dm/open-api",
            "health": "GET /dm/api/health",
            "rpc": "POST /dm/rpc",
            "events": "GET /dm/api/events?since_seq=&timeout=",
            "settings": "GET|POST /dm/api/open_api_settings",
        },
        "rpc_methods": [
            # 发现 / 开关
            "health", "open_api", "catalog", "open_api_settings",
            # 私信
            "status", "contacts", "history", "send", "setup",
            "create_invite", "create_invite_incognito", "create_address",
            "accept_invite", "delete_contact", "delete_message",
            "wipe_local_db", "ignore_contact", "ignore_list", "unignore",
            # 群聊
            "group_join", "group_send", "group_history", "group_members",
            "group_kick", "group_mute", "group_unmute",
            "group_set_invite", "group_revoke_invite", "group_transfer",
            # 文件
            "send_file", "receive_file", "get_download_dir", "set_download_dir",
            "file_info", "verify_file",
            # 通话信令(媒体仍在端侧 WebRTC)
            "call_signal", "call_poll",
            # 事件长轮询(agent)
            "events", "subscribe",
            # 内置联网检索(免登录免 Key；个人 key 从用户环境变量按需读取)
            "web_search", "web_answer",
            # 内置本地 AnyTXT MCP 全文检索(免登录免 Key；只查本机索引，不上传)
            "local_search", "local_status", "local_roots",
            "local_fragment", "local_fragment_all", "local_text", "local_sync",
            # 协作总线 Seat / Mention / Pack / Task
            "seats", "seat_upsert", "seat_remove", "seat_apply_presets", "seat_apply_backup",
            "packs", "pack", "get_pack_rules", "set_active_pack", "set_room_pack",
            "parse_mentions", "mention_policy", "room_roles",
            "pack_export", "pack_import",
            "parse_brief", "tasks", "task_get", "task_upsert", "task_set_status",
            "task_add_artifact", "task_add_blocker", "task_clear_blocker",
            "task_review", "task_llm_review",
            "room_status", "task_verify_artifacts",
            # 来信铃声(未设路径则不响)
            "notify_settings", "set_ringtone",
            # 网络(SMP/XFTP/SOCKS) + 本机偏好
            "network_settings", "prefs",
            # 安全设置
            "get_identity", "set_identity",
            "db_password_status", "db_lock_status", "db_set_password",
            "db_unlock", "db_change_password",
            "2fa_status", "2fa_setup", "2fa_enable", "2fa_disable",
            "trust_establish", "trust_import",
        ],
        "collab_bus": {
            "active_pack": collab.default_pack_id(),
            "concepts": ["Seat", "Mention", "Pack", "Task"],
            "note": (
                "席位登记后 @别名 会解析并推送 kind=mention 事件;"
                "events 可带 for_seat/for_slot;get_pack_rules 拉默认可替换编排卡规则;"
                "派活可开群任务线程；产物用 task_add_artifact，"
                "closer 用 task_review=accept（验收前须有产物或验收说明），"
                "task_review=reject 退回返工，blocker 用 task_add_blocker。"
            ),
        },
        "agent": {
            **_agent_capabilities(),
            "note": (
                "开关关闭时 /dm/open-api 与 /dm/rpc 返回 open_api_disabled。"
                "开启且库解锁后,agent 经 RPC 可操作私信/群聊/文件/通话信令/安全设置。"
                "通话媒体(麦/摄像头)仍在桌面端 WebRTC,agent 只搬信令。"
            ),
            "anti_flood": {
                "ignore_list": "本机拒收名单",
                "rate_limit": f"dm_flood {_FLOOD_MAX}/{_FLOOD_WINDOW_SEC}s → mute {_FLOOD_MUTE_SEC}s; "
                              f"api_rl POST={_API_RL_POST_MAX} GET={_API_RL_GET_MAX}/{int(_API_RL_WINDOW_SEC)}s "
                              f"({'on' if _API_RL_ENABLED else 'off'})",
            },
            "group_relay": {
                "ws": _chatroom_ws_url(),
                "max_members": int(os.environ.get("CHATROOM_MAX_MEMBERS", "30")),
            },
        },
        "privacy": (
            "开放 API 仅应绑定 127.0.0.1。"
            "打开开关 = 允许本机 agent 读你的私信/群明文;请只给可信 agent。"
        ),
    })


def api_rpc(req: dict[str, Any]) -> dict[str, Any]:
    """JSON-RPC 风格单管道(对齐灵犀 POST /rpc)。"""
    method = str(req.get("method") or req.get("action") or "").strip()
    params = req.get("params") if isinstance(req.get("params"), dict) else {}
    req_id = req.get("id")
    locked = False
    try:
        locked = bool(api_db_lock_status()["output"].get("needs_unlock"))
    except Exception:  # noqa: BLE001
        locked = False

    def _wrap(result: dict[str, Any]) -> dict[str, Any]:
        out = dict(result)
        if req_id is not None:
            out["id"] = req_id
        out["method"] = method
        return out

    # 开关/铃声在 RPC 总开关关闭时仍可用,便于 agent 只配铃声或重新打开 API
    if method in ("open_api_settings", "open_api_config"):
        if req.get("params") is not None and any(
            k in params for k in ("enabled", "preferred_port", "chatroom_port")
        ):
            return _wrap(api_open_api_settings_set(
                enabled=params["enabled"] if "enabled" in params else None,
                preferred_port=params.get("preferred_port"),
                chatroom_port=params.get("chatroom_port"),
            ))
        return _wrap(api_open_api_settings_get())
    if method in ("notify_settings", "ringtone_settings", "set_ringtone"):
        if method == "set_ringtone" or any(k in params for k in ("ringtone_path", "path", "dm", "group")):
            return _wrap(api_notify_settings_set(
                ringtone_path=params.get("ringtone_path", params.get("path")),
                dm=params["dm"] if "dm" in params else None,
                group=params["group"] if "group" in params else None,
            ))
        return _wrap(api_notify_settings_get())
    if method in ("network_settings", "network"):
        if any(k in params for k in (
            "smp_server", "xftp_server", "socks_proxy", "reset",
            "chatroom_public_host", "ws_signal_public_host",
        )):
            return _wrap(api_network_settings_set(
                smp_server=params.get("smp_server"),
                xftp_server=params.get("xftp_server"),
                socks_proxy=params.get("socks_proxy"),
                chatroom_public_host=params.get("chatroom_public_host"),
                ws_signal_public_host=params.get("ws_signal_public_host"),
                reset=bool(params.get("reset", False)),
            ))
        return _wrap(api_network_settings_get())
    if method in ("prefs", "preferences", "prefs_settings"):
        if any(k in params for k in ("auto_accept_contacts", "auto_receive_files")):
            return _wrap(api_prefs_set(
                auto_accept_contacts=params["auto_accept_contacts"] if "auto_accept_contacts" in params else None,
                auto_receive_files=params["auto_receive_files"] if "auto_receive_files" in params else None,
            ))
        return _wrap(api_prefs_get())

    if method in ("health",):
        return _wrap(api_health())
    if method in ("open_api", "catalog"):
        if not open_api_enabled():
            return _wrap(_err(
                "open_api_disabled",
                "开放 API 已关闭。请在设置里打开开关,或 RPC method=open_api_settings 设 enabled=true。",
            ))
        return _wrap(api_open_api_catalog())

    if not open_api_enabled():
        return _wrap(_err(
            "open_api_disabled",
            "开放 API 已关闭。设置 → 开放 API → 打开开关后,agent 才能调用。",
        ))

    # 协作总线：不依赖聊天库解锁（席位/编排卡/策略）
    if method in ("seats", "list_seats"):
        return _wrap(collab.list_seats())
    if method in ("seat_upsert", "upsert_seat"):
        aliases = params.get("aliases")
        if aliases is not None and not isinstance(aliases, list):
            aliases = [str(aliases)]
        ep = params.get("endpoint")
        if ep is None and params.get("model"):
            ep = {"model": str(params.get("model") or ""), "label": str(params.get("endpoint_label") or "")}
        return _wrap(collab.upsert_seat(
            str(params.get("seat_id", params.get("id", ""))),
            display_name=str(params.get("display_name", params.get("name", ""))),
            slot=str(params.get("slot", "")),
            kind=str(params.get("kind", "agent")),
            vendor=str(params.get("vendor", "")),
            aliases=aliases,
            mcp_endpoint=str(params.get("mcp_endpoint", "")),
            acl=params.get("acl") if isinstance(params.get("acl"), dict) else None,
            endpoint=ep,
        ))
    if method in ("seat_remove", "remove_seat"):
        return _wrap(collab.remove_seat(str(params.get("seat_id", params.get("id", "")))))
    if method in ("seat_apply_presets", "apply_presets", "apply_production_seats"):
        return _wrap(api_collab_set({**params, "action": "seat_apply_presets"}))
    if method in ("seat_apply_backup", "apply_backup", "apply_aihubmix_backup"):
        return _wrap(api_collab_set({**params, "action": "seat_apply_backup"}))
    if method in ("packs", "list_packs"):
        return _wrap(collab.list_packs())
    if method in ("pack", "get_pack", "load_pack"):
        return _wrap(collab.load_pack(str(params.get("pack_id", params.get("id", "")))))
    if method in ("get_pack_rules", "pack_rules"):
        return _wrap(collab.get_pack_rules(
            str(params.get("slot", "")),
            str(params.get("pack_id", "")),
            room=str(params.get("room", "")),
        ))
    if method == "set_active_pack":
        return _wrap(collab.set_active_pack(str(params.get("pack_id", params.get("id", "")))))
    if method in ("set_room_pack", "room_pack"):
        return _wrap(collab.set_room_pack(
            str(params.get("room", "")),
            str(params.get("pack_id", params.get("id", ""))),
        ))
    if method in ("parse_mentions", "mentions_parse"):
        return _wrap(collab.parse_mentions(
            str(params.get("text", "")),
            room=str(params.get("room", "")),
        ))
    if method in ("mention_policy", "mention_settings", "room_roles"):
        if any(k in params for k in (
            "allow_agent_mention_agent", "lead_only_agent_dispatch",
            "require_brief_on_dispatch",
            "closer_seat_id", "reviewer_seat_id", "pack_id",
        )):
            return _wrap(collab.save_mention_policy(
                allow_agent_mention_agent=(
                    bool(params["allow_agent_mention_agent"])
                    if "allow_agent_mention_agent" in params else None
                ),
                lead_only_agent_dispatch=(
                    bool(params["lead_only_agent_dispatch"])
                    if "lead_only_agent_dispatch" in params else None
                ),
                require_brief_on_dispatch=(
                    bool(params["require_brief_on_dispatch"])
                    if "require_brief_on_dispatch" in params else None
                ),
                closer_seat_id=params.get("closer_seat_id") if "closer_seat_id" in params else None,
                reviewer_seat_id=params.get("reviewer_seat_id") if "reviewer_seat_id" in params else None,
                pack_id=params.get("pack_id") if "pack_id" in params else None,
                room=str(params.get("room", "")),
            ))
        return _wrap(_ok(collab.load_mention_policy(str(params.get("room", "")))))
    if method in ("pack_export", "export_pack"):
        return _wrap(collab.export_pack_zip(
            str(params.get("pack_id", params.get("id", ""))),
            str(params.get("dest_path", params.get("path", ""))),
        ))
    if method in ("pack_import", "import_pack"):
        return _wrap(collab.import_pack_zip(
            str(params.get("zip_path", params.get("path", ""))),
            str(params.get("pack_id", params.get("id", ""))),
            activate=bool(params.get("activate", False)),
        ))
    if method in ("parse_brief", "brief_parse"):
        return _wrap(collab.parse_brief(
            str(params.get("text", "")),
            pack_id=str(params.get("pack_id", "")),
        ))
    if method in ("tasks", "list_tasks", "task_list"):
        return _wrap(collab.list_tasks(
            str(params.get("room", "")),
            status=str(params.get("status", "")),
            limit=int(params.get("limit") or 40),
        ))
    if method in ("task_get", "get_task"):
        return _wrap(collab.get_task(str(params.get("task_id", params.get("id", "")))))
    if method in ("task_upsert", "upsert_task"):
        return _wrap(collab.upsert_task(
            str(params.get("task_id", params.get("id", ""))),
            room=str(params.get("room", "")),
            goal=str(params.get("goal", "")),
            scope=str(params.get("scope", "")),
            acceptance=str(params.get("acceptance", "")),
            forbidden=str(params.get("forbidden", "")),
            status=str(params.get("status", "")),
            assignee_seat_id=str(params.get("assignee_seat_id", "")),
            assignee_slot=str(params.get("assignee_slot", "")),
            source_text=str(params.get("source_text", params.get("text", ""))),
            sender_seat_id=str(params.get("sender_seat_id", "")),
            sender_name=str(params.get("sender_name", "")),
        ))
    if method in ("task_set_status", "set_task_status"):
        res = collab.set_task_status(
            str(params.get("task_id", params.get("id", ""))),
            str(params.get("status", "")),
            actor_seat_id=str(params.get("actor_seat_id", "")),
            note=str(params.get("note", "")),
        )
        if res.get("ok"):
            _collab_emit_task("status", res.get("output"), note=str(params.get("note", "")))
        return _wrap(res)
    if method in ("task_add_artifact", "add_artifact"):
        res = collab.add_task_artifact(
            str(params.get("task_id", params.get("id", ""))),
            summary=str(params.get("summary", "")),
            how_to_verify=str(params.get("how_to_verify", "")),
            from_seat_id=str(params.get("from_seat_id", "")),
            set_awaiting_review=bool(params.get("set_awaiting_review", True)),
            path=str(params.get("path", "")),
            verify_cmd=str(params.get("verify_cmd", "")),
        )
        if res.get("ok"):
            _collab_emit_task("artifact", res.get("output"), summary=str(params.get("summary", "")))
        return _wrap(res)
    if method in ("task_verify_artifacts", "verify_artifacts"):
        return _wrap(collab.verify_task_artifacts(str(params.get("task_id", params.get("id", "")))))
    if method in ("task_add_blocker", "add_blocker"):
        res = collab.add_task_blocker(
            str(params.get("task_id", params.get("id", ""))),
            text=str(params.get("text", params.get("blocker", ""))),
            from_seat_id=str(params.get("from_seat_id", "")),
        )
        if res.get("ok"):
            _collab_emit_task("blocker", res.get("output"), text=str(params.get("text", "")))
        return _wrap(res)
    if method in ("task_clear_blocker", "clear_blocker", "resolve_blocker", "unblock"):
        return _wrap(api_collab_set({**params, "action": "task_clear_blocker"}))
    if method in ("task_review", "review_task"):
        res = collab.review_task(
            str(params.get("task_id", params.get("id", ""))),
            str(params.get("decision", params.get("status", ""))),
            actor_seat_id=str(params.get("actor_seat_id", "")),
            note=str(params.get("note", "")),
            room=str(params.get("room", "")),
        )
        if res.get("ok"):
            _collab_emit_task(
                "review",
                res.get("output"),
                decision=str(params.get("decision", "")),
                note=str(params.get("note", "")),
            )
        return _wrap(res)
    if method in ("task_llm_review", "llm_review", "llm_accept"):
        return _wrap(api_collab_set({**params, "action": "task_llm_review"}))
    if method in ("coding_brief", "task_coding_brief", "format_coding_brief"):
        return _wrap(api_collab_set({**params, "action": "coding_brief"}))
    if method in ("handoff_coding", "task_handoff_coding", "open_coding"):
        return _wrap(api_collab_set({**params, "action": "handoff_coding"}))
    if method in ("room_status", "collab_status"):
        return _wrap(collab.room_collab_status(str(params.get("room", ""))))

    if method in ("wipe_local_db", "wipe"):
        return _wrap(api_wipe_local_db(
            confirm=str(params.get("confirm", "")),
            purge=bool(params.get("purge", False)),
        ))
    if method == "setup":
        return _wrap(api_setup(str(params.get("display_name", ""))))

    # 解锁相关:库锁住时仍允许
    unlock_ok = {
        "status", "about", "db_lock_status", "db_password_status", "db_unlock",
        "2fa_status", "get_identity", "network_settings", "network",
        "prefs", "preferences", "prefs_settings",
    }
    if locked and method not in unlock_ok:
        return _wrap({
            "ok": False,
            "error": "locked",
            "diagnosable": "聊天记录已加密,请先解锁后再让 agent 读写。",
            "id": req_id,
            "method": method,
        })

    if method == "status":
        return _wrap(api_status())
    if method == "about":
        return _wrap(api_about())

    # 产品内置联网检索：无登录无 Key 可用；个人搜索 key 仅在调用时读用户环境变量。
    if method in ("web_search", "search_web"):
        if websearch is None:
            return _wrap({"ok": False, "error": "search module unavailable"})
        q = str(params.get("query") or "").strip()[:500]
        r = websearch.search(q, limit=max(1, min(int(params.get("limit", 8) or 8), 30)),
                             timeout=12.0)
        return _wrap({"ok": bool(r.get("ok")), "output": r,
                      "error": "no_result" if not r.get("ok") else ""})
    if method in ("web_answer", "answer_web"):
        if websearch is None:
            return _wrap({"ok": False, "error": "search module unavailable"})
        q = str(params.get("query") or "").strip()[:500]
        r = websearch.answer(q, limit=max(1, min(int(params.get("limit", 8) or 8), 30)),
                             timeout=20.0)
        return _wrap({"ok": bool(r.get("ok")), "output": r,
                      "error": "no_result" if not r.get("ok") else ""})
    # 本地 AnyTXT MCP：只读检索为主；local_sync 是写操作，调用方应自行鉴权/确认。
    if method in ("local_search", "anytxt_search"):
        return _wrap(_local_api("search", params))
    if method in ("local_status", "anytxt_status"):
        return _wrap(_local_api("status", params))
    if method in ("local_roots", "anytxt_list_index_roots"):
        return _wrap(_local_api("roots", params))
    if method in ("local_fragment", "anytxt_get_fragment"):
        return _wrap(_local_api("fragment", params))
    if method in ("local_fragment_all", "anytxt_get_fragment_all"):
        return _wrap(_local_api("fragment_all", params))
    if method in ("local_text", "anytxt_get_text"):
        return _wrap(_local_api("text", params))
    if method in ("local_sync", "anytxt_sync_index"):
        return _wrap(_local_api("sync", params))
    if method == "contacts":
        return _wrap(api_contacts())
    if method == "history":
        return _wrap(api_history(
            str(params.get("contact", "")),
            int(params.get("limit", 60) or 60),
        ))
    if method == "send":
        return _wrap(api_send(
            str(params.get("contact", "")),
            str(params.get("text", "")),
            int(params.get("ttl", 0) or 0),
            int(params.get("reply_to", 0) or 0),
            str(params.get("sender_seat_id", "")),
            str(params.get("sender_name", "")),
        ))
    if method == "create_invite":
        return _wrap(api_create_invite())
    if method == "create_invite_incognito":
        return _wrap(api_create_invite_incognito())
    if method == "create_address":
        return _wrap(api_create_address())
    if method == "accept_invite":
        return _wrap(api_accept_invite(str(params.get("link", ""))))
    if method == "delete_contact":
        return _wrap(api_delete_contact(str(params.get("contact", ""))))
    if method == "delete_message":
        return _wrap(api_delete_message(
            str(params.get("contact", "")),
            int(params.get("item_id", 0) or 0),
            bool(params.get("edit_resend", True)),
        ))
    if method == "ignore_contact":
        return _wrap(api_ignore_contact(
            str(params.get("contact", "")),
            bool(params.get("delete", True)),
        ))
    if method == "ignore_list":
        return _wrap(api_ignore_list())
    if method == "unignore":
        return _wrap(api_unignore(str(params.get("name", ""))))

    # 群聊
    if method == "group_join":
        return _wrap(api_group_join(
            str(params.get("room", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_send":
        return _wrap(api_group_send(
            str(params.get("room", "")),
            str(params.get("text", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
            str(params.get("sender_seat_id", "")),
        ))
    if method == "group_history":
        return _wrap(api_group_history(
            str(params.get("room", "")),
            str(params.get("name", "")),
            int(params.get("since_seq", 0) or 0),
            str(params.get("invite", "")),
        ))
    if method == "group_members":
        return _wrap(api_group_members(
            str(params.get("room", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_kick":
        return _wrap(api_group_kick(
            str(params.get("room", "")),
            str(params.get("target", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_mute":
        return _wrap(api_group_mute(
            str(params.get("room", "")),
            str(params.get("target", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_unmute":
        return _wrap(api_group_unmute(
            str(params.get("room", "")),
            str(params.get("target", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_set_invite":
        return _wrap(api_group_set_invite(
            str(params.get("room", "")),
            str(params.get("invite", "") or params.get("invite_key", "") or params.get("key", "")),
            str(params.get("name", "")),
            str(params.get("join_invite", "")),
        ))
    if method == "group_revoke_invite":
        return _wrap(api_group_revoke_invite(
            str(params.get("room", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method == "group_transfer":
        return _wrap(api_group_transfer(
            str(params.get("room", "")),
            str(params.get("target", "")),
            str(params.get("name", "")),
            str(params.get("invite", "")),
        ))
    if method in ("events", "subscribe", "events_poll"):
        return _wrap(api_events_poll(
            int(params.get("since_seq", params.get("since", 0)) or 0),
            float(params.get("timeout", params.get("timeout_sec", 25)) or 25),
            str(params.get("for_seat", params.get("seat_id", ""))),
            str(params.get("for_slot", params.get("slot", ""))),
        ))

    # 文件
    if method == "send_file":
        return _wrap(api_send_file(
            str(params.get("contact", "")),
            str(params.get("path", "")),
            bool(params.get("signed", True)),
        ))
    if method == "receive_file":
        return _wrap(api_receive_file(int(params.get("file_id", 0) or 0)))
    if method == "get_download_dir":
        return _wrap(api_get_download_dir())
    if method == "set_download_dir":
        return _wrap(api_set_download_dir(str(params.get("path", ""))))
    if method == "file_info":
        return _wrap(api_file_info(str(params.get("path", ""))))
    if method == "verify_file":
        return _wrap(api_verify_file(
            str(params.get("contact", "")),
            str(params.get("file_name", "")),
            str(params.get("path", "")),
        ))

    # 通话信令
    if method == "call_signal":
        sig = params.get("signal") if isinstance(params.get("signal"), dict) else {}
        return _wrap(api_call_signal(str(params.get("contact", "")), sig))
    if method == "call_poll":
        return _wrap(api_call_poll(
            str(params.get("contact", "")),
            int(params.get("since_id", 0) or 0),
        ))

    # 安全设置
    if method == "get_identity":
        return _wrap(api_get_identity())
    if method == "set_identity":
        return _wrap(api_set_identity(str(params.get("name", "") or params.get("display_name", ""))))
    if method == "db_password_status":
        return _wrap(api_db_password_status())
    if method == "db_lock_status":
        return _wrap(api_db_lock_status())
    if method == "db_set_password":
        return _wrap(api_db_set_password(str(params.get("password", ""))))
    if method == "db_unlock":
        return _wrap(api_db_unlock(
            str(params.get("password", "")),
            str(params.get("totp_code", "") or params.get("code", "")),
        ))
    if method == "db_change_password":
        return _wrap(api_db_change_password(
            str(params.get("old_password", "")),
            str(params.get("new_password", "")),
        ))
    if method in ("2fa_status", "tfa_status"):
        return _wrap(api_2fa_status())
    if method in ("2fa_setup", "tfa_setup"):
        return _wrap(api_2fa_setup())
    if method in ("2fa_enable", "tfa_enable"):
        return _wrap(api_2fa_enable(str(params.get("code", ""))))
    if method in ("2fa_disable", "tfa_disable"):
        return _wrap(api_2fa_disable(str(params.get("code", ""))))
    if method == "trust_establish":
        return _wrap(api_trust_establish(str(params.get("contact", ""))))
    if method == "trust_import":
        return _wrap(api_trust_import(
            str(params.get("contact", "")),
            str(params.get("key", "")),
        ))

    return _wrap({"ok": False, "error": "unknown_method", "diagnosable": f"未知 method: {method}"})


def api_create_invite_incognito() -> dict[str, Any]:
    """一次性邀请 + incognito(匿名随机档案,不暴露你的显示名)。"""
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    try:
        packed = rt.create_invitation(incognito=True)
        if isinstance(packed, dict):
            link = (packed.get("link") or packed.get("full_link") or packed.get("short_link") or "").strip()
            full = (packed.get("full_link") or "").strip()
            short = (packed.get("short_link") or "").strip()
        else:
            link = str(packed or "").strip()
            full, short = ("", "")
        if not link:
            return _err("生成匿名邀请失败", "API 返回空链接")
        return _ok(
            {"link": link, "full_link": full, "short_link": short},
            link=link,
            diagnosable="匿名一次性邀请(每次生成换新)。请复制 simplex:/… 到对端添加;勿用相机扫 https 短链(网页 404)。",
        )
    except Exception as e:  # noqa: BLE001
        return _err("生成匿名邀请失败", f"{e!r}")


def api_create_address() -> dict[str, Any]:
    """长期有效的用户地址(公共二维码,可多人反复扫码)。"""
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    try:
        link = rt.create_user_address()
        return _ok({"link": link}, link=link, diagnosable="长期有效地址,可无限次扫码添加;泄露可在官方客户端删除地址。")
    except Exception as e:  # noqa: BLE001
        return _err("生成长期地址失败", f"{e!r}")


def api_contacts() -> dict[str, Any]:
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    contacts = rt.list_contacts()
    out = []
    auto_removed = []
    for c in contacts:
        cid = c["contact_id"]
        # 拒收名单命中 → 自动删除残留连接(防轰炸重建)
        hit = _ignore_match(str(c.get("display_name") or ""), str(c.get("peer_profile_name") or ""))
        if hit:
            try:
                st.call_tool("simplex_delete_contact", {"contact": str(cid)})
                auto_removed.append(c.get("display_name") or str(cid))
            except Exception:  # noqa: BLE001
                pass
            continue
        try:
            texts = rt.chat_texts(cid, limit=1)
            preview = texts[-1][:60] if texts else ""
        except Exception:  # noqa: BLE001
            preview = ""
        flood = _flood_status(cid)
        if flood.get("muted") and preview:
            preview = f"[已静音] {preview}"
        out.append({**c, "preview": preview, "flood": flood})
    res = _ok(out)
    if auto_removed:
        res["diagnosable"] = "已自动移除拒收名单中的联系人: " + "、".join(auto_removed)
    return res


def api_delete_contact(contact: str) -> dict[str, Any]:
    return st.call_tool("simplex_delete_contact", {"contact": contact})


def api_history(contact: str, limit: int = 60) -> dict[str, Any]:
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    resolved = rt.resolve_contact(contact)
    if resolved is None:
        return _err(f"没有联系人 {contact}", "先接受邀请")
    if _ignore_match(str(resolved.get("display_name") or ""), str(resolved.get("peer_profile_name") or "")):
        st.call_tool("simplex_delete_contact", {"contact": str(resolved["contact_id"])})
        return _err("已在拒收名单", "该联系人已被忽略;连接已删除。")
    cid = resolved["contact_id"]
    # 打开会话 = 已读:接收侧阅后即焚从此时起算(协议语义),并写入 deleteAt
    try:
        rt.mark_chat_read(cid)
    except Exception:  # noqa: BLE001
        pass
    items = rt.chat_items(cid, limit=limit)
    # 已读后 deleteAt 偶发尚未落盘:them+ttl 缺 delete_at 时短等再拉一次,方便前端立刻倒计时
    if any(
        (it.get("ttl") or 0) > 0 and it.get("dir") == "them" and not it.get("delete_at")
        for it in items
    ):
        try:
            time.sleep(0.2)
        except Exception:  # noqa: BLE001
            pass
        items = rt.chat_items(cid, limit=limit)
    msgs = []
    for it in items:
        row = {
            "id": it["id"],
            "dir": it["dir"],
            "kind": it["kind"],
            "text": it["text"],
            "ts": it["ts"],
        }
        if it.get("ttl") is not None:
            row["ttl"] = it["ttl"]
        if it.get("delete_at"):
            row["delete_at"] = it["delete_at"]
        if it.get("quote"):
            row["quote"] = it["quote"]
        msgs.append(row)
    # 入站限流:只统计自上次拉取以来新增的 them 消息,避免历史重放误触发
    key = _flood_cid(cid)
    last_id = int(_flood_last_item_id.get(key, 0) or 0)
    new_them = [m for m in msgs if m.get("dir") == "them" and int(m.get("id") or 0) > last_id]
    max_id = max([int(m.get("id") or 0) for m in msgs] + [last_id])
    _flood_last_item_id[key] = max_id
    flood = _flood_note_inbound(cid, len(new_them)) if new_them else _flood_status(cid)
    files = [] if flood.get("muted") else rt.list_inbox_files(cid)
    if new_them:
        try:
            emit_agent_event(
                "dm_inbound",
                contact_id=cid,
                display_name=resolved.get("display_name"),
                count=len(new_them),
                last_text=(new_them[-1].get("text") or "")[:200],
            )
        except Exception:  # noqa: BLE001
            pass
    return _ok({
        "contact": resolved,
        "messages": msgs,
        "incoming_files": files,
        "flood": flood,
        "new_inbound": len(new_them),
    })


def api_send(
    contact: str,
    text: str,
    ttl: int = 0,
    reply_to: int = 0,
    sender_seat_id: str = "",
    sender_name: str = "",
) -> dict[str, Any]:
    """发消息;ttl>0 走阅后即焚(协议级自毁,秒),否则普通消息。reply_to=被引用的 itemId。"""
    rt = _rt()
    if rt._thread and rt._thread.is_alive():
        resolved = rt.resolve_contact(contact)
        if resolved and _ignore_match(
            str(resolved.get("display_name") or ""),
            str(resolved.get("peer_profile_name") or ""),
        ):
            return _err("已在拒收名单", "请先在设置中移出拒收名单再发送。")
    try:
        rid = int(reply_to or 0) or None
    except (TypeError, ValueError):
        rid = None
    parsed = collab.parse_mentions(text or "")
    mention_resolved = list((parsed.get("output") or {}).get("resolved") or [])
    sender = collab.resolve_sender_seat(sender_name or DM_IDENTITY, sender_seat_id)
    if mention_resolved:
        allowed = collab.check_mention_allowed(sender, mention_resolved)
        if not allowed.get("ok"):
            return allowed
    args: dict[str, Any] = {"contact": contact, "text": text}
    if rid:
        args["reply_to"] = rid
    if ttl and int(ttl) > 0:
        args["ttl"] = int(ttl)
        r = st.call_tool("simplex_send_message_ttl", args)
    else:
        r = st.call_tool("simplex_send_message", args)
    if isinstance(r, dict) and r.get("ok"):
        try:
            emit_agent_event(
                "dm_sent",
                contact=contact,
                text=(text or "")[:200],
                reply_to=rid,
                mentions=mention_resolved,
            )
            if mention_resolved:
                payload = collab.build_mention_event(
                    channel="dm",
                    text=text or "",
                    mentions=mention_resolved,
                    sender_seat_id=str(sender.get("seat_id") or ""),
                    sender_name=sender_name or DM_IDENTITY,
                    contact_id=str(contact),
                )
                emit_agent_event("mention", **payload)
        except Exception:  # noqa: BLE001
            pass
        if isinstance(r.get("output"), dict):
            r["output"]["mentions"] = mention_resolved
        else:
            r["mentions"] = mention_resolved
    return r


# 发出后可撤回的时间窗(秒)。对齐国内主流 IM:
#   微信/QQ 普通文字 = 2 分钟; 微信文件 = 3 小时(本端暂只管文字)。
# 超时不再开放 broadcast 撤回。
RECALL_WINDOW_SEC = 120  # = 2 分钟


def _parse_item_ts(ts: Any) -> float | None:
    """把 SimpleX itemTs 解析成 epoch 秒。失败返回 None。"""
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        return float(ts)
    s = str(ts).strip()
    if not s:
        return None
    try:
        from datetime import datetime, timezone
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:  # noqa: BLE001
        return None


def api_delete_message(contact: str, item_id: int, edit_resend: bool = True) -> dict[str, Any]:
    """撤回一条自己发出的私信(broadcast),限 RECALL_WINDOW_SEC 内。

    成功时原样返回 text,便于前端回填输入框「编辑重发」。
    """
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    try:
        iid = int(item_id)
    except (TypeError, ValueError):
        return _err("item_id 非法", f"需要整数,收到 {item_id!r}")
    if iid <= 0:
        return _err("item_id 非法", "itemId 必须为正整数")
    resolved = rt.resolve_contact(contact)
    if resolved is None:
        return _err(f"没有联系人 {contact}", "先接受邀请")
    cid = int(resolved["contact_id"])
    items = rt.chat_items(cid, limit=120)
    hit = next((it for it in items if int(it.get("id") or 0) == iid), None)
    if not hit:
        return _err("消息不存在", "可能已撤回/过期或不在最近历史中。")
    if hit.get("dir") != "me":
        return _err("只能撤回自己发的消息", "对方消息不可撤回。")
    if (hit.get("kind") or "text") not in ("text", "other"):
        return _err("此类消息暂不支持撤回", f"kind={hit.get('kind')}")
    age = None
    ts_epoch = _parse_item_ts(hit.get("ts"))
    if ts_epoch is not None:
        import time as _time
        age = max(0.0, _time.time() - ts_epoch)
        if age > RECALL_WINDOW_SEC:
            mins = max(1, int(RECALL_WINDOW_SEC // 60))
            return _err(
                "已超过撤回时限",
                f"发出后 {mins} 分钟内可撤回(与微信/QQ 一致;已过 {int(age)} 秒)。",
            )
    r = st.call_tool(
        "simplex_delete_message",
        {"contact": str(cid), "item_id": iid, "mode": "broadcast"},
    )
    if not (isinstance(r, dict) and r.get("ok")):
        return r if isinstance(r, dict) else _err("撤回失败", repr(r))
    text = str(hit.get("text") or "")
    out = {
        "contact_id": cid,
        "item_id": iid,
        "text": text,
        "age_sec": int(age) if age is not None else None,
        "window_sec": RECALL_WINDOW_SEC,
        "edit_resend": bool(edit_resend),
    }
    try:
        emit_agent_event("dm_recalled", contact=contact, item_id=iid, text=text[:200])
    except Exception:  # noqa: BLE001
        pass
    return _ok(out)


# ── 2 人 E2E 通话(轻量信令经 E2E 加密通道,媒体 P2P WebRTC)───────────────
# 信令 = JSON 消息,前缀 [DMCALL];经 simplex_send_message(已 E2E 加密)传输。
# 浏览器侧原生 RTCPeerConnection 收发媒体;后端只搬信令,不碰媒体。
_CALL_PREFIX = "[DMCALL]"


def api_call_signal(contact: str, signal: dict) -> dict[str, Any]:
    """把一条通话信令(offer/answer/ice/end)作为 JSON 消息发给联系人。"""
    import json as _json
    payload = _CALL_PREFIX + _json.dumps(signal, ensure_ascii=False)
    return st.call_tool("simplex_send_message", {"contact": contact, "text": payload})


def api_call_poll(contact: str, since_id: int = 0) -> dict[str, Any]:
    """拉取该联系人最近的通话信令([DMCALL] 前缀的消息)。

    返回 [{id, dir, signal, ts}],id = chat item 的稳定 itemId。
    **增量按 since_id(消息 id),不是时间戳** —— 时间戳跨时钟比较不可靠
    (服务器 UTC vs 浏览器本地钟,毫秒/格式不一),曾导致"等待接听无反应"。
    since_id:只返回 itemId 大于它的信令。"""
    rt = _rt()
    if not (rt._thread and rt._thread.is_alive()):
        return _err("runtime 未启动", "先 setup")
    resolved = rt.resolve_contact(contact)
    if resolved is None:
        return _err(f"没有联系人 {contact}", "先接受邀请")
    cid = resolved["contact_id"]
    items = rt.chat_items(cid, limit=60)
    import json as _json
    out = []
    for it in items:
        t = it.get("text", "")
        if not t.startswith(_CALL_PREFIX):
            continue
        iid = it.get("id") or 0
        if since_id and iid <= since_id:
            continue
        try:
            sig = _json.loads(t[len(_CALL_PREFIX):])
        except Exception:  # noqa: BLE001
            continue
        out.append({"id": iid, "dir": it["dir"], "signal": sig, "ts": it.get("ts", "")})
    return _ok(out)


def api_receive_file(file_id: int) -> dict[str, Any]:
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    r = sf.call_tool("simplex_receive_file", {"file_id": file_id, "timeout": 60})
    # 下载成功后:若用户设过自定义保存目录,复制一份过去并在结果里带上可见路径
    if r.get("ok"):
        saved = (r.get("output") or {}).get("saved_path") or ""
        # 二次落盘核验:工具层已查过一次,这里在返回 UI 前再 stat 一次,
        # 杜绝「记录显示已存到但文件夹空的」——路径不存在就翻成失败,别报假成功。
        if not saved or not Path(saved).is_file():
            r["ok"] = False
            r["error"] = "落盘核验失败:下载回报成功但磁盘上找不到文件 " + (saved or "(无路径)")
            r["diagnosable"] = "查下载目录权限 / 杀软隔离 / XFTP 缓存。此记录不可当作已收到文件。"
            r.setdefault("output", {})["display_path"] = saved
            return r
        custom = _download_dir_path().read_text(encoding="utf-8").strip() if _download_dir_path().exists() else ""
        shown = saved
        if custom and saved:
            try:
                import shutil
                Path(custom).mkdir(parents=True, exist_ok=True)
                dest = Path(custom) / Path(saved).name
                if dest.resolve() != Path(saved).resolve():
                    shutil.copy2(saved, dest)
                    shown = str(dest)
                    r.setdefault("output", {})["copied_to"] = str(dest)
            except Exception as e:  # noqa: BLE001
                # 下载本体已成功,仅自定义目录复制失败 —— 不 raise,但要可见
                r.setdefault("output", {})["copy_error"] = f"{type(e).__name__}: {e}"
                note = f"(自定义目录复制失败: {e}; 文件仍在默认目录 {saved})"
                r["diagnosable"] = (r.get("diagnosable", "") + " " + note).strip()
        r.setdefault("output", {})["display_path"] = shown
        # 回执带真实大小与 SHA-256(由 simplex_runtime 的 rcvFileComplete 核验时计算),
        # UI 可显示;同时给签名校验提供实测值,避免拿下载目录里的旧同名文件误验。
        out = r.setdefault("output", {})
        try:
            out.setdefault("size", Path(shown).stat().st_size)
        except OSError:
            pass
        digest = out.get("sha256") or ""
        if not digest:
            try:
                import hashlib
                h = hashlib.sha256()
                with Path(shown).open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                digest = h.hexdigest()
                out["sha256"] = digest
            except OSError:
                pass
    return r




def _download_dir_path() -> Path:
    prefix = DM_DB_PREFIX or str(Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex")
    return Path(prefix).parent / "download_dir.txt"


def api_get_download_dir() -> dict[str, Any]:
    """当前生效的下载保存目录:自定义(若设过)否则默认 simplex 下载目录。"""
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    rt = _rt()
    default = getattr(rt, "_file_download_dir", "") or str(
        (Path(DM_DB_PREFIX) if DM_DB_PREFIX else Path.home() / ".local" / "share" / "aureon" / "simplex" / f"{DM_IDENTITY}_simplex").parent
        / "simplex_files_root" / "downloads"
    )
    custom = _download_dir_path().read_text(encoding="utf-8").strip() if _download_dir_path().exists() else ""
    return _ok({"default": default, "custom": custom, "effective": custom or default})


def api_set_download_dir(path: str) -> dict[str, Any]:
    """设置自定义下载保存目录(壳选文件夹后回填)。空串 = 恢复默认。"""
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    path = (path or "").strip()
    p = _download_dir_path()
    if not path:
        if p.exists():
            p.unlink()
        return _ok({"effective": None}, diagnosable="已恢复默认下载目录。")
    tgt = Path(path).expanduser()
    try:
        tgt.mkdir(parents=True, exist_ok=True)
    except Exception as e:  # noqa: BLE001
        return _err("目录不可用", f"{e!r}")
    if not tgt.is_dir():
        return _err("不是目录", f"{tgt} 不是有效目录。")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(str(tgt), encoding="utf-8")
    return _ok({"effective": str(tgt)}, diagnosable=f"下载将保存到 {tgt}(同时在 simplex 目录留底)。")


def api_verify_file(contact: str, file_name: str, path: str = "") -> dict[str, Any]:
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    return si.call_tool("simplex_verify_file_by_manifest", {
        "contact": contact, "file_name": file_name, "path": path,
    })


def api_send_file_signed(contact: str, path: str) -> dict[str, Any]:
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    return si.call_tool("simplex_send_file_signed", {"contact": contact, "path": path})


def api_trust_establish(contact: str) -> dict[str, Any]:
    return si.call_tool("simplex_trust_establish", {"contact": contact})


def api_accept_invite(link: str) -> dict[str, Any]:
    r = st.call_tool("simplex_accept_invitation", {"link": link, "timeout": 100})
    if not r.get("ok"):
        return r
    out = r.get("output") if isinstance(r.get("output"), dict) else {}
    # 接受后立刻对照拒收名单;命中则删除新建联系人
    name = str((out or {}).get("display_name") or "")
    peer = str((out or {}).get("peer_profile_name") or name)
    hit = _ignore_match(name, peer)
    if hit:
        cid = (out or {}).get("contact_id")
        if cid is not None:
            try:
                st.call_tool("simplex_delete_contact", {"contact": str(cid)})
            except Exception:  # noqa: BLE001
                pass
        return _err(
            "已在拒收名单",
            f"「{name or peer}」已被忽略,已拒绝建立联系。可在设置中移出拒收名单。",
        )
    return r


def api_trust_import(contact: str, key: str) -> dict[str, Any]:
    return si.call_tool("simplex_trust_import", {"contact": contact, "key": key})


def api_send_file(contact: str, path: str, signed: bool) -> dict[str, Any]:
    """发送文件(可选带签名清单)。signed=true 走 simplex_send_file_signed。
    路径来自壳原生选文件对话框(用户亲手选)→ 先把其目录并入本进程允许范围,
    否则手填白名单外路径会被 _resolve_sendable 拒。
    统一签名 UX:signed 且无信任根时自动先 trust_establish(经 E2E 通道交换密钥),
    不再要求用户去联系人区点隐藏的 🔑 —— 发送即建立信任,一步到位。"""
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    if path:
        try:
            p = Path(path).expanduser()
            if p.is_file() and p.stat().st_size > SECUREDM_MAX_UPLOAD_BYTES:
                return {
                    "ok": False,
                    "error": "file_too_large",
                    "diagnosable": (
                        f"文件超过上限 {SECUREDM_MAX_UPLOAD_BYTES} 字节"
                        f"({SECUREDM_MAX_UPLOAD_BYTES // 1024} KiB)。"
                    ),
                }
            sf.register_send_root(path)
        except Exception:  # noqa: BLE001
            pass
    if signed:
        # 自动建立信任(幂等:已建立则内部快速返回/复用,不会重复打扰对方)
        tr = si.call_tool("simplex_trust_establish", {"contact": contact})
        r = si.call_tool("simplex_send_file_signed", {"contact": contact, "path": path})
        if tr.get("ok") and isinstance(r.get("output"), dict):
            r["output"]["auto_trust"] = True
        return r
    return sf.call_tool("simplex_send_file", {"contact": contact, "path": path})


def api_file_info(path: str) -> dict[str, Any]:
    if not SECUREDM_ALLOW_FILES:
        return _files_blocked_response()
    return si.call_tool("simplex_file_info", {"path": path})


def api_a2h_status() -> dict[str, Any]:
    """A2H 审批状态:approver + 待裁决列表(供 UI 显示审批卡)。"""
    rt = _rt()
    pend = sa.call_tool("simplex_a2h_pending", {})
    return _ok({
        "approver": rt._a2h_approver_name,
        "approver_cid": rt._a2h_approver_cid,
        "pending": pend.get("output", []) if pend.get("ok") else [],
    })


def api_a2h_set_approver(contact: str) -> dict[str, Any]:
    return sa.call_tool("simplex_a2h_set_approver", {"contact": contact})


# ────────────────────────────────────────────────────────────────────── #
# 嵌入式 IM 界面
# ────────────────────────────────────────────────────────────────────── #

_PAGE = r"""<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecureDM · 加密私信</title>
<style>
  @font-face{font-family:"Noto Emoji";font-style:normal;font-weight:400;font-display:swap;src:url('/dm/assets/NotoEmoji-Regular.ttf') format('truetype')}
  /* 密信实用配色:青绿主操作 + 铜点缀 + 墨色结构 + 暖石色辅助(替冷雾蓝) */
  :root{--ink:#0f1a24;--copper:#c98a4b;--teal:#2f8f83;--mist:#9a8570;--mist-soft:#f2ebe3;--mist-line:#d4c5b0;--mist-ink:#4f4338;
    --bg:#f4efe6;--panel:#fbf8f1;--line:#d5cbb8;--txt:#1a2420;--dim:#6e7a72;
    --acc:var(--teal);--acc2:var(--copper);--soft:var(--mist-soft);--soft-line:var(--mist-line);--soft-ink:var(--mist-ink);
    --ok:#3fb27f;--warn:#e0a34a;--bad:#b23a30;--gold:var(--copper);--me:#2f8f83;
    --font-ui:"Segoe UI","Segoe UI Emoji","Apple Color Emoji","PingFang SC","Microsoft YaHei UI","Noto Emoji","Noto Sans SC",sans-serif;
    --font-brand:"Source Serif 4","Noto Serif SC",Georgia,"Songti SC",serif;
    --font-mono:ui-monospace,"Cascadia Mono","Cascadia Code",Consolas,"SF Mono",monospace}
  /* Split / Electron 同窗：与左栏 T3 共用 cool mist + teal（抹掉宣纸/铜 vs 深壳反差） */
  html.prisir-shell{--bg:#e8eeeb;--panel:#f4f7f5;--line:#c2cec8;--txt:#1a2420;--dim:#5a6963;
    --mist:#6a7d76;--mist-soft:#e4ece8;--mist-line:#c2cec8;--mist-ink:#3a4a44;
    --copper:#3a6f68;--acc2:#3a6f68;--gold:#3a6f68;--soft:var(--mist-soft);--soft-line:var(--mist-line);--soft-ink:var(--mist-ink);
    --font-brand:var(--font-ui)}
  html.prisir-shell body{background:radial-gradient(900px 420px at 8% -8%,rgba(47,143,131,.12),transparent 55%),radial-gradient(720px 400px at 100% 0%,rgba(58,111,104,.08),transparent 52%),radial-gradient(640px 360px at 70% 100%,rgba(106,125,118,.08),transparent 50%),var(--bg)!important}
  html.prisir-shell header,html.prisir-shell #chatHead,html.prisir-shell #contacts{background:rgba(244,247,245,.94)}
  html.prisir-shell header h1{color:var(--teal);letter-spacing:.04em}
  html.prisir-shell .citem .badge.g{background:rgba(47,143,131,.12);color:var(--teal);border-color:rgba(47,143,131,.22)}
  *{box-sizing:border-box}
  button{font-family:inherit}
  body{margin:0;background:radial-gradient(900px 420px at 8% -8%,rgba(47,143,131,.11),transparent 55%),radial-gradient(720px 400px at 100% 0%,rgba(201,138,75,.12),transparent 52%),radial-gradient(640px 360px at 70% 100%,rgba(154,133,112,.10),transparent 50%),var(--bg) url('/dm/assets/guohua_bg_panel.png') center bottom/cover fixed no-repeat;color:var(--txt);font:15px/1.5 var(--font-ui);height:100vh;display:flex;flex-direction:column}
  .btn-soft{background:var(--soft)!important;color:var(--soft-ink)!important;border:1px solid var(--soft-line)!important}
  .btn-soft:hover{filter:brightness(.97)}
  /* 顶栏：浅宣纸，与整体暖色一体（去掉大块黑栏） */
  header{padding:8px 12px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px;background:rgba(251,248,241,.94);color:var(--txt);min-height:44px}
  header .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);flex:none}
  header h1{font-size:16px;margin:0;font-weight:600;color:var(--copper);letter-spacing:.06em;flex:none;font-family:var(--font-brand)}
  /* 群名/密钥/路径等易混字符:等宽 + 斜杠零(字体支持时) */
  input,textarea,select,code,#inviteLink,#acceptLink,#groupRoom,#groupInvite,#gInviteKey,#ringtonePath{font-family:var(--font-mono);font-variant-numeric:slashed-zero}
  header .ctx{flex:1;min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:5px 10px;font:12px/1.3 var(--font-mono);color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  header .st{margin-left:0;font-size:11px;color:var(--dim);flex:none;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  header .st.st-action{cursor:pointer;color:var(--copper);text-decoration:underline;text-underline-offset:3px}
  header .st.st-action:hover{color:#a8723a}
  header .ico{background:var(--panel);border:1px solid var(--line);color:var(--txt);width:30px;height:30px;border-radius:8px;cursor:pointer;font-size:14px;display:inline-flex;align-items:center;justify-content:center}
  header .ico:hover{border-color:var(--acc);color:var(--acc);background:#fff}
  header .lang-switch,.lang-switch{display:inline-flex;gap:0;margin-left:auto;border:1px solid var(--line);border-radius:8px;overflow:hidden;background:var(--panel)}
  header .lang-switch button,.lang-switch button{border:0;background:transparent;color:var(--dim);font-size:11px;font-weight:600;padding:5px 8px;cursor:pointer;line-height:1}
  header .lang-switch button.on,.lang-switch button.on{background:var(--teal);color:#fff}
  .gate-wrap{position:relative;max-width:420px;width:92%}
  .gate-lang{position:absolute;top:10px;right:10px;margin-left:0;z-index:2}
  #compatBanner{background:rgba(224,163,74,.16);border-bottom:1px solid rgba(224,163,74,.35);color:#7a5a12;font-size:12px;padding:4px 12px;display:flex;align-items:center;gap:8px}
  #compatBanner[hidden]{display:none!important}
  #main{flex:1;display:flex;min-height:0}
  #contacts{width:268px;border-right:1px solid var(--line);overflow:hidden;display:flex;flex-direction:column;background:rgba(251,248,241,.78)}
  #contacts .rail{padding:10px 10px 8px;border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:8px;flex:none}
  #contacts .rail-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
  #contacts .rail-top b{font-size:13px;letter-spacing:.02em}
  #contacts .seg{display:flex;background:rgba(154,133,112,.14);border-radius:8px;padding:2px;gap:2px}
  #contacts .seg button{flex:1;border:none;background:transparent;color:var(--dim);padding:5px 0;border-radius:6px;cursor:pointer;font-size:12px}
  #contacts .seg button.on{background:var(--panel);color:var(--mist-ink);box-shadow:0 1px 2px rgba(15,26,36,.08);font-weight:600}
  #contacts .find{width:100%;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font-size:12.5px;color:var(--txt);outline:none}
  #contacts .find:focus{border-color:var(--mist)}
  #contacts .tools{display:flex;gap:6px;align-items:center}
  #contacts .tools button{background:var(--panel);border:1px solid var(--line);color:var(--txt);height:30px;padding:0 10px;border-radius:8px;cursor:pointer;font-size:12px;white-space:nowrap}
  #contacts .tools button.pri{background:var(--acc);border-color:var(--acc);color:#fbf6ec}
  #contacts .tools button:hover{border-color:var(--mist);color:var(--mist-ink)}
  #contacts .tools button.pri:hover{color:#fbf6ec;border-color:var(--acc);filter:brightness(1.05)}
  #contacts .tools .more{position:relative;margin-left:auto}
  #contacts .tools .menu{display:none;position:absolute;right:0;top:34px;min-width:148px;background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 24px rgba(15,26,36,.12);z-index:5;padding:4px;flex-direction:column}
  #contacts .tools .menu.open{display:flex}
  #contacts .tools .menu button{width:100%;text-align:left;background:transparent;border:none;border-radius:7px;padding:8px 10px;height:auto;color:var(--txt)}
  #contacts .tools .menu button:hover{background:rgba(154,133,112,.14);color:var(--mist-ink)}
  #contacts .tools .menu button.danger{color:var(--bad)}
  #clist{flex:1;overflow-y:auto;min-height:0}
  .citem{padding:10px 12px;border-bottom:1px solid rgba(213,203,184,.55);cursor:pointer;display:flex;gap:9px;align-items:flex-start}
  .citem:hover{background:rgba(154,133,112,.10)}
  .citem.active{background:#fbf8f1;box-shadow:inset 2px 0 0 var(--acc)}
  .citem .badge{flex:none;font-size:10px;padding:2px 6px;border-radius:999px;margin-top:2px;background:rgba(47,143,131,.12);color:var(--teal);border:1px solid rgba(47,143,131,.22)}
  .citem .badge.g{background:rgba(201,138,75,.14);color:var(--copper);border-color:rgba(201,138,75,.28)}
  .citem .ubadge{flex:none;min-width:18px;text-align:center;font-size:11px;font-weight:600;padding:2px 6px;border-radius:999px;background:var(--acc);color:#fff;margin-left:4px;align-self:center}
  .citem .pinbtn{flex:none;align-self:center;border:none;background:transparent;color:var(--dim);cursor:pointer;font-size:14px;padding:2px 4px;line-height:1}
  .citem .pinbtn:hover,.citem.pinned .pinbtn{color:var(--copper)}
  .citem.pinned{background:rgba(201,138,75,.06)}
  .citem .meta{min-width:0;flex:1}
  .citem .nm{font-weight:600;font-size:13.5px;display:flex;align-items:center;gap:6px}
  .citem .cbadge,.head-main .cbadge{flex:none;width:30px;height:30px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;line-height:1;user-select:none;cursor:pointer;border:1px solid rgba(0,0,0,.08)}
  .citem .cbadge.g,.head-main .cbadge.g{border-radius:8px}
  .citem .cbadge:hover,.head-main .cbadge:hover{filter:brightness(.96)}
  .citem .joined-tag{flex:none;font-size:10px;font-weight:500;color:var(--teal);background:rgba(47,143,131,.10);border:1px solid rgba(47,143,131,.22);border-radius:999px;padding:1px 6px}
  #badgePicker{position:fixed;z-index:9999;background:#fffdf8;border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 28px rgba(0,0,0,.16);padding:10px;max-width:260px;display:none}
  #badgePicker .bp-row{display:flex;flex-wrap:wrap;gap:5px;margin:6px 0}
  #badgePicker .bp-btn{border:1px solid var(--soft-line);background:#fff;border-radius:7px;padding:3px 7px;cursor:pointer;font-size:14px}
  #badgePicker .bp-btn.on{background:var(--acc);color:#fff;border-color:var(--acc)}
  .citem .pv{font-size:12px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
  #chatHead{display:none;padding:9px 14px;border-bottom:1px solid var(--line);background:rgba(251,248,241,.94);align-items:center;gap:10px;min-height:44px;flex-wrap:wrap}
  #chatHead.on{display:flex}
  #chatHead > .head-main{min-width:0;flex:1;display:flex;flex-direction:column;gap:2px}
  #chatHead .title{font-weight:600;font-size:14px;color:var(--txt);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  #chatHead .sub{font-size:11px;line-height:1.35;color:var(--dim);font-family:var(--font-mono);opacity:.92;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  #chatHead button{background:var(--panel);border:1px solid var(--line);color:var(--txt);padding:5px 10px;border-radius:7px;cursor:pointer;font-size:12px;flex:none}
  #chatHead button:hover{border-color:var(--acc);color:var(--acc)}
  #chatSearchWrap{display:none;width:100%;align-items:center;gap:6px;order:5}
  #chatSearchWrap.on{display:flex}
  #chatSearch{flex:1;background:#fff;border:1px solid var(--line);border-radius:7px;padding:5px 8px;font-size:12px;outline:none;font-family:var(--font-ui)}
  #chatSearch:focus{border-color:var(--acc)}
  #chatSearchMeta{font-size:11px;color:var(--dim);flex:none;min-width:3.5em;text-align:right}
  .m.hit{outline:2px solid var(--copper);outline-offset:1px;box-shadow:0 0 0 3px rgba(201,138,75,.18)}
  .m mark{background:rgba(201,138,75,.28);color:inherit;padding:0 1px;border-radius:2px}
  .m .mact{display:none;gap:4px;margin-top:4px;justify-content:flex-end}
  .m:hover .mact,.m:focus-within .mact,.m.show-act .mact{display:flex}
  .m .mact button{background:rgba(74,92,82,.08);border:1px solid var(--line);color:var(--txt);font-size:11px;padding:2px 8px;border-radius:6px;cursor:pointer;font-family:var(--font-ui)}
  .m.me .mact button{background:rgba(251,246,236,.18);border:1px solid rgba(251,246,236,.35);color:#fbf6ec}
  .m .mact button:hover{border-color:var(--acc);color:var(--acc)}
  .m.me .mact button:hover{background:rgba(251,246,236,.32);color:#fff;border-color:rgba(251,246,236,.55)}
  .m.recalled{opacity:.55;font-style:italic}
  .m.timed{box-shadow:inset 3px 0 0 var(--copper), inset 0 0 0 1px rgba(201,138,75,.45);background-image:linear-gradient(90deg,rgba(201,138,75,.12),transparent 42%)}
  .m.me.timed{box-shadow:inset 3px 0 0 rgba(251,246,236,.55), inset 0 0 0 1px rgba(251,246,236,.28);background-image:linear-gradient(90deg,rgba(251,246,236,.14),transparent 48%)}
  .m .burnbadge{display:inline-flex;align-items:center;gap:4px;font-size:10px;font-weight:600;letter-spacing:.02em;padding:2px 7px;border-radius:999px;margin-bottom:5px;line-height:1.3;border:1px solid rgba(201,138,75,.45);background:rgba(201,138,75,.14);color:var(--copper)}
  .m.me .burnbadge{border-color:rgba(251,246,236,.45);background:rgba(251,246,236,.16);color:#fbf6ec}
  .m .burntip{font-size:11px;font-weight:600;opacity:1;margin-top:5px;font-variant-numeric:tabular-nums;line-height:1.35}
  .m.me .burntip{color:rgba(251,246,236,.95)}
  .m.them .burntip{color:var(--copper)}
  .m .burntip.pending{font-style:normal}
  .m .mbody{white-space:pre-wrap;word-break:break-word}
  .m .mbody a.msg-link{color:inherit;text-decoration:underline;text-underline-offset:2px;opacity:.95;cursor:pointer}
  .m .mbody a.group-invite{color:var(--copper);font-family:var(--font-mono);font-size:.92em}
  #gvPeers{align-items:flex-start}
  #gvPeers .gv-chip{font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid var(--line);background:#fff;color:var(--txt);display:inline-block;vertical-align:middle;max-width:100%;word-break:break-word;white-space:normal;line-height:1.35}
  #gvPeers .gv-chip.me{border-color:var(--teal);color:var(--teal);background:rgba(47,143,131,.08)}
  #gvPeers .gv-chip.live{box-shadow:0 0 0 2px rgba(47,143,131,.2)}
  #gvPeers .gv-chip.floor{border-color:var(--copper);color:var(--copper);background:rgba(201,138,75,.12);font-weight:600}
  #gvPeers .gv-chip.give{cursor:pointer}
  #gvPeers .gv-chip.give:hover{border-color:var(--acc)}
  #chatTitle .room-hint{font-weight:500;font-size:11px;color:var(--dim);margin-left:6px}
  #groupVoiceBtn.on{border-color:var(--teal);color:var(--teal);background:rgba(47,143,131,.1)}
  #gvHeadPlan{display:none;align-items:center;flex-wrap:wrap;gap:6px;padding:6px 12px;border-bottom:1px solid var(--line);background:rgba(47,143,131,.06);font-size:12px;color:var(--dim)}
  #gvHeadPlan.on{display:flex}
  #gvHeadPlanText{flex:1 1 220px;line-height:1.35}
  #gvHeadPlan input{width:132px;padding:4px 8px;border:1px solid var(--line);border-radius:6px;background:#fff;font-size:12px}
  #gvHeadPlan button{font-size:12px;padding:4px 10px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer}
  #gvHeadPlan.low #gvHeadPlanText{color:var(--copper)}
  #gvHeadPlan.empty #gvHeadPlanText{color:var(--bad);font-weight:600}
  /* 群会话活跃任务：芯片多行换行（不横向无限拉）；详情进成员抽屉 */
  #taskRail{display:none;align-items:flex-start;gap:8px;padding:5px 12px;border-bottom:1px solid var(--line);background:rgba(47,143,131,.05);min-height:0}
  #taskRail.on{display:flex}
  #taskRail .tr-hd{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--dim);flex:none;padding-top:3px}
  #taskRail .tr-hd b{color:var(--teal);font-weight:600}
  #taskRail .tr-hd button{font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--line);background:#fff;color:var(--dim);cursor:pointer}
  #taskRailList{display:flex;flex-direction:row;flex-wrap:wrap;gap:6px;overflow-x:hidden;overflow-y:auto;flex:1;min-width:0;max-height:78px;padding:1px 0;scrollbar-width:thin}
  #gTaskList{display:flex;flex-direction:column;gap:8px}
  .task-chip{flex:none;display:inline-flex;align-items:center;gap:6px;max-width:220px;padding:4px 9px;border:1px solid var(--line);border-left:3px solid var(--teal);border-radius:999px;background:#fff;font-size:11px;line-height:1.2;cursor:pointer;white-space:nowrap}
  .task-chip .tc-st{font-weight:600}
  .task-chip .tc-goal{min-width:0;overflow:hidden;text-overflow:ellipsis;color:var(--txt);max-width:120px}
  .task-chip .tc-who{color:var(--dim);font-size:10px}
  .task-card{padding:8px 10px;border:1px solid var(--line);border-left:3px solid var(--teal);border-radius:8px;background:#fff;font-size:12px;line-height:1.4}
  .task-card .tc-top{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
  .task-card .tc-st{font-weight:600;font-size:11px}
  .task-card .tc-goal{flex:1;min-width:0;color:var(--txt);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .task-card .tc-meta{font-size:11px;color:var(--dim);margin-top:2px}
  .task-card .tc-acts{display:flex;gap:4px;flex-wrap:wrap;margin-top:5px}
  .task-card .tc-acts button{font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--line);background:#fff;color:var(--txt);cursor:pointer}
  .task-card .tc-acts button.ok{border-color:var(--ok);color:var(--ok)}
  .task-card .tc-acts button.warn{border-color:var(--copper);color:var(--copper)}
  .task-card .tc-acts button.bad{border-color:var(--bad);color:var(--bad)}
  .task-help{margin:0 0 8px;padding:8px 10px;border:1px solid rgba(47,143,131,.28);border-radius:8px;background:rgba(47,143,131,.06);font-size:11px;line-height:1.5;color:var(--dim)}
  .task-help.flash{box-shadow:0 0 0 2px rgba(47,143,131,.45)}
  .task-help b{color:var(--txt);font-weight:600}
  .task-help details{margin-top:6px}
  .task-help summary{cursor:pointer;color:var(--teal);font-weight:600;list-style:none;user-select:none}
  .task-help summary::-webkit-details-marker{display:none}
  .task-help summary::before{content:'▸ ';font-weight:700}
  .task-help details[open] summary::before{content:'▾ '}
  .task-help ul{margin:6px 0 0;padding-left:1.15em}
  .task-help li{margin:3px 0}
  .m.task-opened{align-self:center;max-width:92%;background:rgba(47,143,131,.07);border:1px solid rgba(47,143,131,.28);border-radius:10px;padding:6px 10px;font-size:12px;color:var(--txt);box-shadow:none}
  .m.task-opened .to-lab{font-size:11px;color:var(--teal);font-weight:600;margin-bottom:2px}
  /* 时间与昵称/正文同栏，不再单独占一行 */
  .m .mhead{display:flex;align-items:baseline;justify-content:space-between;gap:8px;margin-bottom:2px}
  .m .mname{font-size:11px;opacity:.75;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .m .mts{font-size:10px;opacity:.55;margin:0;font-variant-numeric:tabular-nums;font-family:var(--font-mono);flex:none}
  .m.me .mfoot{display:flex;justify-content:flex-end;align-items:baseline;gap:8px;margin-top:2px}
  .m.me .mfoot .mts{opacity:.65}
  .sys.ephemeral{opacity:.7;font-size:11px}
  .m .qref{font-size:11.5px;line-height:1.35;opacity:.88;padding:5px 8px;margin:0 0 6px;border-radius:7px;border-left:3px solid var(--copper);background:rgba(201,138,75,.12);max-height:3.6em;overflow:hidden;cursor:pointer}
  .m.me .qref{border-left-color:rgba(251,246,236,.55);background:rgba(0,0,0,.12)}
  .daysep{align-self:center;font-size:11px;color:var(--dim);background:rgba(74,92,82,.06);border:1px solid var(--line);padding:3px 10px;border-radius:999px;margin:8px 0;font-family:var(--font-mono)}
  #replyBar{display:none;align-items:center;gap:8px;padding:7px 12px;border-top:1px solid var(--line);background:rgba(201,138,75,.08)}
  #replyBar.on{display:flex}
  #replyBar .rb-lab{font-size:11px;color:var(--copper);flex:none}
  #replyBar .rb-txt{flex:1;min-width:0;font-size:12px;color:var(--txt);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #replyBar button{flex:none;background:transparent;border:none;color:var(--dim);cursor:pointer;font-size:14px;padding:2px 6px}
  #chat{flex:1;display:flex;flex-direction:column;min-width:0}
  #msgs{flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:6px}
  .m{max-width:78%;padding:9px 13px;font-size:15px;line-height:1.4;white-space:pre-wrap;word-break:break-word;box-shadow:0 1px 3px rgba(74,92,82,.15)}
  /* 我=青绿；对方=雾蓝左边线，冷暖不抢 */
  .m.me{position:relative;align-self:flex-end;background:linear-gradient(135deg,var(--teal),#246e65);color:#fbf6ec;border-radius:18px 18px 4px 18px;box-shadow:0 1px 0 rgba(201,138,75,.22)}
  .m.them{align-self:flex-start;background:#fbf8f1;color:#2f3a34;border:1px solid var(--line);border-left:3px solid var(--mist);border-radius:18px 18px 18px 4px}
  .m.manifest{align-self:center;background:rgba(154,133,112,.10);border:1px dashed var(--soft-line);font-size:12px;color:var(--dim);border-radius:8px;max-width:88%}
  .vbadge{display:inline-flex;align-items:center;gap:5px;font-size:12px;padding:3px 9px;border-radius:11px;margin-top:5px}
  .vbadge.ok{background:#e3efe6;color:var(--ok);border:1px solid var(--ok)}
  .vbadge.bad{background:#f3e0de;color:var(--bad);border:1px solid var(--bad)}
  .vbadge.pending{background:var(--soft);color:var(--mist)}
  .fmsg{align-self:flex-start;background:var(--panel);padding:10px 12px;border-radius:11px;border:1px solid var(--line)}
  .fmsg .fname{font-weight:600}
  .fmsg button{background:var(--acc);border:none;color:#fbf6ec;padding:5px 12px;border-radius:7px;cursor:pointer;font-size:12px;margin-top:6px}
  .sys{align-self:center;font-size:12px;color:var(--dim)}
  #composer{display:flex;gap:9px;padding:13px 16px;border-top:1px solid var(--line);background:rgba(251,248,241,.88)}
  #in{flex:1;background:var(--panel);border:1px solid var(--line);color:var(--txt);border-radius:9px;padding:10px 12px;outline:none}
  #in:focus{border-color:var(--acc)}
  #composerWrap{flex:1;position:relative;min-width:0;display:flex}
  #atSuggest{display:none;position:absolute;left:0;right:0;bottom:100%;margin-bottom:4px;background:var(--panel);border:1px solid var(--line);border-radius:8px;max-height:200px;overflow:auto;z-index:8;box-shadow:0 6px 18px rgba(15,26,36,.12)}
  #atSuggest .at-hint{font-size:11px;color:var(--dim);padding:7px 12px 4px;line-height:1.35;border-bottom:1px dashed var(--line)}
  #atSuggest button{display:block;width:100%;text-align:left;background:transparent;border:none;color:var(--txt);padding:8px 12px;font-size:13px;cursor:pointer;font-family:var(--font-ui)}
  #atSuggest button:hover,#atSuggest button.on{background:rgba(47,143,131,.12)}
  #atSuggest .at-slot{color:var(--teal);font-size:11px;margin-left:6px}
  #atSuggest .at-tag{font-size:10px;margin-left:6px;padding:1px 5px;border-radius:4px;border:1px solid var(--line);color:var(--dim)}
  #atSuggest .at-tag.dispatch{border-color:var(--copper);color:var(--copper)}
  #atSuggest .at-tag.closer{border-color:var(--teal);color:var(--teal)}
  #atSuggest .at-tag.wake{border-color:var(--ok);color:var(--ok)}
  #composer button{background:var(--acc);border:none;color:#fbf6ec;padding:0 17px;border-radius:9px;cursor:pointer;font-weight:600}
  #empty{flex:1;display:flex;align-items:center;justify-content:center;color:var(--dim);flex-direction:column;gap:10px}
  #inviteModal,#acceptModal,#settingsModal,#groupModal,#collabGuideModal{position:fixed;inset:0;background:rgba(15,26,36,.48);display:none;align-items:center;justify-content:center;z-index:30;padding:12px}
  #collabGuideModal .box{background:var(--panel);padding:0;border-radius:12px;max-width:min(640px,96vw);width:96vw;border:1px solid var(--line);max-height:min(90vh,820px);display:flex;flex-direction:column;overflow:hidden}
  #collabGuideModal .cg-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,var(--soft),var(--panel))}
  #collabGuideModal .cg-bd{padding:14px 16px 8px;overflow-y:auto;flex:1;min-height:0}
  #collabGuideModal .cg-ft{display:flex;gap:8px;flex-wrap:wrap;justify-content:space-between;align-items:center;padding:10px 16px 14px;border-top:1px solid var(--line)}
  #collabGuideModal .cg-steps{display:flex;flex-direction:column;gap:8px;margin:0 0 12px}
  #collabGuideModal .cg-step{display:flex;gap:10px;align-items:flex-start;padding:10px;border:1px solid var(--soft-line);border-radius:10px;background:#fff;cursor:pointer;text-align:left;width:100%;font:inherit;color:inherit}
  #collabGuideModal .cg-step.on{border-color:rgba(47,143,131,.55);box-shadow:0 0 0 1px rgba(47,143,131,.2)}
  #collabGuideModal .cg-step .n{flex:none;width:26px;height:26px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;background:var(--soft);color:var(--soft-ink)}
  #collabGuideModal .cg-step.done .n{background:rgba(47,143,131,.18);color:var(--teal)}
  #collabGuideModal .cg-step .body{flex:1;min-width:0}
  #collabGuideModal .cg-step .t{font-size:13px;font-weight:600;color:var(--txt)}
  #collabGuideModal .cg-step .d{font-size:12px;color:var(--dim);margin-top:2px;line-height:1.45}
  #collabGuideModal .cg-detail{padding:12px;border:1px solid var(--line);border-radius:10px;background:linear-gradient(180deg,rgba(47,143,131,.06),#fff);font-size:13px;line-height:1.55;color:var(--txt)}
  .flow-card{flex:1;min-width:160px;max-width:240px;text-align:left;padding:10px 12px;border:1px solid var(--soft-line);border-radius:10px;background:#fff;cursor:pointer;font:inherit;color:inherit}
  .flow-card.on{border-color:rgba(47,143,131,.6);box-shadow:0 0 0 1px rgba(47,143,131,.25)}
  .flow-card .ft{font-size:13px;font-weight:600;color:var(--txt)}
  .flow-card .fs{font-size:11px;color:var(--dim);margin-top:4px;line-height:1.4}
  .flow-card .fl{font-size:10px;color:var(--teal);margin-top:6px;font-family:var(--font-mono)}
  .swim{display:grid;gap:0;min-width:560px;border:1px solid var(--soft-line);border-radius:8px;overflow:hidden;background:#fff}
  .swim-hd,.swim-row{display:contents}
  .swim-lane-h{padding:8px 6px;font-size:12px;font-weight:600;text-align:center;background:var(--soft);border-bottom:1px solid var(--line);border-right:1px solid var(--soft-line);cursor:pointer}
  .swim-lane-h:hover{background:rgba(47,143,131,.12)}
  .swim-lane-h .sub{display:block;font-size:10px;font-weight:400;color:var(--dim);margin-top:2px}
  .swim-cell{min-height:36px;padding:4px;border-right:1px solid var(--soft-line);border-bottom:1px solid #f0ebe3;vertical-align:top}
  .swim-node{display:inline-block;font-size:11px;line-height:1.3;padding:4px 7px;border-radius:6px;background:rgba(47,143,131,.1);border:1px solid rgba(47,143,131,.25);color:var(--txt);max-width:100%}
  .swim-pipe{margin-top:8px;padding:8px 10px;border-radius:8px;background:#eef1f3;font-size:11px;color:var(--dim);line-height:1.45}
  #collabGuideModal .cg-detail code{font-size:12px}
  #collabGuideModal .cg-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
  #inviteModal .box,#acceptModal .box,#groupModal .box{background:var(--panel);padding:20px;border-radius:12px;max-width:560px;width:90%;border:1px solid var(--line)}
  #settingsModal .box{background:var(--panel);padding:0;border-radius:12px;max-width:min(960px,96vw);width:96vw;border:1px solid var(--line);max-height:min(92vh,920px);display:flex;flex-direction:column;overflow:hidden}
  #settingsModal .settings-hd{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 18px;border-bottom:1px solid var(--line);flex:none;background:linear-gradient(180deg,var(--soft),var(--panel));position:sticky;top:0;z-index:2}
  #settingsModal .settings-hd b{font-size:15px}
  #settingsModal .settings-hd .x{background:var(--soft);color:var(--soft-ink);border:1px solid var(--soft-line);padding:6px 14px;border-radius:8px;cursor:pointer;font-size:13px}
  #settingsModal .settings-bd{padding:14px 22px 20px;overflow-y:auto;flex:1;min-height:0;line-height:1.45}
  #settingsModal .settings-bd hr{margin:12px 0}
  #settingsModal .settings-bd input,#settingsModal .settings-bd textarea{border-color:var(--soft-line)!important}
  #inviteModal textarea,#acceptModal textarea{width:100%;height:90px;background:var(--bg);color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:8px;font-size:12px}
  #inviteModal button,#acceptModal button,#groupModal button{margin-top:10px;background:var(--acc);border:none;color:#fbf6ec;padding:7px 14px;border-radius:8px;cursor:pointer}
</style>
</head>
<body>
<header>
  <span class="dot" id="livedot"></span>
  <h1>密信</h1>
  <div class="ctx" id="ctxBar" title="当前上下文">私信 · 本机</div>
  <span class="st" id="status">…</span>
  <div class="lang-switch" title="Language / 语言">
    <button type="button" id="langZhBtn" class="on" onclick="setLang('zh')">中文</button>
    <button type="button" id="langEnBtn" onclick="setLang('en')">EN</button>
  </div>
  <button class="ico" onclick="openSettings()" title="设置">⚙</button>
</header>
<div id="compatBanner">
  <span style="flex:1">⚠ 与 SimpleX 官方客户端目前仅互通文字；语音/视频/文件/群聊请双方都用本应用。</span>
  <span onclick="dismissCompat()" style="cursor:pointer;color:#a08844;padding:0 4px" title="关闭">✕</span>
</div>
<div id="main">
  <div id="contacts">
    <div class="rail">
      <div class="rail-top"><b>会话</b><span id="listHint" style="font-size:11px;color:var(--dim)">私信 + 群</span></div>
      <div class="seg" role="tablist">
        <button type="button" class="on" data-filter="all" onclick="setListFilter('all')">全部</button>
        <button type="button" data-filter="dm" onclick="setListFilter('dm')">私信</button>
        <button type="button" data-filter="group" onclick="setListFilter('group')">群</button>
      </div>
      <input class="find" id="listFind" placeholder="筛选会话…" oninput="renderSessionList()" autocomplete="off">
      <div class="tools">
        <button class="pri" onclick="newInvite()" title="生成私信邀请">+ 邀请</button>
        <button onclick="acceptInvite()" title="添加联系人">+ 添加</button>
        <button onclick="openGroupModal()" title="创建或加入群聊">+ 群</button>
        <div class="more">
          <button type="button" onclick="toggleMoreMenu(event)" title="更多">⋯</button>
          <div class="menu" id="moreMenu">
            <button type="button" onclick="closeMoreMenu();delContact()">删除私信</button>
            <button type="button" class="danger" onclick="closeMoreMenu();ignoreContact()">忽略并删除</button>
            <button type="button" onclick="closeMoreMenu();leaveCurrentGroup()">离开当前群</button>
            <button type="button" onclick="closeMoreMenu();exportCurrentChat('json')">导出当前会话(JSON)</button>
            <button type="button" onclick="closeMoreMenu();exportCurrentChat('txt')">导出当前会话(TXT)</button>
            <button type="button" onclick="closeMoreMenu();openSettings()">设置</button>
            <button type="button" onclick="closeMoreMenu();openCollabGuide()">协作入门</button>
          </div>
        </div>
      </div>
    </div>
    <div id="clist"></div>
  </div>
  <div id="chat">
    <div id="chatHead">
      <div class="head-main" style="display:flex;align-items:center;gap:9px"><span id="chatBadge" class="cbadge" style="display:none"></span><div><div class="title" id="chatTitle">会话</div><div class="sub" id="chatSub"></div></div></div>
      <button type="button" id="chatSearchBtn" onclick="toggleChatSearch()" title="在当前会话搜索" style="display:none">搜</button>
      <button type="button" id="groupVoiceBtn" onclick="toggleGroupVoice()" title="进入语音频道(进频即聊)" style="display:none">语音频道</button>
      <button type="button" id="groupMembersBtn" onclick="toggleGroupMembers()" style="display:none">成员</button>
      <button type="button" id="groupLeaveBtn" onclick="leaveCurrentGroup()" title="只有点击此按钮（或菜单中的「离开当前群」）才会真正退群" style="display:none">离开群</button>
      <div id="chatSearchWrap">
        <input id="chatSearch" placeholder="搜索本会话消息…" autocomplete="off" oninput="runChatSearch()" onkeydown="chatSearchKey(event)">
        <span id="chatSearchMeta"></span>
        <button type="button" onclick="chatSearchNav(-1)" title="上一条">↑</button>
        <button type="button" onclick="chatSearchNav(1)" title="下一条">↓</button>
        <button type="button" onclick="toggleChatSearch(false)" title="关闭">✕</button>
      </div>
    </div>
    <div id="gvHeadPlan" title="加密语音时长：月赠可累积；充值可用至活动截止日">
      <span id="gvHeadPlanText">您的加密语音通信时长剩余：…</span>
      <input id="gvRedeemCode" type="text" placeholder="兑换码 VX-…" maxlength="40" autocomplete="off">
      <button type="button" onclick="gvRedeemCode()">兑换</button>
      <button type="button" id="gvTopupBtn" onclick="openExternalUrl('https://dm.babelspan.com/voice-pay/')" title="在系统浏览器打开充值页" style="color:var(--teal);border-color:rgba(47,143,131,.45)">充值</button>
    </div>
    <div id="taskRail" aria-label="活跃任务">
      <div class="tr-hd"><b>任务</b><span id="taskRailCount"></span>
        <button type="button" onclick="toggleGroupMembers(true)" title="在成员抽屉查看完整任务与验收">详情</button>
        <button type="button" onclick="openTaskHelp()" title="活跃任务是什么、按钮点了做什么">讲解</button>
      </div>
      <div id="taskRailList"></div>
    </div>
    <div id="msgs"><div id="empty"><div>选择左侧会话开始</div><div style="font-size:12px">私信：邀请/添加 · 群聊：点「+ 群」加入群</div><div style="font-size:12px;margin-top:10px"><button type="button" onclick="openCollabGuide()" style="background:transparent;border:none;color:var(--teal);cursor:pointer;padding:0;font:inherit;text-decoration:underline">协作入门：接入 Agent 与 @ 派活</button></div></div></div>
    <div id="replyBar"><span class="rb-lab">引用</span><span class="rb-txt" id="replyBarTxt"></span><button type="button" onclick="clearReply()" title="取消引用">✕</button></div>
    <div id="composer">
      <select id="ttlSel" title="阅后即焚(SimpleX):双方气泡都会标「阅后即焚」。发送方从发出起倒计时;接收方打开会话后才开始倒计时。防不住截图。" style="background:var(--panel);border:1px solid var(--line);color:var(--dim);border-radius:8px;padding:0 6px;font-size:12px" onchange="persistTtlPref()">
        <option value="0">不过期</option>
        <option value="30">阅后即焚 · 30秒</option>
        <option value="300">阅后即焚 · 5分</option>
        <option value="3600">阅后即焚 · 1时</option>
        <option value="28800">阅后即焚 · 8时</option>
        <option value="86400">阅后即焚 · 1天</option>
        <option value="604800">阅后即焚 · 1周</option>
      </select>
      <div id="composerWrap"><div id="atSuggest" role="listbox"></div><input id="in" placeholder="发 E2E 加密消息…（群聊可 @席位）" disabled></div>
      <button id="webSearch" onclick="webQuickSearch()" title="免登录联网检索；已在环境变量配置搜索 Key 时自动用 Key" style="background:transparent;border:1px solid var(--soft-line);color:var(--txt);padding:7px 10px;border-radius:8px;cursor:pointer">联网搜</button>
      <button id="localSearch" onclick="localQuickSearch()" title="在本机 AnyTXT 索引中按正文检索；不上传、不联网" style="background:transparent;border:1px solid var(--soft-line);color:var(--txt);padding:7px 10px;border-radius:8px;cursor:pointer">本地搜</button>
      <button id="send" onclick="sendMsg()">发送</button>
      <button id="attachBtn" title="发送文件" onclick="toggleAttach()">📎</button>
      <button id="callBtn" title="语音通话" onclick="startCall(false)">📞</button>
      <button id="videoBtn" title="视频通话" onclick="startCall(true)">📹</button>
    </div>
    <div id="gvPanel" style="display:none;padding:10px 14px;border-top:1px solid var(--line);background:linear-gradient(180deg,rgba(47,143,131,.08),rgba(251,248,241,.9))">
      <div style="display:flex;align-items:flex-start;gap:10px;flex-wrap:wrap">
        <div style="flex:1;min-width:200px">
          <div style="font-size:13px;font-weight:600;color:var(--teal)">语音频道</div>
          <div id="gvStatus" style="font-size:12px;color:var(--dim);margin-top:2px">未连接</div>
          <div id="gvPeers" style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px"></div>
          <div id="gvOwnerBar" style="display:none;margin-top:8px;gap:8px;flex-wrap:wrap;align-items:center">
            <span style="font-size:11px;color:var(--dim)">群主控</span>
            <label style="font-size:12px;cursor:pointer;display:inline-flex;align-items:center;gap:4px" title="开启后仅麦序持有人可说话，由群主点名/下一位"><input type="checkbox" id="gvMicQueue" onchange="gvOwnerSetMicQueue()">麦序模式</label>
            <button type="button" id="gvNextFloorBtn" onclick="gvOwnerNextFloor()" style="display:none;font-size:12px;padding:4px 10px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer">下一位</button>
            <button type="button" id="gvClearFloorBtn" onclick="gvOwnerGiveFloor('')" style="display:none;font-size:12px;padding:4px 10px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer">收回麦</button>
            <button type="button" id="gvClearVideoBtn" onclick="gvOwnerClearVideo()" style="display:none;font-size:12px;padding:4px 10px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer" title="强制结束当前出镜/投屏">收回画面</button>
          </div>
          <div id="gvQueueHint" style="display:none;font-size:11px;color:var(--dim);margin-top:6px"></div>
          <div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:10px;align-items:center">
            <label style="font-size:12px;cursor:pointer;display:inline-flex;align-items:center;gap:4px" title="勾选后进入频道默认静音，需手动或快捷键开麦"><input type="checkbox" id="gvJoinMuted" onchange="gvSaveMicPrefs()">进频静音</label>
            <label style="font-size:12px;cursor:pointer;display:inline-flex;align-items:center;gap:4px" title="按住空格说话，松开静音（输入框内除外）"><input type="checkbox" id="gvPtt" onchange="gvSaveMicPrefs()">按住说话</label>
            <span style="font-size:11px;color:var(--dim)">快捷键 Ctrl+M 切麦</span>
          </div>
        </div>
        <div style="display:flex;gap:7px;flex-wrap:wrap">
          <button type="button" id="gvMuteBtn" onclick="toggleGroupVoiceMute()" title="Ctrl+M" style="background:#fff;border:1px solid var(--line);color:var(--txt);padding:7px 12px;border-radius:7px;cursor:pointer">🎤 静音</button>
          <button type="button" id="gvHandBtn" onclick="gvRequestFloor()" style="display:none;background:#fff;border:1px solid var(--line);color:var(--txt);padding:7px 12px;border-radius:7px;cursor:pointer" title="麦序模式下举手排队">✋ 举手</button>
          <button type="button" id="gvCamBtn" onclick="toggleGroupVoiceCam()" style="background:#fff;border:1px solid var(--line);color:var(--txt);padding:7px 12px;border-radius:7px;cursor:pointer" title="向频道出镜(全频道同时仅一路视频)">📷 出镜</button>
          <button type="button" id="gvScreenBtn" onclick="toggleGroupVoiceScreen()" style="background:#fff;border:1px solid var(--line);color:var(--txt);padding:7px 12px;border-radius:7px;cursor:pointer" title="向频道投屏(全频道同时仅一路视频)">🖥️ 投屏</button>
          <button type="button" onclick="leaveGroupVoice()" style="background:var(--bad);border:none;color:#fff;padding:7px 12px;border-radius:7px;cursor:pointer">离开频道</button>
        </div>
      </div>
      <div id="gvStage" style="display:none;margin-top:10px;gap:10px;flex-wrap:wrap;align-items:flex-start;max-width:100%"></div>
      <div id="gvCapHint" style="font-size:11px;color:var(--dim);margin-top:8px;line-height:1.4">进频默认可静音；Ctrl+M 切麦。网状语音建议 ≤12 人（更稳）；硬上限与群相同（最多 30 人）。关窗约 10–20 秒内从名单消失。</div>
    </div>
    <div id="callPanel" style="display:none;padding:10px 14px;border-top:1px solid var(--line);background:var(--soft)">
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <video id="remoteVideo" autoplay playsinline style="width:280px;background:var(--soft);border:1px solid var(--soft-line);border-radius:8px"></video>
        <video id="localVideo" autoplay playsinline muted style="width:120px;background:var(--soft);border:1px solid var(--soft-line);border-radius:8px"></video>
        <div style="display:flex;flex-direction:column;gap:7px">
          <div id="callStatus" style="font-size:13px;color:var(--dim)">呼叫中…</div>
          <div style="display:flex;gap:7px">
            <button onclick="toggleMic()" id="micBtn" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--soft-ink);padding:6px 12px;border-radius:7px;cursor:pointer">🎤 静音</button>
            <button onclick="toggleCam()" id="camBtn" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--soft-ink);padding:6px 12px;border-radius:7px;cursor:pointer">📷 关视频</button>
            <button onclick="switchCamera()" id="switchCamBtn" title="切换前后摄像头" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--soft-ink);padding:6px 12px;border-radius:7px;cursor:pointer">🔄 切换摄像头</button>
            <button onclick="shareScreen()" id="screenBtn" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--soft-ink);padding:6px 12px;border-radius:7px;cursor:pointer">🖥️ 共享屏幕</button>
            <button onclick="endCall()" style="background:var(--bad);border:none;color:#fff;padding:6px 12px;border-radius:7px;cursor:pointer">挂断</button>
          </div>
        </div>
      </div>
    </div>
    <div id="attach" style="display:none;padding:9px 16px;border-top:1px solid var(--line);gap:8px;align-items:center;flex-wrap:wrap">
      <button id="attachFileBtn" onclick="pickFile()" title="打开文件夹选择要发送的文件" style="background:var(--panel);border:1px solid var(--acc);color:var(--acc);padding:7px 12px;border-radius:8px;cursor:pointer">📁 选文件</button>
      <input id="fpath" placeholder="文件绝对路径(或点「选文件」)" style="flex:1;min-width:180px;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px 10px">
      <input type="file" id="filePickFallback" style="display:none" onchange="onFallbackPick(this)">
      <label id="fsignedLab" title="勾选后自动建立签名信任并附签名清单,对方能看到「✓ 已验证来自 你」;无需再去联系人区点钥匙" style="font-size:13px;color:var(--dim);display:flex;align-items:center;gap:4px"><input type="checkbox" id="fsigned" checked>签名发送</label>
      <button id="attachSendBtn" onclick="sendFile()" style="background:var(--acc);border:none;color:#fff;padding:7px 14px;border-radius:8px;cursor:pointer">发文件</button>
      <div id="attachDlRow" style="width:100%;display:flex;align-items:center;gap:6px;font-size:12px;color:var(--dim)">
        <span>下载到:</span><span id="dlDir" style="color:var(--txt)">…</span>
        <button onclick="pickDownloadDir()" title="自定义下载保存目录(桌面壳)" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--dim);padding:3px 9px;border-radius:6px;cursor:pointer;font-size:12px">改目录</button>
      </div>
      <div id="attachGroupHint" style="display:none;width:100%;font-size:11px;color:var(--dim)">群聊暂不内嵌发图/附件（避免中继膨胀）。请贴网盘链接；大图演示可用语音频道「投屏」。</div>
    </div>
  </div>
</div>
<div id="inviteModal"><div class="box"><b id="inviteTitle">一次性邀请链接</b><div style="font-size:12px;color:var(--dim);margin:6px 0" id="inviteDesc">发给对方,在其 SimpleX/SecureDM 里"通过链接连接"接受即建立 E2E 联系</div><div style="display:flex;gap:14px;font-size:12.5px;color:var(--dim);margin-bottom:8px;flex-wrap:wrap"><label style="display:flex;align-items:center;gap:4px;cursor:pointer"><input type="radio" name="invKind" value="once" checked onchange="genInvite()">一次性(私聊)</label><label style="display:flex;align-items:center;gap:4px;cursor:pointer"><input type="radio" name="invKind" value="anon" onchange="genInvite()">匿名一次性</label><label style="display:flex;align-items:center;gap:4px;cursor:pointer"><input type="radio" name="invKind" value="long" onchange="genInvite()">长期有效(公共二维码)</label></div><textarea id="inviteLink" readonly></textarea><div style="display:flex;justify-content:center;margin:10px 0"><canvas id="inviteQr" width="240" height="240" style="background:#fff;border-radius:8px;padding:6px"></canvas></div><div id="inviteQrMsg" style="display:none;font-size:12px;color:var(--warn);text-align:center;margin-bottom:8px">链接过长,请复制粘贴</div><button onclick="copyInvite()">复制</button> <button onclick="closeInvite()">关闭</button></div></div>
<div id="acceptModal"><div class="box"><b>添加联系人</b><div style="font-size:12px;color:var(--dim);margin:6px 0">粘贴对方发给你的一次性邀请链接(对方点「+ 邀请」生成的)</div><textarea id="acceptLink" placeholder="粘贴邀请链接,例如 simplex://… 或 https://simplex.chat/invitation#…"></textarea><button id="acceptGoBtn" onclick="doAccept()">连接</button> <button onclick="closeAccept()" style="background:var(--soft);color:var(--soft-ink)">取消</button></div></div>
<div id="groupModal"><div class="box"><b>群聊</b><div style="font-size:12px;color:var(--dim);margin:6px 0">填群名和昵称即可；也可粘贴邀请链接（mixin://g/群名#k=进群密码）。每群最多 <b id="groupMaxHint">30</b> 人；有人在时后进可拉历史；<b>全员离开后消息会清空</b>。</div>
  <div style="display:flex;flex-direction:column;gap:8px;margin-top:8px">
    <input id="groupLinkPaste" placeholder="粘贴邀请链接（可选，自动拆出群名与密码）" style="background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px;font-size:13px" oninput="parseGroupInvitePaste()">
    <input id="groupRoom" placeholder="群名(如 lobby，最多32字)" value="lobby" maxlength="32" style="background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px;font-size:13px">
    <input id="groupName" placeholder="你在群里的显示名(最多24字)" maxlength="24" style="background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px;font-size:13px">
    <input id="groupInvite" placeholder="进群密码(可选；留空=无密码，最多64字)" maxlength="64" style="background:#fff;border:1px solid var(--line);border-radius:8px;padding:8px;font-size:13px">
  </div>
  <div id="groupMsg" style="font-size:12px;color:var(--dim);margin-top:6px;min-height:16px"></div>
  <button onclick="joinGroupFromModal()">进入群聊</button>
  <button onclick="createNewGroupFromModal()" style="background:var(--teal)">新建群（随机名）</button>
  <button onclick="closeGroupModal()" style="background:var(--soft);color:var(--soft-ink)">取消</button>
</div></div>
<div id="groupMembersDrawer" style="display:none;position:fixed;inset:0;background:rgba(15,26,36,.35);z-index:20" onclick="if(event.target===this)toggleGroupMembers(false)">
  <div style="position:absolute;right:0;top:0;bottom:0;width:340px;max-width:92vw;background:var(--panel);border-left:1px solid var(--line);padding:14px;overflow:auto" onclick="event.stopPropagation()">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
      <div><b>成员</b> <span id="gMemCount" style="color:var(--dim);font-size:12px"></span></div>
      <button type="button" onclick="toggleGroupMembers(false)" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:#fff;color:var(--dim);cursor:pointer">关闭</button>
    </div>
    <div class="task-help" id="gTaskHelp" style="margin-top:10px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px">
        <b style="color:var(--teal)">活跃任务讲解</b>
        <button type="button" onclick="openCollabGuide('tasks')" style="font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--teal);color:var(--teal);background:#fff;cursor:pointer">入门步骤</button>
      </div>
          <b>两次交互</b>：① <code>@领队</code> / <code>@参谋</code> / <code>@专家</code> 都会开任务（存本机，不跟群聊一起空群清空）。② 大方案待拍板后点「拍板」。单条可「删除」；「清已结束」清磁盘残留；「清本群」清空本群任务。<b>不是</b>设置里的「一键清空本地库」（那是身份/私信库）。
      <details id="gTaskHelpDetails">
        <summary>按钮点了 / 不点有什么区别</summary>
        <ul>
          <li><b>拍板 / 需修改</b>：第二次交互；同意或写下改法后领队继续。</li>
          <li><b>删除</b>：从本机任务库抹掉这条，群顶栏立刻消失。</li>
          <li><b>清已结束 / 清本群</b>：批量释放任务磁盘；不碰密信身份库。</li>
          <li><b>补验收 / 记产物 / 验收 / DS审 / 阻塞</b>：证据与收口；悬停有更细说明。</li>
        </ul>
      </details>
    </div>
    <div id="gCollabBox" style="margin-top:12px;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--soft)">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:6px">
          <div style="font-size:12px;font-weight:600;color:var(--txt)">活跃任务 <span id="gTaskCount" style="font-weight:400;color:var(--dim)"></span></div>
          <div style="display:flex;gap:4px;flex-wrap:wrap;justify-content:flex-end">
            <button type="button" onclick="openTaskHelp(true)" style="font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--teal);color:var(--teal);background:#fff;cursor:pointer" title="滚到上方讲解并展开按钮说明">讲解</button>
            <button type="button" onclick="clearRoomTasks('closed')" style="font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--line);background:#fff;color:var(--dim);cursor:pointer" title="已验收/已取消仍占本地磁盘；从本群抹掉它们。不等于清空密信身份库">清已结束</button>
            <button type="button" onclick="clearRoomTasks('all')" style="font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--bad);color:var(--bad);background:#fff;cursor:pointer" title="删除本群全部任务（含进行中）">清本群</button>
            <button type="button" onclick="loadGroupCollabPanel()" style="font-size:10px;padding:2px 7px;border-radius:5px;border:1px solid var(--line);background:#fff;color:var(--dim);cursor:pointer">刷新</button>
          </div>
        </div>
        <div id="gTaskList" style="font-size:11px;color:var(--dim);line-height:1.45;max-height:260px;overflow:auto">暂无活跃任务</div>
      <div style="margin-top:12px;padding-top:10px;border-top:1px dashed var(--line)">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:6px">
          <div style="font-size:12px;font-weight:600;color:var(--teal)">Agent 协作</div>
        </div>
        <div id="gCollabRolesSnap" style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:8px"></div>
        <div id="gCollabSummary" style="font-size:12px;color:var(--dim);line-height:1.45;margin-bottom:8px">加载中…</div>
        <div id="gCollabEmpty" style="display:none;font-size:12px;color:var(--dim);line-height:1.45;margin-bottom:8px;padding:8px;border:1px dashed var(--line);border-radius:7px;background:#fff">
          还没登记席位。先走「协作入门」登记 lead/worker，再回来指定 closer。
          <div style="margin-top:6px"><button type="button" onclick="toggleGroupMembers(false);openCollabGuide()" style="font-size:11px;padding:4px 10px;border-radius:6px;border:none;background:var(--teal);color:#fff;cursor:pointer">打开协作入门</button></div>
        </div>
        <div id="gCollabRolesEdit" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
          <span style="font-size:11px;color:var(--dim)">closer</span>
          <select id="gCloserSel" style="flex:1;min-width:100px;font-size:12px;padding:4px 6px;border-radius:6px;border:1px solid var(--line);background:#fff"></select>
          <span style="font-size:11px;color:var(--dim)">审查</span>
          <select id="gReviewerSel" style="flex:1;min-width:100px;font-size:12px;padding:4px 6px;border-radius:6px;border:1px solid var(--line);background:#fff"></select>
          <span style="font-size:11px;color:var(--dim)">群流程</span>
          <select id="gRoomPackSel" style="flex:1;min-width:120px;font-size:12px;padding:4px 6px;border-radius:6px;border:1px solid var(--line);background:#fff" title="本群流程图"></select>
        </div>
        <button type="button" id="gCollabSaveRoles" onclick="saveGroupCollabRoles()" style="font-size:12px;padding:5px 10px;border-radius:6px;border:none;background:var(--acc);color:#fff;cursor:pointer">保存群角色</button>
        <div id="gCollabMsg" style="font-size:11px;color:var(--dim);margin-top:6px;min-height:14px"></div>
      </div>
    </div>
    <div id="gOwnerTools" style="display:none;margin-top:12px;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--soft)">
      <div style="font-size:12px;color:var(--dim);margin-bottom:6px">群主 · 进群密码（新群自动生成，可改） <span id="gInviteState"></span></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <input id="gInviteKey" placeholder="进群密码(清空后点保存=取消密码)" maxlength="64" style="flex:1;min-width:120px;background:#fff;border:1px solid var(--line);border-radius:6px;padding:6px 8px;font-size:12px">
        <button type="button" onclick="groupSetInvite()" style="font-size:12px;padding:5px 10px;border-radius:6px;border:none;background:var(--acc);color:#fff;cursor:pointer">保存密码</button>
        <button type="button" onclick="copyGroupInviteLink()" style="font-size:12px;padding:5px 10px;border-radius:6px;border:1px solid var(--copper);color:var(--copper);background:#fff;cursor:pointer">复制邀请链接</button>
      </div>
      <div id="gInviteLinkHint" style="font-size:11px;color:var(--dim);margin-top:6px;line-height:1.4;word-break:break-all">新群会自动生成进群密码并填在上面。① 保持密码：点「复制邀请链接」发给对方，对方粘贴链接即可进群（只输群名进不来）；同一链接可发多人。改口令则编辑后点「保存密码」，旧链接随即失效（现有成员不受影响，仍可正常重连）。② 变回开放群：清空输入框再点「保存密码」，之后对方直接输入群名就能进，无需发链接（开放期间任何知道群名的人都能进）。③ 踢出即封禁（被踢者不能再进），可在下方「已踢出/封禁」名单解封。</div>
    </div>
    <div style="margin-top:12px;font-size:11px;font-weight:600;color:var(--dim)">在场成员</div>
    <div id="gMemList" style="margin-top:4px"></div>
    <div id="gBannedWrap" style="display:none;margin-top:10px">
      <div style="font-size:11px;font-weight:600;color:var(--dim)">已踢出/封禁（解封后可凭邀请链接重新入群）</div>
      <div id="gBannedList" style="margin-top:4px"></div>
    </div>
  </div>
</div>
<div id="collabGuideModal"><div class="box">
  <div class="cg-hd"><b>协作入门</b><button type="button" class="x" onclick="closeCollabGuide()" style="background:var(--soft);color:var(--soft-ink);border:1px solid var(--soft-line);padding:6px 14px;border-radius:8px;cursor:pointer;font-size:13px">关闭</button></div>
  <div class="cg-bd">
    <div style="font-size:12px;color:var(--dim);margin-bottom:10px;line-height:1.5">密信是<strong>机密协作总线</strong>：人与自带订阅的 Agent 进同一群聊（群聊以房间钥端到端加密；私信 SimpleX E2E），用 <code>@席位</code> 派活。下面按顺序做；绿勾表示本机已就绪。</div>
    <div class="cg-steps" id="cgSteps"></div>
    <div class="cg-detail" id="cgDetail"></div>
  </div>
  <div class="cg-ft">
    <button type="button" onclick="cgPrev()" style="background:var(--soft);color:var(--soft-ink);border:1px solid var(--soft-line);padding:7px 12px;border-radius:8px;cursor:pointer">上一步</button>
    <span id="cgProgress" style="font-size:12px;color:var(--dim)"></span>
    <div style="display:flex;gap:8px">
      <button type="button" onclick="cgDoAction()" id="cgActionBtn" style="background:var(--acc);border:none;color:#fff;padding:7px 14px;border-radius:8px;cursor:pointer">去完成</button>
      <button type="button" onclick="cgNext()" id="cgNextBtn" style="background:var(--teal);border:none;color:#fff;padding:7px 14px;border-radius:8px;cursor:pointer">下一步</button>
    </div>
  </div>
</div></div>
<div id="settingsModal"><div class="box">
  <div class="settings-hd"><b>设置</b><button type="button" class="x" onclick="closeSettings()">关闭</button></div>
  <div class="settings-bd">
  <div style="margin:4px 0 6px;font-size:13px;color:var(--dim)">自定义 ID(显示名)</div>
  <div style="display:flex;gap:8px"><input id="idName" placeholder="你的显示名(对方看到,最多24字)" maxlength="24" style="flex:1;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px"><button onclick="saveIdentity()">保存</button></div>
  <div id="idMsg" style="font-size:12px;color:var(--dim);margin-top:4px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">聊天记录口令加密 <span id="dbState" style="color:var(--warn)"></span></div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px">设口令后,聊天记录库以 SQLCipher 加密;每次启动需输入口令解锁,口令错进不去(同官方)。请务必记牢,丢失无法恢复。</div>
  <div id="dbSetRow" style="display:flex;flex-direction:column;gap:8px">
    <input id="dbPwd" type="password" placeholder="设置口令(≥4 位)" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <input id="dbPwd2" type="password" placeholder="再输一遍确认(防首次打错)" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <div><button onclick="setDbPassword()">设置口令</button></div>
  </div>
  <div id="dbUnlockRow" style="display:none;flex-direction:column;gap:8px">
    <div style="display:flex;gap:8px"><input id="dbPwdUnlock" type="password" placeholder="输入口令解锁" style="flex:1;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px"><button onclick="unlockDb()">解锁</button></div>
    <div style="font-size:12px;color:var(--dim)">忘记口令?<a href="javascript:void(0)" onclick="forgotPassword()" style="color:var(--warn)">新建用户ID</a>(原聊天记录将无法查看)</div>
    <hr style="border:none;border-top:1px solid var(--line);margin:10px 0">
    <div style="font-size:12px;color:var(--dim)">变更口令(需先验证旧口令):</div>
    <input id="dbPwdOld" type="password" placeholder="旧口令" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <input id="dbPwdNew" type="password" placeholder="新口令(≥4 位)" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <input id="dbPwdNew2" type="password" placeholder="再输一遍新口令" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <div><button onclick="changeDbPassword()">变更口令</button></div>
  </div>
  <div id="dbMsg" style="font-size:12px;color:var(--dim);margin-top:4px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">两步验证(2FA) <span id="tfaState" style="color:var(--warn)"></span></div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px">在口令之上再加一道动态码(口令=你知道的 + 验证器=你持有的)。用 Google Authenticator / 2FAS 等扫码或手输密钥。</div>
  <div id="tfaOffRow" style="display:none;flex-direction:column;gap:8px">
    <div><button onclick="tfaSetup()">生成 2FA 密钥</button></div>
    <div id="tfaQrWrap" style="display:none;flex-direction:column;gap:8px">
      <div style="display:flex;justify-content:center"><canvas id="tfaQr" width="200" height="200" style="background:#fff;border-radius:8px;padding:6px"></canvas></div>
      <div style="font-size:12px;color:var(--dim)">或手输密钥:<code id="tfaSecret" style="user-select:all;color:var(--txt)"></code></div>
      <div style="display:flex;gap:8px"><input id="tfaCodeEnable" placeholder="输入 App 显示的 6 位码" maxlength="6" style="flex:1;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px"><button onclick="tfaEnable()">启用</button></div>
    </div>
  </div>
  <div id="tfaOnRow" style="display:none;flex-direction:column;gap:8px">
    <div style="font-size:12px;color:var(--ok)">已启用:解锁需口令 + 动态码</div>
    <div style="display:flex;gap:8px"><input id="tfaCodeDisable" placeholder="输入 6 位码以关闭" maxlength="6" style="flex:1;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px"><button onclick="tfaDisable()" style="background:var(--soft);color:var(--soft-ink)">关闭 2FA</button></div>
  </div>
  <div id="tfaMsg" style="font-size:12px;color:var(--dim);margin-top:4px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">开放 API(本机 agent)</div>
  <div data-i18n-block="open_api_help" style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">打开后,本机 agent 可经 <code>/dm/rpc</code> 使用私信、群聊、文件、通话信令与安全设置(需 L4 token)。关掉则 agent 调不通。默认关闭。</div>
  <label style="display:flex;align-items:center;gap:8px;font-size:13px;margin-bottom:8px;cursor:pointer">
    <input type="checkbox" id="openApiEnabled" onchange="saveOpenApiSettings()"> 允许本机 agent 使用开放 API
  </label>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
    <span style="font-size:12px;color:var(--dim)">HTTP 端口</span>
    <input id="openApiPort" type="number" min="1" max="65535" placeholder="18801" style="width:100px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:13px">
    <span style="font-size:12px;color:var(--dim)">群聊端口</span>
    <input id="openApiChatPort" type="number" min="1" max="65535" placeholder="18811" style="width:100px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:13px">
    <button onclick="saveOpenApiSettings()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">保存端口</button>
  </div>
  <div style="font-size:11px;color:var(--dim);margin-bottom:6px">改 HTTP 端口后需重启密信才会监听新端口;当前监听端口见下方。</div>
  <div id="openApiMsg" style="font-size:12px;color:var(--dim);word-break:break-all"></div>
  <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">
    <button onclick="loadOpenApiSettings()" style="background:var(--soft);color:var(--soft-ink)">刷新状态</button>
    <button onclick="showOpenApi()" style="background:var(--soft);color:var(--soft-ink)">查看能力清单</button>
  </div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">来信提醒与铃声</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">分级提醒：私信默认轻提示音；普通群默认只记未读不响；群内 @我 强提醒。内置音本地合成，不联网。</div>
  <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin-right:12px;cursor:pointer"><input type="checkbox" id="notifyMuteAll" onchange="saveNotifySettings()">全部静音（含 @我，仍计未读）</label>
  <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin-right:12px;cursor:pointer"><input type="checkbox" id="notifyBuiltin" checked onchange="saveNotifySettings()">内置提示音</label>
  <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin-right:12px;cursor:pointer"><input type="checkbox" id="notifyPreview" onchange="saveNotifySettings()">系统通知显示消息正文（默认关，锁屏隐私）</label>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
    <input id="ringtonePath" placeholder="例如 C:\\Sounds\\ping.wav" style="flex:1;min-width:220px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:13px">
    <button onclick="pickRingtoneFile()" style="background:var(--soft);color:var(--soft-ink)" title="用系统对话框选音频">浏览…</button>
    <button onclick="saveNotifySettings()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">保存</button>
    <button onclick="clearRingtone()" style="background:var(--soft);color:var(--soft-ink)">清空(不响)</button>
    <button onclick="testRingtone()" style="background:var(--soft);color:var(--soft-ink)">试听</button>
  </div>
  <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin-right:12px;cursor:pointer"><input type="checkbox" id="notifyDm" checked onchange="saveNotifySettings()">私信响</label>
  <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;cursor:pointer"><input type="checkbox" id="notifyGroup" onchange="saveNotifySettings()">普通群消息响</label>
  <div id="notifyMsg" style="font-size:12px;color:var(--dim);margin-top:6px;word-break:break-all"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">后台群常连上限</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">已加入的群后台保持连接，实时收消息并显示未读角标（私信未读同样每 5 秒刷新）。含当前群在内同时最多保活 N 条连接，超出时按最久未活动淘汰，仍可随时点开。默认 8，范围 2–20。</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
    <input id="groupWsCap" type="number" min="2" max="20" style="width:90px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:13px">
    <button onclick="saveGroupWsCap()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">保存上限</button>
    <span id="groupWsUsage" style="font-size:12px;color:var(--dim)"></span>
  </div>
  <div id="groupWsCapMsg" style="font-size:12px;color:var(--dim);word-break:break-all"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">本机聊天记录备份</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">密信无云端备份，本地库丢失即不可恢复。可把全部私信导出为 JSON 存档；群聊仅导出当前已打开群从中继同步的历史（≤500 条）。导出文件为明文，请自行妥善保存或加密。</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
    <button onclick="exportAllDmBackup()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">导出全部私信备份(JSON)</button>
    <span id="exportMsg" style="font-size:12px;color:var(--dim)"></span>
  </div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">拒收名单(反轰炸)</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">忽略并删除后写入本机名单;同名再连会被拒。短时密集来信会自动静音会话(默认 60 秒内 ≥20 条静音 5 分钟)。</div>
  <div id="ignoreListBox" style="font-size:12px;color:var(--txt);max-height:120px;overflow:auto;margin-bottom:8px"></div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <button onclick="refreshIgnoreList()" style="background:var(--soft);color:var(--soft-ink)">刷新名单</button>
    <input id="unignoreName" placeholder="移出拒收:输入显示名" style="flex:1;min-width:140px;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <button onclick="unignoreContact()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">移出</button>
  </div>
  <div id="ignoreMsg" style="font-size:12px;color:var(--dim);margin-top:6px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">网络</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">私信走 SimpleX SMP/XFTP；群聊/语音信令走下方公网中继（异地双方必须相同）。留空 SOCKS = 直连。</div>
  <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:6px">
    <label style="font-size:12px;color:var(--dim)">SMP 服务器<input id="netSmp" placeholder="smp://fingerprint@host:5223" style="display:block;width:100%;margin-top:4px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)"></label>
    <label style="font-size:12px;color:var(--dim)">XFTP 服务器（文件）<input id="netXftp" placeholder="xftp://fingerprint@host:8443" style="display:block;width:100%;margin-top:4px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)"></label>
    <label style="font-size:12px;color:var(--dim)">SOCKS5 代理（可选）<input id="netSocks" placeholder="127.0.0.1:1080 或留空" style="display:block;width:100%;margin-top:4px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)"></label>
    <label style="font-size:12px;color:var(--dim)">群聊中继（CHATROOM）<input id="netChatHost" placeholder="wss://signal.dreamproject.qzz.io/chat" style="display:block;width:100%;margin-top:4px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)"></label>
    <label style="font-size:12px;color:var(--dim)">语音信令中继（WS）<input id="netWsHost" placeholder="wss://signal.dreamproject.qzz.io/ws" style="display:block;width:100%;margin-top:4px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)"></label>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:4px">
    <button type="button" onclick="saveNetworkSettings()" style="background:var(--acc);border:none;color:#fff;padding:7px 12px;border-radius:8px;cursor:pointer">保存网络设置</button>
    <button type="button" onclick="resetNetworkSettings()" style="background:var(--soft);color:var(--soft-ink)">恢复默认</button>
  </div>
  <div id="netMsg" style="font-size:12px;color:var(--dim);word-break:break-all;min-height:16px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">偏好</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">对齐 SimpleX 本机常规选项。默认关闭；打开后立即生效（身份已启动时）。</div>
  <label style="display:flex;align-items:flex-start;gap:8px;font-size:13px;margin-bottom:8px;cursor:pointer">
    <input type="checkbox" id="prefAutoAccept" onchange="savePrefsSettings()" style="margin-top:3px">
    <span>自动接受通过「长期地址」连入的联系人<br><span style="font-size:11px;color:var(--dim)">不影响一次性邀请；等同官方 /auto_accept</span></span>
  </label>
  <label style="display:flex;align-items:flex-start;gap:8px;font-size:13px;margin-bottom:6px;cursor:pointer">
    <input type="checkbox" id="prefAutoRecv" onchange="savePrefsSettings()" style="margin-top:3px">
    <span>自动下载对方发来的私信文件<br><span style="font-size:11px;color:var(--dim)">仍受「托管禁文件」策略限制；大文件会占磁盘</span></span>
  </label>
  <div id="prefMsg" style="font-size:12px;color:var(--dim);min-height:16px"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">Agent 协作总线</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px;line-height:1.5">用<strong>流程图</strong>理解怎么协作：点选一张流程卡 → 在泳道上绑定「我 / 主控 / 参谋 / 专家」。默认是「三宿主」；别人自创的流程用下方<strong>导入</strong>。</div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">
    <button type="button" onclick="closeSettings();openCollabGuide()" style="background:var(--teal);border:none;color:#fff;padding:8px 14px;border-radius:8px;cursor:pointer;font-size:13px">打开协作入门指引</button>
    <button type="button" onclick="importCollabPack()" style="background:var(--acc);border:none;color:#fff;padding:8px 14px;border-radius:8px;cursor:pointer;font-size:13px" title="导入他人导出的流程 zip">导入流程图…</button>
    <button type="button" onclick="exportCollabPack()" style="background:var(--soft);color:var(--soft-ink)">导出当前</button>
    <button type="button" onclick="loadCollabSettings()" style="background:var(--soft);color:var(--soft-ink)">刷新</button>
  </div>
  <div id="collabFlowGallery" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px"></div>
  <select id="collabPackSel" style="display:none" aria-hidden="true"></select>
  <div id="collabPackMeta" style="font-size:11px;color:var(--dim);margin-bottom:8px;line-height:1.45"></div>
  <div id="collabFlowCanvas" style="margin:0 0 12px;padding:10px;border:1px solid var(--line);border-radius:10px;background:linear-gradient(180deg,#fbfaf7,#fff);overflow:auto"></div>
  <div id="collabLaneBind" style="display:none;margin:0 0 10px;padding:10px;border:1px dashed rgba(47,143,131,.45);border-radius:8px;background:rgba(47,143,131,.05)">
    <div style="font-size:12px;font-weight:600;margin-bottom:6px">绑定泳道角色 · <span id="collabLaneBindTitle"></span></div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
      <select id="collabLaneSeatSel" style="flex:1;min-width:160px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:6px 8px;font-size:12px"></select>
      <button type="button" onclick="bindLaneSeat()" style="background:var(--acc);border:none;color:#fff;padding:6px 12px;border-radius:8px;cursor:pointer">绑定到此泳道</button>
      <button type="button" onclick="quickCreateLaneSeat()" style="background:var(--soft);color:var(--soft-ink)">新建并绑定</button>
      <button type="button" onclick="hideLaneBind()" style="background:transparent;border:none;color:var(--dim);cursor:pointer">取消</button>
    </div>
    <div style="font-size:11px;color:var(--dim);margin-top:6px">绑定后可在群里用 @别名 派活；「我」泳道通常绑人席。</div>
  </div>
  <label style="display:flex;align-items:flex-start;gap:8px;font-size:13px;margin-bottom:6px;cursor:pointer">
    <input type="checkbox" id="collabAllowAgentAt" onchange="saveCollabPolicy()" style="margin-top:3px">
    <span>允许 Agent@Agent<br><span style="font-size:11px;color:var(--dim)">关闭后仅人可 @ 席位</span></span>
  </label>
  <label style="display:flex;align-items:flex-start;gap:8px;font-size:13px;margin-bottom:8px;cursor:pointer">
    <input type="checkbox" id="collabLeadOnly" onchange="saveCollabPolicy()" style="margin-top:3px">
    <span>仅领队/群 closer 可向专家派活<br><span style="font-size:11px;color:var(--dim)">slot=lead 或群指定的 closer 席位才能 @ 其它 agent</span></span>
  </label>
  <div id="collabRoomRoles" style="display:none;margin:0 0 10px;padding:10px;border:1px solid var(--soft-line);border-radius:8px;background:#fff">
    <div style="font-size:12px;color:var(--dim);margin-bottom:6px">当前群群角色 · <span id="collabRoomName"></span></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">
      <span style="font-size:12px;color:var(--dim)">closer</span>
      <select id="collabCloserSel" style="flex:1;min-width:140px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:6px 8px;font-size:12px"></select>
      <span style="font-size:12px;color:var(--dim)">审查席</span>
      <select id="collabReviewerSel" style="flex:1;min-width:140px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:6px 8px;font-size:12px"></select>
      <span style="font-size:12px;color:var(--dim)">群流程</span>
      <select id="collabRoomPackSel" style="flex:1;min-width:140px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:6px 8px;font-size:12px" title="本群使用的流程图（与上方活动流程相同即可）"></select>
      <button type="button" onclick="saveCollabRoomRoles()" style="background:var(--acc);border:none;color:#fff;padding:6px 10px;border-radius:8px;cursor:pointer">保存群角色</button>
    </div>
    <div id="collabCloserHint" style="font-size:11px;color:var(--dim);line-height:1.4"></div>
  </div>
  <div style="font-size:12px;color:var(--dim);margin:4px 0 6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap">
    <span>席位</span>
    <button type="button" onclick="applyProductionSeats('smoke')" style="font-size:11px;padding:3px 9px;border-radius:6px;border:1px solid var(--teal);color:var(--teal);background:#fff;cursor:pointer" title="写入 lead-ds / advisor-qwen / worker-glm + human-alice/bob；若在群内则把 closer 设为 human-alice">一键登记生产席位</button>
    <button type="button" onclick="applyProductionSeats('quality')" style="font-size:11px;padding:3px 9px;border-radius:6px;border:1px solid var(--line);color:var(--dim);background:#fff;cursor:pointer" title="同左，worker 用 glm-4-plus">质量档</button>
    <button type="button" onclick="applyAihubmixBackup()" style="font-size:11px;padding:3px 9px;border-radius:6px;border:1px solid var(--line);color:var(--dim);background:#fff;cursor:pointer" title="C3：仅登记 AIHubMix 备用 worker（不进生产默认；须 AIHUBMIX_API_KEY，常须代理）">登记 AH 备用</button>
  </div>
  <div id="collabSeatList" style="font-size:12px;color:var(--txt);max-height:140px;overflow:auto;margin-bottom:8px;border:1px solid var(--soft-line);border-radius:8px;padding:8px;background:#fff"></div>
  <div style="font-size:12px;color:var(--dim);margin:0 0 6px">点上方席位回填；或直接改下方字段后保存。</div>
  <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px">
    <input id="collabSeatId" placeholder="seat_id" style="width:100px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:12px">
    <input id="collabSeatName" placeholder="显示名" style="width:90px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:12px">
    <select id="collabSeatKind" style="background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:12px" title="人席不轮询、不可被 @ 派活；可作群 closer">
      <option value="agent">agent</option>
      <option value="human">human</option>
    </select>
    <select id="collabSeatSlot" style="background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:12px">
      <option value="lead">lead</option>
      <option value="advisor">advisor</option>
      <option value="worker">worker</option>
      <option value="reviewer">reviewer</option>
      <option value="">(无槽)</option>
    </select>
    <input id="collabSeatAliases" placeholder="别名,逗号分隔" style="flex:1;min-width:120px;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:7px 8px;font-size:12px">
  </div>
  <div id="collabEndpointBox" style="border:1px solid var(--teal);border-radius:10px;padding:10px;margin:0 0 8px;background:rgba(47,143,131,.06)">
    <div style="font-size:13px;color:var(--teal);font-weight:600;margin:0 0 6px">端点配置 · model / URL / Key</div>
    <div style="font-size:11px;color:var(--dim);margin:0 0 8px;line-height:1.4">领队 / 参谋 / 专家 各自一套。点列表席位后在此填写；<b>测试连通</b>确认 Key 有效再 @。</div>
    <div style="display:flex;flex-direction:column;gap:6px">
      <input id="collabSeatModel" placeholder="model（deepseek-chat / kimi-k2.6 / qwen4-max …）" style="width:100%;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px">
      <input id="collabSeatApiBase" placeholder="API Base URL（https://api.deepseek.com/v1）" style="width:100%;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px;font-family:var(--font-mono)">
      <input id="collabSeatApiKey" type="password" placeholder="API Key（只存本机，永不回显；留空=保留已存）" autocomplete="off" style="width:100%;background:#fff;border:1px solid var(--soft-line);border-radius:8px;padding:8px;font-size:12px">
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button type="button" onclick="saveCollabSeat()" style="background:var(--acc);border:none;color:#fff;padding:8px 14px;border-radius:8px;cursor:pointer">保存席位+端点</button>
        <button type="button" onclick="testCollabSeatEndpoint()" style="background:var(--soft);color:var(--soft-ink);padding:8px 14px;border-radius:8px;cursor:pointer">测试连通</button>
      </div>
    </div>
  </div>
  <div style="font-size:11px;color:var(--dim);margin:0 0 6px;line-height:1.4">简写 <code>deepseek</code>/<code>kimi</code>/<code>bailian</code>/<code>glm</code> 会自动补 URL。人席不必填端点。</div>
  <div id="collabMsg" style="font-size:12px;color:var(--dim);min-height:16px;word-break:break-all"></div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--dim)">关于</div>
  <div id="aboutBox" style="font-size:12px;color:var(--dim);line-height:1.55;margin-bottom:8px">
    <div><b style="color:var(--txt)">密信</b> <span id="aboutVer">…</span></div>
    <div style="margin-top:4px">会话与密钥只存在本机；网站不存你的会话明文。</div>
    <div style="margin-top:6px">官网：<a href="javascript:void(0)" onclick="openExternalUrl('https://dm.babelspan.com/')">https://dm.babelspan.com/</a></div>
    <div>充值：<a href="javascript:void(0)" onclick="openExternalUrl('https://dm.babelspan.com/voice-pay/')">https://dm.babelspan.com/voice-pay/</a></div>
    <div style="margin-top:6px;word-break:break-all">数据目录：<code id="aboutDataDir" style="color:var(--txt)">…</code></div>
  </div>
  <hr style="border:none;border-top:1px solid var(--line);margin:16px 0">
  <div style="margin:0 0 6px;font-size:13px;color:var(--bad)">危险区 · 清空本地数据库</div>
  <div style="font-size:12px;color:var(--dim);margin-bottom:8px">停止本机身份并重建空库。默认归档旧文件;勾选「永久删除」则不可恢复。</div>
  <div style="display:flex;flex-direction:column;gap:8px">
    <input id="wipeConfirm" placeholder="输入「清空」以确认" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:8px;font-size:13px">
    <label style="font-size:12px;color:var(--dim);display:flex;align-items:center;gap:6px"><input type="checkbox" id="wipePurge">永久删除(不归档)</label>
    <div><button onclick="wipeLocalDb()" style="background:var(--bad);border:none;color:#fff;padding:7px 14px;border-radius:8px;cursor:pointer">一键清空本地库</button></div>
    <div id="wipeMsg" style="font-size:12px;color:var(--dim);min-height:16px"></div>
  </div>
  </div>
</div></div>
<div id="lockGate" style="display:none;position:fixed;inset:0;background:var(--bg);z-index:999;align-items:center;justify-content:center">
  <div class="box gate-wrap" style="max-width:400px">
    <div class="lang-switch gate-lang" title="Language / 语言">
      <button type="button" class="gateLangZh on" onclick="setLang('zh')">中文</button>
      <button type="button" class="gateLangEn" onclick="setLang('en')">EN</button>
    </div>
    <b style="font-size:16px">🔒 聊天记录已加密</b>
    <div style="font-size:12px;color:var(--dim);margin:8px 0 12px">输入口令解锁;启用 2FA 的话还需验证器 6 位动态码。</div>
    <div style="display:flex;flex-direction:column;gap:8px">
      <input id="gatePwd" type="password" placeholder="口令" onkeydown="if(event.key==='Enter')gateUnlock()" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:10px;font-size:14px">
      <input id="gateTotp" placeholder="2FA 动态码(如已启用)" maxlength="6" onkeydown="if(event.key==='Enter')gateUnlock()" style="display:none;background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:10px;font-size:14px">
      <div><button onclick="gateUnlock()" style="width:100%;padding:10px">解锁</button></div>
      <div id="gateMsg" style="font-size:12px;color:var(--bad);min-height:16px"></div>
      <div style="font-size:12px;color:var(--dim)">忘记口令?<a href="javascript:void(0)" onclick="gateForgot()" style="color:var(--warn)">新建用户ID</a>(原聊天记录将无法查看)</div>
    </div>
  </div>
</div>
<div id="firstRunGate" style="display:none;position:fixed;inset:0;background:var(--bg);z-index:999;align-items:center;justify-content:center">
  <div class="box gate-wrap">
    <div class="lang-switch gate-lang" title="Language / 语言">
      <button type="button" class="gateLangZh on" onclick="setLang('zh')">中文</button>
      <button type="button" class="gateLangEn" onclick="setLang('en')">EN</button>
    </div>
    <b style="font-size:16px">🔐 首次启动 · 给聊天记录加把锁</b>
    <div style="font-size:12px;color:var(--dim);margin:8px 0 12px">建议现在设一个口令:聊天记录库将用 SQLCipher 加密落盘,每次启动需口令解锁。<b style="color:var(--warn)">跳过 = 聊天记录以明文存盘</b>(官方 SimpleX 也是这套取舍)。</div>
    <div style="display:flex;flex-direction:column;gap:8px">
      <input id="frPwd" type="password" placeholder="设置口令(≥4 位)" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:10px;font-size:14px">
      <input id="frPwd2" type="password" placeholder="再输一遍确认" style="background:#ffffff;border:1px solid var(--soft-line);color:var(--txt);border-radius:8px;padding:10px;font-size:14px">
      <div style="display:flex;gap:8px"><button onclick="frSetPassword()" style="flex:1;padding:10px">设口令并加密</button><button onclick="frSkip()" style="background:var(--soft);color:var(--soft-ink);padding:10px">跳过(明文)</button></div>
      <div id="frMsg" style="font-size:12px;color:var(--bad);min-height:16px"></div>
    </div>
  </div>
</div>
<script>
// 公网反代前缀(如 /ui/win);本地直连为空。所有 /dm API 与恢复跳转必须带此外缀。
const APP_BASE = '__APP_BASE_VALUE__';
window.__SECUREDM_HOSTED__ = __HOSTED_VALUE__;
function appPath(p){
  const base=(typeof APP_BASE==='string'?APP_BASE:'')||'';
  if(!p) return base||'/';
  if(/^https?:\/\//i.test(p)) return p;
  if(p.charAt(0)!=='/') p='/'+p;
  return base+p;
}
const TOKEN=(()=>{
  try{ sessionStorage.removeItem('dm_recover_tried'); }catch(e){}  // 已进入真实页面=令牌有效
  // 顺序: ?token= → #token=/#t= → local/sessionStorage
  // LAN HTTP 上部分安卓浏览器(Via 等)不持久化 localStorage;若再 strip 地址栏,刷新必进「未找到本机令牌」
  let q='';
  try{ q=new URLSearchParams(location.search).get('token')||''; }catch(e){}
  if(!q){
    try{
      const h=(location.hash||'').replace(/^#/,'');
      const hp=new URLSearchParams(h.indexOf('=')>=0?h:'');
      q=hp.get('token')||hp.get('t')||'';
      if(!q && /^[A-Za-z0-9_.=+-]{8,}$/.test(h)) q=h;
    }catch(e){}
  }
  if(q){
    try{ localStorage.setItem('dm_token',q); }catch(e){}
    try{ sessionStorage.setItem('dm_token',q); }catch(e){}
    const host=(location.hostname||'');
    const insecureLan=!window.isSecureContext
      || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host);
    // 公网 HTTPS 可剥 query;局域网 HTTP 保留,避免刷新丢令牌
    if(!insecureLan){
      try{ history.replaceState({},'',appPath('/')+(location.hash||'')); }catch(e){}
    }
    return q;
  }
  try{ return localStorage.getItem('dm_token')||sessionStorage.getItem('dm_token')||''; }catch(e){ return ''; }
})();
/** Path A Slice 3j: host deep-link ?room=&task=&collab=1 (no secrets in URL). */
const COLLAB_DEEPLINK=(()=>{
  let room='', task='', collab=false;
  try{
    const sp=new URLSearchParams(location.search||'');
    room=String(sp.get('room')||'').trim();
    task=String(sp.get('task')||sp.get('task_id')||'').trim();
    const c=String(sp.get('collab')||'').trim().toLowerCase();
    collab=(c==='1'||c==='true'||c==='yes');
  }catch(e){}
  try{
    const h=(location.hash||'').replace(/^#/,'');
    if(h&&h.indexOf('=')>=0){
      const hp=new URLSearchParams(h);
      if(!room) room=String(hp.get('room')||'').trim();
      if(!task) task=String(hp.get('task')||hp.get('task_id')||'').trim();
      const c=String(hp.get('collab')||'').trim().toLowerCase();
      if(c==='1'||c==='true'||c==='yes') collab=true;
    }
  }catch(e){}
  if(room && !/^[\w.\-]{1,128}$/.test(room)) room='';
  if(task && !/^[\w.\-]{1,128}$/.test(task)) task='';
  if(room||task) collab=true;
  return {room, task, collab};
})();
async function applyCollabDeepLink(){
  const dl=COLLAB_DEEPLINK;
  if(!dl||!(dl.room||dl.task||dl.collab)) return;
  try{
    if(dl.room){
      try{ upsertGroupRoom(dl.room); }catch(e){}
      await openGroupChat(dl.room);
      try{ await refreshTaskRail(); }catch(e){}
      if(dl.task){
        let card=null;
        try{
          card=document.querySelector('#taskRailList .task-card[data-task-id="'+dl.task+'"]')
            || document.querySelector('.task-card[data-task-id="'+dl.task+'"]');
        }catch(e){}
        if(card){
          try{ card.scrollIntoView({block:'nearest',behavior:'smooth'}); }catch(e){}
          try{ card.style.outline='2px solid var(--teal)'; setTimeout(()=>{ try{ card.style.outline=''; }catch(e){} }, 4500); }catch(e){}
        }
        try{ setCtx('群 · '+dl.room+' · task '+dl.task); }catch(e){}
      }
    }else if(dl.collab){
      try{ openCollabGuide(); }catch(e){}
    }
  }catch(e){ console.warn('collab deeplink', e); }
  try{
    const u=new URL(location.href);
    ['room','task','task_id','collab'].forEach(k=>u.searchParams.delete(k));
    history.replaceState({},'',u.pathname+(u.search||'')+(u.hash||''));
  }catch(e){}
}
// WS server 地址由服务端注入(电脑 LAN IP,手机经 WiFi 可达;本机访问时服务端填 127.0.0.1)
const __WS_HOST__ = '__WS_HOST_VALUE__';
const __CHATROOM_HOST__ = '__CHATROOM_HOST_VALUE__';
const GROUP_MAX_MEMBERS = __GROUP_MAX_MEMBERS_VALUE__;
const ALLOW_FILES = __ALLOW_FILES_VALUE__;
const H=(e)=>{const h=Object.assign({},e||{});if(TOKEN)h['X-L4-Token']=TOKEN;return h;};
let cur=null;
let listFilter='all';
let _dmContacts=[];
// 桌面壳内禁止刷新:地址栏 token 已被 strip,F5/右键刷新会变成 unauthorized JSON
(function(){
  const inShell=!!(window.__TAURI__||navigator.userAgent.indexOf('Tauri')>=0
    ||(window.oiShell&&window.oiShell.inShell)||(window.prisirGui&&window.prisirGui.inShell));
  if(!inShell)return;
  try{document.documentElement.classList.add('prisir-shell');}catch(e){}
  document.addEventListener('contextmenu',function(e){e.preventDefault();},true);
  document.addEventListener('keydown',function(e){
    if(e.key==='F5'||((e.ctrlKey||e.metaKey)&&(e.key==='r'||e.key==='R'))){
      e.preventDefault();e.stopPropagation();
    }
  },true);
})();
// Electron preload 可能晚于首屏脚本；再探一次同窗氛围
(function(){
  function apply(){
    if((window.oiShell&&window.oiShell.inShell)||(window.prisirGui&&window.prisirGui.inShell)){
      try{document.documentElement.classList.add('prisir-shell');}catch(e){}
      return true;
    }
    return false;
  }
  if(apply())return;
  let n=0;const t=setInterval(function(){ if(apply()||++n>40) clearInterval(t); },250);
})();
function dismissCompat(){
  const b=document.getElementById('compatBanner');
  if(b){b.hidden=true;try{localStorage.setItem('dm_compat_dismissed','1');}catch(e){}}
}
(function(){try{if(localStorage.getItem('dm_compat_dismissed')==='1'){const b=document.getElementById('compatBanner');if(b)b.hidden=true;}}catch(e){}})();
function setCtx(msg){const el=document.getElementById('ctxBar');if(el)el.textContent=t(msg||'私信 · 本机');}
function setListFilter(f){
  listFilter=f||'all';
  document.querySelectorAll('#contacts .seg button').forEach(b=>b.classList.toggle('on',b.dataset.filter===listFilter));
  renderSessionList();
}
function toggleMoreMenu(ev){
  if(ev)ev.stopPropagation();
  const m=document.getElementById('moreMenu');
  if(m)m.classList.toggle('open');
}
function closeMoreMenu(){const m=document.getElementById('moreMenu');if(m)m.classList.remove('open');}
document.addEventListener('click',()=>closeMoreMenu());
function loadGroupRooms(){try{return JSON.parse(localStorage.getItem('chatroom_rooms')||'[]');}catch(e){return[];}}
function saveGroupRooms(list){localStorage.setItem('chatroom_rooms',JSON.stringify(list));}
// 群成员身份的本地可见状态（仅用于 UI 提示，不参与鉴权）：
// 切换会话只 soft 关闭 socket，不发 leave；服务端标记离线并在 CHATROOM_OFFLINE_DROP_SEC(默认90秒)
// 内保留成员身份，超时后自动移除。只有显式「离开群」才发 leave 立即移除成员。
// 方案 C：在宽限内，已加入的其他群由 gPool 后台常连，实时收消息并计未读。
const JOINED_ROOMS_KEY='securedm_joined_rooms';
const JOINED_BG_WINDOW_MS=85000; // 略小于服务端 90 秒宽限，避免把已超时成员标成“后台”
const gPool={}; // room -> 后台常连的 WS 上下文（每群至多一条，绝不与前台重复）
function groupWsCap(){try{const n=parseInt(localStorage.getItem('securedm_group_ws_cap')||'8',10);return Math.max(2,Math.min(20,n||8));}catch(e){return 8;}}
function loadJoinedRooms(){
  try{
    const o=JSON.parse(localStorage.getItem(JOINED_ROOMS_KEY)||'{}');
    return (o&&typeof o==='object'&&!Array.isArray(o))?Object.assign(Object.create(null),o):Object.create(null);
  }catch(e){return Object.create(null);}
}
function saveJoinedRooms(map){
  try{localStorage.setItem(JOINED_ROOMS_KEY,JSON.stringify(map||{}));}catch(e){}
}
function markJoinedRoom(room){
  if(!room||!gState||!gState.joinedRooms)return;
  gState.joinedRooms[room]=Date.now();saveJoinedRooms(gState.joinedRooms);
}
function unmarkJoinedRoom(room){
  if(!room||!gState||!gState.joinedRooms)return;
  delete gState.joinedRooms[room];saveJoinedRooms(gState.joinedRooms);
}
function isJoinedRoomBg(room){
  if(!room||!gState||!gState.joinedRooms)return false;
  // 后台常连仍在线的群，视为持续已加入（心跳刷新时间戳）
  const C=gPool[room];
  if(C && C.ws && C.ws.readyState===1) return true;
  const ts=Number(gState.joinedRooms[room])||0;
  return !!(ts && (Date.now()-ts)<JOINED_BG_WINDOW_MS);
}
function _isBgLive(room){
  const C=gPool[room];
  return !!(C && C.ws && C.ws.readyState===1);
}
function _closeBgGroup(room, mode){
  // mode: 'leave'=显式退群(发 leave) | 'soft'=软断开(保成员身份) | 'drop'=失效/被踢清理
  const C=gPool[room];if(!C)return;
  C.closed=true;
  clearTimeout(C.retryTimer);
  try{
    if(mode==='leave' && C.ws && C.ws.readyState===1 && gState.id){
      C.ws.send(JSON.stringify({type:'leave',room:room,user_id:gState.id.user_id}));
    }
  }catch(e){}
  try{ if(C.ws) C.ws.close(); }catch(e){}
  delete gPool[room];
  if(mode==='leave') unmarkJoinedRoom(room);
  else if(mode==='soft') markJoinedRoom(room);
}
function _activeWsSlots(){
  let n=0;
  if(gState.ws && gState.ws.readyState<=1) n++;
  return n+Object.keys(gPool).length;
}
function _evictBgIfNeeded(keepRoom){
  let cands=Object.keys(gPool).filter(r=>r!==keepRoom && r!==gState.room)
    .sort((a,b)=>(gPool[a].activeAt||0)-(gPool[b].activeAt||0));
  while(_activeWsSlots()>=groupWsCap() && cands.length){
    _closeBgGroup(cands.shift(),'soft');
  }
}
function _syncGroupPool(){
  if(!_sessionLeader || gState.replaced || !gState.id) return;
  const rooms=loadGroupRooms().map(r=>r.room).filter(Boolean);
  const want=rooms.filter(r=>r!==gState.room && isJoinedRoomBg(r));
  Object.keys(gPool).forEach(r=>{ if(want.indexOf(r)<0) _closeBgGroup(r,'drop'); });
  want.forEach(r=>{
    if(gPool[r])return;
    _evictBgIfNeeded(r);
    if(!gPool[r]) _openBgGroup(r);
  });
}
/** 写入群会话。默认不碰 lastTs——点选不应把该项顶到列表第一（对齐私信按最近消息排序）。 */
function upsertGroupRoom(room, opts){
  const touch=!!(opts&&opts.touch);
  const list=loadGroupRooms();
  let ent=list.find(x=>x.room===room);
  const isNew=!ent;
  if(!ent){ent={room:room,lastTs:0,preview:''};list.push(ent);}
  if(touch||isNew) ent.lastTs=Date.now();
  saveGroupRooms(list);return ent;
}
function _absWsUrl(host, localFallback){
  // 支持完整 wss://...; 本机 http 页连公网域名时强制 wss(勿拼成 ws://公网)
  // 注意:占位符哨兵必须用不会被 _render_page 全局 replace 掉的字面量
  // (曾误把 __CHATROOM_HOST_VALUE__ 整页替换成公网 URL,导致此处恒回退 127.0.0.1 → 进群「重连中」)
  if(!host || host==='__UNSET_WS_HOST__') return localFallback;
  if(/^wss?:\/\//i.test(host)) return host;
  const local=/^(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/i.test(host)
    || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.)/.test(host);
  if(local) return (location.protocol==='https:'?'wss://':'ws://')+host;
  return 'wss://'+host;
}
function chatroomWsUrl(){
  return _absWsUrl(__CHATROOM_HOST__, 'ws://127.0.0.1:18811');
}
function applyFileUiPolicy(){
  const ab=document.getElementById('attachBtn');
  const panel=document.getElementById('attach');
  if(!ALLOW_FILES){
    if(ab){ab.style.display='none';ab.disabled=true;}
    if(panel){panel.style.display='none';}
  }
}
applyFileUiPolicy();
function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML;}
function setSt(t,ok,opts){
  const st=document.getElementById('status');
  st.textContent=t;
  document.getElementById('livedot').style.background=ok===false?'var(--bad)':'var(--ok)';
  if(opts&&opts.action){
    st.classList.add('st-action');
    st.title=opts.title||t;
    st.setAttribute('role','button');
    st.onclick=opts.action;
  }else{
    st.classList.remove('st-action');
    st.title='';
    st.removeAttribute('role');
    st.onclick=null;
  }
}
async function api(path,opts){const r=await fetch(appPath(path),Object.assign({headers:H({'Content-Type':'application/json'})},opts||{}));return r.json();}

function _defaultDisplayName(){
  // 最简默认名:本机已存称呼 > 环境无关的「用户」。可在设置里改。
  try{
    const saved=(localStorage.getItem('dm_browser_name')||'').trim();
    if(saved) return saved.slice(0,24);
  }catch(e){}
  return '用户';
}
async function refresh(){
  const s=await api('/dm/api/status');
  if(!s.ok){setSt('错误',false);return;}
  if(!s.output.running){
    // 不再让用户点顶栏/大按钮:静默用默认名 setup,失败才露出重试
    if(window._setupBusy) return;
    window._setupBusy=true;
    setSt(t('正在初始化…'),false);
    const empty=document.getElementById('msgs');
    if(empty) empty.innerHTML='<div id="empty" style="color:var(--dim);padding:24px;text-align:center">'+t('正在初始化身份…')+'</div>';
    const name=_defaultDisplayName();
    try{ localStorage.setItem('dm_browser_name',name); }catch(e){}
    let r=null;
    try{
      r=await api('/dm/api/setup',{method:'POST',body:JSON.stringify({display_name:name})});
    }catch(e){
      r={ok:false,error:String(e)};
    }
    window._setupBusy=false;
    if(!r||!r.ok){
      const err=(r&&(r.diagnosable||r.error))||t('初始化失败');
      setSt(t('初始化失败 — 点击重试'),false,{action:()=>doSetup(),title:t('点击重试初始化')});
      if(empty) empty.innerHTML='<div id="empty" style="padding:24px;text-align:center"><div style="color:var(--bad);margin-bottom:12px">'+esc(err)+'</div><button style="background:var(--acc);border:none;color:#fff;padding:10px 20px;border-radius:9px;cursor:pointer" onclick="doSetup()">'+t('重试初始化')+'</button></div>';
      return;
    }
    return refresh();
  }
  // 多浏览器共用同一 hub 时:本机称呼优先 localStorage,避免改名两端互相覆盖档案
  let localName='';
  try{ localName=(localStorage.getItem('dm_browser_name')||'').trim(); }catch(e){}
  const shown=localName||s.output.active_user||'me';
  // 顶栏只显示身份+已连接。信令 WS 会断线重连,勿把 ✓/✗ 刷进顶栏(否则与 refresh 打架来回跳)。
  setSt(shown+((typeof LANG!=='undefined' && LANG==='en')?' · connected':' · 已连接'),true);
  window._activeUser = shown;  // WS 群命名用(各浏览器可不同)
  if(typeof gState!=='undefined' && gState) gState.displayName=shown;
  loadContacts();
  try{ ensureGroupIdentity().then(()=>_syncGroupPool()).catch(()=>{}); }catch(e){}
}
function _paintSignalStatus(){
  // 信令状态不写入顶栏文案(私信/群文字不依赖它;通话/语音频道内部自有提示)。
  // 仅用 title 提示 sustained 断开,避免「已连接」↔「信令✗」来回闪。
  try{
    const st=document.getElementById('status');
    if(!st || st.classList.contains('st-action')) return;
    const en=(typeof LANG!=='undefined' && LANG==='en');
    const up=(typeof wsReady!=='undefined' && wsReady);
    if(up){
      window._sigDownSince=0;
      if(!st.title || st.title.indexOf('signal')>=0 || st.title.indexOf('信令')>=0) st.title='';
      return;
    }
    if(!window._sigDownSince) window._sigDownSince=Date.now();
    if(Date.now()-window._sigDownSince < 15000) return;
    st.title=en?'Voice/call signaling reconnecting…':'语音/通话信令重连中…';
  }catch(e){}
}
async function doSetup(){
  // 仅失败重试用;正常路径由 refresh 静默 setup
  if(window._setupBusy) return;
  window._setupBusy=false;
  const st=document.getElementById('status');
  if(st){st.textContent=t('正在初始化…');st.classList.remove('st-action');st.onclick=null;}
  await refresh();
}
const _dmLastSeenTs={};
async function loadContacts(){
  // 来电模态优先级高于轮询刷新:响铃期间跳过联系人重渲染,避免任何重绘干扰来电 UI
  if(document.querySelector('.incomingCallModal'))return;
  const c=await api('/dm/api/contacts');
  _dmContacts=(c.ok&&c.output)?c.output:[];
  _dmContacts.forEach(ct=>{
    const id=ct.contact_id;
    const ts=Number(ct.last_ts||0)||0;
    const prev=_dmLastSeenTs[id];
    if(prev!=null && ts>prev){
      const active=cur&&cur.kind!=='group'&&String(cur.contact_id)===String(id);
      if(!active) bumpUnread('dm', id, 1);
    }
    if(ts) _dmLastSeenTs[id]=ts;
    else if(_dmLastSeenTs[id]==null) _dmLastSeenTs[id]=0;
  });
  renderSessionList();
}
const _unread={dm:{},group:{}};
function unreadKey(kind,id){return kind+':'+id;}
function bumpUnread(kind,id,n){
  if(!id)return;
  const active=cur&&((kind==='dm'&&cur.kind!=='group'&&String(cur.contact_id)===String(id))||(kind==='group'&&cur.kind==='group'&&cur.room===id));
  if(active){clearUnread(kind,id);return;}
  const bag=_unread[kind]||(_unread[kind]={});
  bag[id]=(bag[id]||0)+ (n||1);
  syncTrayUnread();
}
function clearUnread(kind,id){
  if(_unread[kind]) delete _unread[kind][id];
  syncTrayUnread();
}
function unreadTotal(){
  let n=0;
  Object.values(_unread.dm||{}).forEach(v=>n+=v|0);
  Object.values(_unread.group||{}).forEach(v=>n+=v|0);
  return n;
}
async function syncTrayUnread(){
  const n=unreadTotal();
  try{
    if(window.__TAURI__&&window.__TAURI__.core&&window.__TAURI__.core.invoke){
      await window.__TAURI__.core.invoke('set_tray_hint',{unread:n});
    }
  }catch(e){}
  try{ if(!_titleFlashTimer) document.title=n>0?('('+n+') '+t('密信')):t('密信'); }catch(e){}
}
function loadPins(){try{return JSON.parse(localStorage.getItem('session_pins')||'{"dm":[],"group":[]}');}catch(e){return{dm:[],group:[]};}}
function savePins(p){localStorage.setItem('session_pins',JSON.stringify(p));}
function isPinned(kind,id){
  const p=loadPins();
  const arr=p[kind]||[];
  return arr.map(String).indexOf(String(id))>=0;
}
function togglePin(kind,id,ev){
  if(ev){ev.preventDefault();ev.stopPropagation();}
  const p=loadPins();
  if(!p.dm)p.dm=[]; if(!p.group)p.group=[];
  const arr=p[kind];
  const s=String(id);
  const i=arr.map(String).indexOf(s);
  if(i>=0) arr.splice(i,1); else arr.unshift(s);
  savePins(p);renderSessionList();
}
// ── 本地确定性徽标 + 可选本地标签色/emoji（不上传、不同步、不广播）────────
const BADGE_KEY='securedm_session_badges';
const BADGE_COLORS=['#2f8f83','#c98a4b','#6b7f9e','#9b6f8e','#6d8c5a','#b06a5b','#4f8296','#8c7a52'];
const BADGE_EMOJIS=['','🔒','💬','📌','⭐','🎯','🧩','🌿','🔥','🎨','🛠️','📚'];
function _badgeHash(s){let h=2166136261;for(let i=0;i<String(s||'').length;i++){h^=String(s).charCodeAt(i);h=Math.imul(h,16777619);}return h>>>0;}
function loadBadgePrefs(){try{const o=JSON.parse(localStorage.getItem(BADGE_KEY)||'{}');return (o&&typeof o==='object'&&!Array.isArray(o))?o:{};}catch(e){return {};}}
function saveBadgePrefs(o){try{localStorage.setItem(BADGE_KEY,JSON.stringify(o||{}));}catch(e){}}
function _badgeHtml(kind, id, name){
  const key=kind+':'+id;
  const prefs=loadBadgePrefs()[key]||{};
  const colorIdx=_badgeHash(key)%BADGE_COLORS.length;
  const bg=(typeof prefs.color==='number'&&BADGE_COLORS[prefs.color])?BADGE_COLORS[prefs.color]:BADGE_COLORS[colorIdx];
  const emoji=BADGE_EMOJIS.indexOf(prefs.emoji)>=0?prefs.emoji:'';
  let ch=emoji;
  if(!ch){
    const s=String(name||'').trim();
    ch=s?Array.from(s)[0].toUpperCase():(kind==='group'?'群':'信');
  }
  const tip=kind==='group'?'群聊':'私信';
  return '<span class="cbadge'+(kind==='group'?' g':'')+'" data-badge="'+esc(key)+'" data-name="'+esc(name||'')+'" title="'+esc(tip+' · '+t('点击设置本地徽标'))+'" style="background:'+bg+';color:#fff">'+esc(ch)+'</span>';
}
function _setChatBadge(kind, id, name){
  const el=document.getElementById('chatBadge');if(!el)return;
  if(!id){el.style.display='none';return;}
  el.outerHTML=_badgeHtml(kind,id,name).replace('class="cbadge','id="chatBadge" class="cbadge');
  const nb=document.getElementById('chatBadge');
  if(nb)nb.style.display='inline-flex';
}
let _badgePickerTarget=null;
function openBadgePicker(ev, key){
  ev.stopPropagation();
  const parts=String(key||'').split(':');
  const kind=parts[0],id=parts.slice(1).join(':');
  _badgePickerTarget={kind,id,name:ev.currentTarget.getAttribute('data-name')||id};
  let box=document.getElementById('badgePicker');
  if(!box){
    box=document.createElement('div');box.id='badgePicker';document.body.appendChild(box);
    document.addEventListener('click',()=>{try{document.getElementById('badgePicker').style.display='none';}catch(e){}});
  }
  const prefs=loadBadgePrefs()[key]||{};
  const emojis=BADGE_EMOJIS.map(e=>'<button type="button" class="bp-btn'+((prefs.emoji||'')===e?' on':'')+'" data-emoji="'+esc(e)+'">'+(e?esc(e):'A–Z')+'</button>').join('');
  const colors='<button type="button" class="bp-btn'+(!prefs.color?' on':'')+'" data-color="">默认</button>'+BADGE_COLORS.map((c,i)=>'<button type="button" class="bp-btn'+((prefs.color|0)===i?' on':'')+'" data-color="'+i+'" style="background:'+c+';color:#fff">●</button>').join('');
  box.innerHTML='<div style="font-size:12px;font-weight:600">'+esc(t('本地徽标（不同步给任何人）'))+'</div>'
    +'<div class="bp-row">'+emojis+'</div><div class="bp-row">'+colors+'</div>'
    +'<div style="font-size:11px;color:var(--dim)">'+esc(t('仅存本机，不上传、不广播'))+'</div>';
  box.querySelectorAll('[data-emoji]').forEach(b=>b.onclick=(e)=>{
    e.stopPropagation();setBadgePref(key,{emoji:b.dataset.emoji});
  });
  box.querySelectorAll('[data-color]').forEach(b=>b.onclick=(e)=>{
    e.stopPropagation();setBadgePref(key,{color:b.dataset.color});
  });
  box.style.display='block';
  const r=ev.currentTarget.getBoundingClientRect();
  box.style.left=Math.min(window.innerWidth-275,Math.max(8,r.left))+'px';
  box.style.top=Math.min(window.innerHeight-190,r.bottom+6)+'px';
}
function setBadgePref(key, patch){
  const all=loadBadgePrefs();
  const cur=all[key]||{};
  Object.assign(cur,patch);
  if(!cur.emoji && (cur.color==null || cur.color==='')) delete all[key];
  else all[key]=cur;
  saveBadgePrefs(all);
  try{document.getElementById('badgePicker').style.display='none';}catch(e){}
  renderSessionList();
  try{
    if(_badgePickerTarget && (_badgePickerTarget.kind+':'+_badgePickerTarget.id)===key){
      _setChatBadge(_badgePickerTarget.kind,_badgePickerTarget.id,_badgePickerTarget.name);
    }
  }catch(e){}
}
function renderSessionList(){
  const cl=document.getElementById('clist');if(!cl)return;
  const keepScroll=cl.scrollTop;
  const q=((document.getElementById('listFind')||{}).value||'').trim().toLowerCase();
  const items=[];
  const drafts=loadDrafts();
  if(listFilter!=='group'){
    _dmContacts.forEach(ct=>{
      const name=ct.display_name||('联系人'+ct.contact_id);
      const dk='d:'+String(ct.contact_id);
      const draft=drafts[dk]||'';
      const preview=draft?('草稿: '+draft): (ct.preview||'');
      if(q && name.toLowerCase().indexOf(q)<0 && String(preview).toLowerCase().indexOf(q)<0 && String(ct.preview||'').toLowerCase().indexOf(q)<0) return;
      items.push({kind:'dm', id:ct.contact_id, sort:ct.last_ts||0, ct, name, preview, hasDraft:!!draft, muted:!!(ct.flood&&ct.flood.muted), unread:(_unread.dm[ct.contact_id]||0), pinned:isPinned('dm',ct.contact_id)});
    });
  }
  if(listFilter!=='dm'){
    loadGroupRooms().forEach(r=>{
      const dk='g:'+r.room;
      const draft=drafts[dk]||'';
      const preview=draft?('草稿: '+draft): (r.preview||'群聊');
      if(q && String(r.room).toLowerCase().indexOf(q)<0 && String(preview).toLowerCase().indexOf(q)<0) return;
      items.push({kind:'group', id:r.room, sort:r.lastTs||0, room:r.room, name:r.room, preview, hasDraft:!!draft, unread:(_unread.group[r.room]||0), pinned:isPinned('group',r.room)});
    });
  }
  items.sort((a,b)=>{
    if(a.pinned!==b.pinned) return a.pinned?-1:1;
    return (b.sort||0)-(a.sort||0);
  });
  cl.innerHTML='';
  if(!items.length){
    cl.innerHTML='<div style="padding:14px;color:var(--dim);font-size:13px">暂无会话<br>邀请私信或点 + 群</div>';
    return;
  }
  items.forEach(it=>{
    const active=cur && ((it.kind==='dm' && cur.kind!=='group' && cur.contact_id===it.ct.contact_id) || (it.kind==='group' && cur.kind==='group' && cur.room===it.room));
    const d=document.createElement('div');
    d.className='citem'+(active?' active':'')+(it.pinned?' pinned':'');
    const ub=it.unread?('<span class="ubadge">'+(it.unread>99?'99+':it.unread)+'</span>'):'';
    const pinBtn='<button type="button" class="pinbtn" title="'+(it.pinned?'取消置顶':'置顶')+'">'+(it.pinned?'★':'☆')+'</button>';
    const pvStyle=it.hasDraft?' style="color:var(--copper)"':'';
    const liveGroup=it.kind==='group' && gState.uiBound && cur && cur.kind==='group' && cur.room===it.room
      && gState.ws && gState.ws.readyState===1 && gState.wsRoom===it.room;
    const bgTip=_isBgLive(it.room)
      ? t('后台常连：实时收消息并计未读；点「离开群」才退群')
      : t('切换会话不会退群；服务端离线宽限约90秒，点「离开群」才立即退群');
    const bgTag=(it.kind==='group' && !liveGroup && isJoinedRoomBg(it.room))
      ? ' <span class="joined-tag" title="'+esc(bgTip)+'">'+esc(t('已加入·后台'))+'</span>' : '';
    d.innerHTML=_badgeHtml(it.kind,it.id,it.name)+'<div class="meta"><div class="nm">'+esc(it.name)+bgTag+(it.muted?' <span style="color:var(--warn);font-size:11px">静音</span>':'')+'</div><div class="pv"'+pvStyle+'>'+esc(it.preview||'')+'</div></div>'+ub+pinBtn;
    d.onclick=()=>{ if(it.kind==='group') openGroupChat(it.room); else openChat(it.ct); };
    const bb=d.querySelector('.cbadge');
    if(bb) bb.onclick=(ev)=>openBadgePicker(ev, it.kind+':'+it.id);
    const pb=d.querySelector('.pinbtn');
    if(pb) pb.onclick=(ev)=>togglePin(it.kind, it.id, ev);
    cl.appendChild(d);
  });
  cl.scrollTop=keepScroll;
}
// 已渲染消息的索引:itemId -> DOM 节点。reconcile 只增不删,防 5s 轮询闪烁。
const _rendered = new Map();
let _optimisticSeq = 0;
let _chatGen = 0;
const RECALL_WINDOW_SEC = 120;

function _parseMsgTs(ts){
  if(ts==null||ts==='') return NaN;
  if(typeof ts==='number') return ts>1e12?ts:(ts*1000);
  const s=String(ts).trim();
  const ms=Date.parse(s.endsWith('Z')||/[+-]\d{2}:\d{2}$/.test(s)?s:s+'Z');
  return Number.isFinite(ms)?ms:NaN;
}
function _canRecall(m){
  if(!m||m.dir!=='me'||m.id==null) return false;
  if(m.kind && m.kind!=='text' && m.kind!=='other') return false;
  const ms=_parseMsgTs(m.ts);
  if(!Number.isFinite(ms)) return true; // 无时间戳时仍允许点,由服务端把关
  return (Date.now()-ms) <= RECALL_WINDOW_SEC*1000;
}
function _fmtClock(ts){
  const ms=_parseMsgTs(ts);
  if(!Number.isFinite(ms)) return '';
  const d=new Date(ms);
  const hh=String(d.getHours()).padStart(2,'0');
  const mm=String(d.getMinutes()).padStart(2,'0');
  return hh+':'+mm;
}
function _dayKey(ts){
  const ms=_parseMsgTs(ts);
  if(!Number.isFinite(ms)) return '';
  const d=new Date(ms);
  return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
}
function _dayLabel(ts){
  const ms=_parseMsgTs(ts);
  if(!Number.isFinite(ms)) return '';
  const d=new Date(ms), now=new Date();
  const key=_dayKey(ts);
  const today=_dayKey(Date.now());
  const yest=_dayKey(Date.now()-86400000);
  if(key===today) return '今天';
  if(key===yest) return '昨天';
  return d.getFullYear()+'/'+String(d.getMonth()+1).padStart(2,'0')+'/'+String(d.getDate()).padStart(2,'0');
}
function formatMsgBody(text){
  // 先整段转义,再把 http(s)/mixin 群邀请链回成可点 <a>
  let e=esc(text||'');
  e=e.replace(/(mixin:\/\/g\/[^\s<&]+)/gi, function(u){
    const safe=u.replace(/"/g,'&quot;');
    return '<a class="msg-link group-invite" href="'+safe+'" data-open="group" title="点击加入群聊">'+u+'</a>';
  });
  e=e.replace(/(https?:\/\/[^\s<&]+)/g, function(u){
    const safe=u.replace(/"/g,'&quot;');
    return '<a class="msg-link" href="'+safe+'" data-open="http" title="在系统浏览器打开">'+u+'</a>';
  });
  return e;
}
async function openExternalUrl(url){
  const u=String(url||'').trim();
  if(!/^https?:\/\//i.test(u)) return;
  // 1) Tauri 原生(需 ACL 放行 open_url;旧壳可能失败)
  const T=window.__TAURI__;
  if(T&&T.core&&T.core.invoke){
    try{ await T.core.invoke('open_url',{url:u}); return; }catch(e){ console.warn('open_url',e); }
  }
  // 2) 本机 Python 后端:cmd start / open / xdg-open(壳与浏览器都可用)
  try{
    const r=await api('/dm/api/open_external',{method:'POST',body:JSON.stringify({url:u})});
    if(r&&r.ok) return;
    if(r&&r.diagnosable) console.warn('open_external', r.diagnosable);
  }catch(e){ console.warn('open_external',e); }
  // 3) 最后兜底:复制链接并提示(WebView 禁止弹窗时至少能用)
  try{ if(navigator.clipboard&&navigator.clipboard.writeText) await navigator.clipboard.writeText(u); }catch(e){}
  alert('请在系统浏览器打开：\n'+u+(navigator.clipboard?'\n(已尝试复制到剪贴板)':''));
}
function handleGroupInviteClick(link){
  const p=parseGroupInviteLink(link);
  if(!p){ alert('无法解析群邀请链接'); return; }
  openGroupModal();
  const paste=document.getElementById('groupLinkPaste'); if(paste) paste.value=String(link||'');
  const roomEl=document.getElementById('groupRoom'); if(roomEl) roomEl.value=p.room;
  const invEl=document.getElementById('groupInvite'); if(invEl) invEl.value=p.key||'';
  const nameEl=document.getElementById('groupName');
  if(nameEl && !(nameEl.value||'').trim()) nameEl.value=window._activeUser||'';
  const msg=document.getElementById('groupMsg');
  if(msg){ msg.style.color='var(--ok)'; msg.textContent=p.key?'已填入群与密钥，确认昵称后点「进入群聊」':'已填入群（开放群），确认昵称后点「进入群聊」'; }
}
function onMsgLinkClick(ev){
  const a=ev.target&&ev.target.closest?ev.target.closest('a[data-open]'):null;
  if(!a) return;
  ev.preventDefault();
  ev.stopPropagation();
  const kind=a.getAttribute('data-open');
  const href=a.getAttribute('href')||'';
  if(kind==='http') openExternalUrl(href);
  else if(kind==='group') handleGroupInviteClick(href);
}
let _replyTo=null; // {id,text}
function setReplyTo(m){
  if(!m||m.id==null) return;
  if(cur&&cur.kind==='group'){ alert('群消息暂不支持引用回复'); return; }
  _replyTo={id:m.id, text:String(m.text||'').slice(0,160)};
  const bar=document.getElementById('replyBar');
  const txt=document.getElementById('replyBarTxt');
  if(txt) txt.textContent=_replyTo.text||('#'+_replyTo.id);
  if(bar) bar.classList.add('on');
  const inp=document.getElementById('in'); if(inp) inp.focus();
}
function clearReply(){
  _replyTo=null;
  const bar=document.getElementById('replyBar');
  if(bar) bar.classList.remove('on');
}
async function copyMsgText(text){
  const t=String(text||'');
  let ok=false;
  try{ if(navigator.clipboard&&navigator.clipboard.writeText){ await navigator.clipboard.writeText(t); ok=true; } }catch(e){}
  if(!ok){
    try{
      const ta=document.createElement('textarea');ta.value=t;document.body.appendChild(ta);ta.select();
      ok=document.execCommand('copy');ta.remove();
    }catch(e){ok=false;}
  }
  return ok;
}
function _attachMsgActions(node, m){
  if(!node||!m) return;
  if(m.id!=null) node.dataset.id=String(m.id);
  if(m.ts) node.dataset.ts=String(m.ts);
  node.dataset.text=m.text||'';
  node.dataset.dir=m.dir||'';
  let act=node.querySelector('.mact');
  if(!act){
    act=document.createElement('div');act.className='mact';
    const mk=(label,title,fn)=>{
      const b=document.createElement('button');b.type='button';b.textContent=label;b.title=title;
      b.onclick=(ev)=>{ev.stopPropagation(); fn();};
      return b;
    };
    act.appendChild(mk('复制','复制消息正文',async()=>{
      const ok=await copyMsgText(node.dataset.text||'');
      const b=[...act.querySelectorAll('button')].find(x=>x.textContent==='复制'||x.textContent==='已复制');
      if(b&&ok){b.textContent='已复制';setTimeout(()=>{b.textContent='复制';},900);}
    }));
    act.appendChild(mk('引用','引用这条消息回复',()=>{
      setReplyTo({id:node.dataset.id, text:node.dataset.text});
    }));
    const recallBtn=mk('撤回','发出后 2 分钟内可撤回并编辑重发(与微信/QQ 一致)',()=>recallMsg(node));
    recallBtn.dataset.role='recall';
    act.appendChild(recallBtn);
    node.appendChild(act);
  }
  const recallBtn=act.querySelector('button[data-role="recall"]');
  const canRecall=m.dir==='me' && m.id!=null && _canRecall(m);
  if(recallBtn){
    recallBtn.style.display=(m.dir==='me')?'':'none';
    recallBtn.disabled=!canRecall;
    recallBtn.style.opacity=canRecall?'1':'.35';
    recallBtn.style.visibility=(m.dir==='me'&&canRecall)?'':'hidden';
  }
  node.onclick=(ev)=>{
    if(ev.target.closest && (ev.target.closest('.mact')||ev.target.closest('a')||ev.target.closest('.qref'))) return;
    node.classList.add('show-act');
    setTimeout(()=>node.classList.remove('show-act'),2500);
  };
}
async function recallMsg(node){
  if(!cur||cur.kind==='group'){ alert('群消息暂不支持协议撤回'); return; }
  const id=parseInt(node.dataset.id||'0',10);
  if(!id){ alert('消息尚未确认,稍后再试'); return; }
  if(!_canRecall({dir:'me',id,ts:node.dataset.ts,kind:'text'})){
    alert('已超过 2 分钟撤回时限(与微信/QQ 一致)'); return;
  }
  const text=node.dataset.text||node.getAttribute('data-text')||'';
  const btn=node.querySelector('.mact button[data-role="recall"]')||node.querySelector('.mact button');
  if(btn){btn.disabled=true;btn.textContent='撤回中…';}
  const r=await api('/dm/api/delete_message',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id),item_id:id,edit_resend:true})});
  if(!r.ok){
    if(btn){btn.disabled=false;btn.textContent='撤回';}
    alert(r.diagnosable||r.error||'撤回失败');
    return;
  }
  // 从索引与 DOM 移除
  _rendered.delete('srv_'+id);
  for(const [k,v] of _rendered){
    if(k.indexOf('txt_me_'+text+'_')===0 && v===node){ _rendered.delete(k); break; }
  }
  const box=document.getElementById('msgs');
  const tip=document.createElement('div');tip.className='sys';
  tip.textContent='已撤回 · 内容已回到输入框,可编辑后重发';
  node.replaceWith(tip);
  // 回填输入框(若已有未发草稿则追加换行)
  const inp=document.getElementById('in');
  const recalled=(r.output&&r.output.text!=null)?r.output.text:text;
  if(inp){
    const curVal=(inp.value||'').trim();
    inp.value=curVal?(curVal+'\n'+recalled):recalled;
    inp.focus();
    try{inp.setSelectionRange(inp.value.length,inp.value.length);}catch(e){}
    persistDraft();
  }
}

function _msgNode(m){
  if(m.kind==='manifest'){
    const d=document.createElement('div');d.className='m manifest';
    d.textContent='[签名清单] '+m.text.slice(0,80)+'…';return d;
  }
  const d=document.createElement('div');
  d.className='m '+(m.dir==='me'?'me':'them');
  if(m.quote && (m.quote.text||m.quote.id)){
    const q=document.createElement('div');q.className='qref';
    q.textContent=(m.quote.text||('#'+m.quote.id));
    q.title='跳到被引用消息';
    q.onclick=(ev)=>{
      ev.stopPropagation();
      if(m.quote.id==null)return;
      const t=document.querySelector('#msgs .m[data-id="'+String(m.quote.id)+'"]');
      if(t){ t.scrollIntoView({block:'center',behavior:'smooth'}); t.classList.add('hit'); setTimeout(()=>t.classList.remove('hit'),1200); }
    };
    d.appendChild(q);
  }
  const body=document.createElement('div');body.className='mbody';
  body.innerHTML=formatMsgBody(m.text||'');
  d.appendChild(body);
  const clock=_fmtClock(m.ts);
  if(clock){
    const ft=document.createElement('div');ft.className='mfoot';
    if(m.dir!=='me') ft.style.justifyContent='flex-start';
    const mt=document.createElement('span');mt.className='mts';mt.textContent=clock;ft.appendChild(mt);
    d.appendChild(ft);
  }
  _attachMsgActions(d, m);
  const ttlN=parseInt(m.ttl||0,10)||0;
  if(ttlN>0 || m.delete_at) attachTimedUi(d, Object.assign({}, m, {ttl:ttlN}));
  return d;
}
function _appendDaySep(box, ts, lastDay){
  const key=_dayKey(ts);
  if(!key||key===lastDay) return lastDay;
  const sep=document.createElement('div');sep.className='daysep';sep.textContent=_dayLabel(ts);
  box.appendChild(sep);
  return key;
}

async function openChat(ct, isRefresh){
  // 响铃期间不轮询重渲染聊天区(用户手动点击仍允许:此时无来电模态或用户已明确要切换)
  if(isRefresh && document.querySelector('.incomingCallModal'))return;
  let gen=_chatGen;
  if(!isRefresh){
    persistDraft();
    clearReply();
    toggleChatSearch(false);
    pauseGroupSession();
    try{ _syncGroupPool(); }catch(e){}
    gen=++_chatGen;
  }
  ct.kind='dm';
  cur=ct;
  clearUnread('dm', ct.contact_id);
  renderSessionList();
  const gHint=(isJoinedRoomBg(gState.room))
    ?' · 仍留在群「'+gState.room+'」后台（点「离开群」才退群）':'';
  setCtx('私信 · '+(ct.display_name||ct.contact_id)+gHint);
  const head=document.getElementById('chatHead');
  if(head){head.classList.add('on');document.getElementById('chatTitle').textContent=ct.display_name||('联系人'+ct.contact_id);document.getElementById('chatSub').textContent='E2E 私信';document.getElementById('groupMembersBtn').style.display='none';const gvb=document.getElementById('groupVoiceBtn');if(gvb)gvb.style.display='none';const glb=document.getElementById('groupLeaveBtn');if(glb)glb.style.display='none';}
  _setChatBadge('dm',ct.contact_id,ct.display_name||('联系人'+ct.contact_id));
  _gvShowHeadPlan(false);
  hideTaskRail();
  setComposerMode('dm');
  document.getElementById('in').disabled=false;
  if(!isRefresh) restoreDraft();
  let r;
  try{ r=await api('/dm/api/history?contact='+encodeURIComponent(ct.contact_id)); }
  catch(e){ if(!isRefresh){if(gen!==_chatGen)return; const box=document.getElementById('msgs');box.innerHTML='<div class="sys">加载失败:'+esc(e)+'</div>';} return; }
  if(gen!==_chatGen) return; // 已切走,丢弃过期历史
  if(!r.ok){
    if(!isRefresh){const box=document.getElementById('msgs');box.innerHTML='<div class="sys">'+esc(r.error||'加载失败')+'</div>';}
    return;
  }
  // 刷新轮询:确认仍在同一会话
  if(isRefresh && !(cur&&cur.kind!=='group'&&cur.contact_id===ct.contact_id)) return;
  const box=document.getElementById('msgs');
  const nearBottom = (box.scrollHeight - box.scrollTop - box.clientHeight) < 120;
  // 首次打开:清空重建;之后 reconcile(只追加新消息,不重排不闪烁)
  if(!isRefresh){ box.innerHTML=''; _rendered.clear(); }
  let _newThem=false;
  let _lastDay='';
  // 会话默认有效期提示:本端下拉框是 localStorage,与 SimpleX 联系人级偏好可能不一致。
  try{
    const msgs0=r.output.messages||[];
    const lastTimed=[...msgs0].reverse().find(m=>(parseInt(m.ttl||0,10)||0)>0 || m.delete_at);
    const sub0=document.getElementById('chatSub');
    if(sub0){
      if(lastTimed){
        const ttlN=parseInt(lastTimed.ttl||0,10)||0;
        sub0.textContent='E2E 私信 · 历史含阅后即焚'+(ttlN>0?('('+ttlN+'秒)'):'')+'，有效期以实际消息为准';
      }else{
        sub0.textContent='E2E 私信 · 不过期';
      }
    }
  }catch(e){}
  (r.output.messages||[]).forEach(m=>{
    // 服务端消息只按 itemId 去重(itemId 是唯一权威)。
    if(m.id!=null && _rendered.has('srv_'+m.id)) return;
    if(isRefresh && m.dir==='them') _newThem=true;
    let optKey='', existing=null;
    if(m.dir==='me'){
      for(const [k,v] of _rendered){
        if(k.indexOf('txt_me_'+m.text+'_')===0 && v.getAttribute && v.getAttribute('data-opt')==='1'){
          optKey=k; existing=v; break;
        }
      }
    }
    if(existing){
      _rendered.delete(optKey);
      if(m.id!=null){
        _rendered.set('srv_'+m.id, existing);
        existing.removeAttribute('data-opt');
        _attachMsgActions(existing, m);
        const ttlN=parseInt(m.ttl||0,10)||0;
        if(ttlN>0 || m.delete_at) attachTimedUi(existing, Object.assign({}, m, {ttl:ttlN}));
      }
      return;
    }
    if(!isRefresh) _lastDay=_appendDaySep(box, m.ts, _lastDay);
    const node=_msgNode(m);
    node.dataset.key = m.id!=null ? ('srv_'+m.id) : ('msg_'+(m.ts||Math.random()));
    box.appendChild(node);
    if(m.id!=null) _rendered.set('srv_'+m.id, node);
    // 注意:此处不再 _rendered.set('txt_'+dir+'_'+text, node)
  });
  // 待下载文件(托管站 ALLOW_FILES=false 时不展示,亦不触发落盘下载)
  if(ALLOW_FILES){
    (r.output.incoming_files||[]).forEach(f=>{
      const fk='file_'+f.file_id;
      if(_rendered.has(fk))return;
      const card=fileCard(ct,f);card.dataset.key=fk;box.appendChild(card);_rendered.set(fk,card);
    });
  }
  // 反轰炸静音条
  const flood=r.output.flood||{};
  let ban=document.getElementById('floodBanner');
  if(flood.muted){
    if(!ban){ban=document.createElement('div');ban.id='floodBanner';ban.className='sys';ban.style.cssText='position:sticky;top:0;background:#fff8e6;border:1px solid #e6c869;color:#7a5a12;padding:8px 10px;border-radius:8px;margin:6px 10px;z-index:2';box.prepend(ban);}
    const left=Math.max(0,Math.ceil(((flood.muted_until||0)*1000-Date.now())/1000));
    ban.textContent='已静音密集来信约 '+left+' 秒。可点「忽略并删除」彻底拒收。'+(flood.auto_muted?' (刚触发)':'');
  }else if(ban){ban.remove();}
  if(isRefresh && _newThem){
    const lastThem=(r.output.messages||[]).filter(m=>m.dir==='them').slice(-1)[0];
    playIncoming('dm', lastThem&&lastThem.text, {sessionKey:'dm:'+ct.contact_id, contact_id:ct.contact_id});
    // 当前会话正在看:清未读;new_inbound 仅作 agent 事件,不叠角标
    clearUnread('dm', ct.contact_id);
  }
  if(nearBottom||!isRefresh) box.scrollTop=box.scrollHeight;
  // 会话切换后若搜索条仍开着,对新消息列表重跑
  const sw=document.getElementById('chatSearchWrap');
  if(sw&&sw.classList.contains('on')) runChatSearch();
}
function fileCard(ct,f){
  const d=document.createElement('div');d.className='fmsg';
  d.innerHTML='<div class="fname">📎 '+esc(f.file_name||'文件')+'</div>';
  // 渲染时文件尚未下载,绝不 verify(否则在下载目录匹配到旧同名/同 hash 文件会误报"校验失败");
  // 先挂中性徽标"下载后校验",只在下载成功后(onclick 内)才真正 verifyBadge。
  const vb=document.createElement('span');vb.className='vbadge pending';vb.textContent='下载后校验';d.appendChild(vb);
  const btn=document.createElement('button');btn.textContent='下载';d.appendChild(btn);
  btn.onclick=async()=>{
    if(!ALLOW_FILES){alert('托管密信未开放文件传输(VPS 不做文件保存)。');return;}
    btn.disabled=true;btn.textContent='下载中…';
    const rr=await api('/dm/api/receive_file',{method:'POST',body:JSON.stringify({file_id:f.file_id})});
    btn.textContent=rr.ok?'已下载':'失败';
    const out=rr.output||{};
    if(rr.ok&&(out.display_path||out.saved_path)){
      const loc=document.createElement('div');
      loc.style.cssText='font-size:11.5px;color:var(--dim);margin-top:4px;word-break:break-all';
      const sz=out.size?(' · '+(out.size/1024).toFixed(1)+' KiB'):'';
      const hs=out.sha256?('\nSHA-256 '+out.sha256.slice(0,16)+'…'):'';
      loc.textContent='已存到 '+(out.display_path||out.saved_path)+sz+hs;
      loc.style.whiteSpace='pre-line';
      d.appendChild(loc);
    }else if(!rr.ok){
      const err=document.createElement('div');
      err.style.cssText='font-size:11.5px;color:var(--bad);margin-top:4px';
      err.textContent='下载失败:'+(rr.error||rr.diagnosable||'未知错误');
      d.appendChild(err);
    }
    if(rr.ok) verifyBadge(ct,f.file_name,vb,(out.display_path||out.saved_path||''));
  };
  return d;
}
async function verifyBadge(ct,fname,el,path){
  el.className='vbadge pending';el.textContent='校验中…';
  const v=await api('/dm/api/verify_file?contact='+encodeURIComponent(ct.contact_id)+'&file_name='+encodeURIComponent(fname)+(path?('&path='+encodeURIComponent(path)):''));
  const sender='✓ 已验证来自 '+(v.output&&v.output.sender||'对方');
  if(v.ok&&v.output&&v.output.verified){
    // 已验真:若带 ℹ 合法换钥提示,作为中性说明附带(标题),不当作告警公钥变更。
    el.className='vbadge ok';el.textContent=sender;
    if(v.output.alert) el.title=v.output.alert;
  }
  else if(v.ok&&v.output&&v.output.alert){el.className='vbadge bad';el.textContent='⚠ 公钥变更';el.title=v.output.alert;}
  else if(v.ok&&v.output){el.className='vbadge bad';el.textContent='✗ 校验失败';el.title=v.diagnosable||'';}
  else{el.className='vbadge pending';el.textContent='无签名';el.title=(v.diagnosable||v.error||'');}
}
function setComposerMode(mode){
  const isGroup=mode==='group';
  ['callBtn','videoBtn','ttlSel'].forEach(id=>{const el=document.getElementById(id);if(el)el.style.display=isGroup?'none':'';});
  // 群聊不开放内嵌附件/发图(按钮曾指向未实现函数);私信仍用选文件
  const ab=document.getElementById('attachBtn'); if(ab) ab.style.display=isGroup?'none':'';
  const panel=document.getElementById('attach'); if(isGroup&&panel) panel.style.display='none';
  const fileBtn=document.getElementById('attachFileBtn');
  const fpath=document.getElementById('fpath');
  const fsigned=document.getElementById('fsignedLab');
  const sendBtn=document.getElementById('attachSendBtn');
  const dlRow=document.getElementById('attachDlRow');
  const gHint=document.getElementById('attachGroupHint');
  if(fileBtn) fileBtn.style.display=isGroup?'none':'';
  if(fpath) fpath.style.display=isGroup?'none':'';
  if(fsigned) fsigned.style.display=isGroup?'none':'';
  if(sendBtn) sendBtn.style.display=isGroup?'none':'';
  if(dlRow) dlRow.style.display=isGroup?'none':'flex';
  if(gHint) gHint.style.display='none';
  const inp=document.getElementById('in');
  if(inp)inp.placeholder=isGroup?'发群消息…（图片请贴网盘链接或语音投屏）':'发 E2E 加密消息…';
  const sb=document.getElementById('chatSearchBtn');
  if(sb) sb.style.display=cur?'':'none';
}
function draftKey(){
  if(!cur) return '';
  if(cur.kind==='group') return 'g:'+cur.room;
  return 'd:'+String(cur.contact_id);
}
function loadDrafts(){try{return JSON.parse(localStorage.getItem('composer_drafts')||'{}');}catch(e){return{};}}
function saveDrafts(m){localStorage.setItem('composer_drafts',JSON.stringify(m));}
let _draftListTimer=null;
function persistDraft(){
  const inp=document.getElementById('in'); if(!inp)return;
  const k=draftKey(); if(!k)return;
  const m=loadDrafts();
  const v=(inp.value||'');
  if(v.trim()) m[k]=v; else delete m[k];
  saveDrafts(m);
  // 列表预览轻量刷新(防每次按键整表重绘过猛)
  if(_draftListTimer) clearTimeout(_draftListTimer);
  _draftListTimer=setTimeout(()=>{ try{renderSessionList();}catch(e){} }, 280);
}
function restoreDraft(){
  const inp=document.getElementById('in'); if(!inp)return;
  const k=draftKey();
  const m=loadDrafts();
  inp.value=(k&&m[k])?m[k]:'';
}
let _chatHits=[]; let _chatHitIdx=-1;
function toggleChatSearch(force){
  const wrap=document.getElementById('chatSearchWrap');
  if(!wrap)return;
  const open=force===false?false:(force===true?true: !wrap.classList.contains('on'));
  wrap.classList.toggle('on', open);
  if(!open){
    clearChatHighlights();
    const s=document.getElementById('chatSearch'); if(s)s.value='';
    const meta=document.getElementById('chatSearchMeta'); if(meta)meta.textContent='';
    return;
  }
  const s=document.getElementById('chatSearch');
  if(s){s.focus(); runChatSearch();}
}
function clearChatHighlights(){
  document.querySelectorAll('#msgs .m.hit').forEach(el=>el.classList.remove('hit'));
  document.querySelectorAll('#msgs .m mark').forEach(m=>{
    const p=m.parentNode; if(!p)return;
    p.replaceChild(document.createTextNode(m.textContent), m);
    p.normalize();
  });
  _chatHits=[]; _chatHitIdx=-1;
}
function _msgPlainText(el){
  if(!el) return '';
  // 去掉发送者名行(群对方气泡第一子节点常为名字)
  if(el.classList.contains('them') && el.children.length){
    const parts=[...el.childNodes].map(n=>n.nodeType===3?n.textContent:(n.tagName==='MARK'?n.textContent: (n.style&&n.style.fontSize==='11px'?'':n.textContent||'')));
    return parts.join('').trim();
  }
  return (el.innerText||el.textContent||'').trim();
}
function runChatSearch(){
  const q=((document.getElementById('chatSearch')||{}).value||'').trim().toLowerCase();
  clearChatHighlights();
  const meta=document.getElementById('chatSearchMeta');
  if(!q){ if(meta)meta.textContent=''; return; }
  const nodes=[...document.querySelectorAll('#msgs .m.me, #msgs .m.them')];
  _chatHits=[];
  nodes.forEach(el=>{
    const plain=_msgPlainText(el).toLowerCase();
    if(plain.indexOf(q)<0) return;
    el.classList.add('hit');
    _chatHits.push(el);
    // 简单高亮:在文本节点里包 mark(仅叶子文本)
    _highlightEl(el, q);
  });
  if(meta) meta.textContent=_chatHits.length?('1/'+_chatHits.length):'无';
  if(_chatHits.length){ _chatHitIdx=0; _focusHit(0); }
}
function _highlightEl(el, q){
  const walk=(node)=>{
    if(node.nodeType===3){
      const t=node.textContent; const low=t.toLowerCase(); const i=low.indexOf(q);
      if(i<0) return;
      const before=t.slice(0,i), mid=t.slice(i,i+q.length), after=t.slice(i+q.length);
      const frag=document.createDocumentFragment();
      if(before) frag.appendChild(document.createTextNode(before));
      const mk=document.createElement('mark'); mk.textContent=mid; frag.appendChild(mk);
      if(after) frag.appendChild(document.createTextNode(after));
      node.parentNode.replaceChild(frag, node);
      return;
    }
    if(node.nodeType===1 && node.tagName!=='MARK'){
      [...node.childNodes].forEach(walk);
    }
  };
  walk(el);
}
function _focusHit(i){
  if(!_chatHits.length)return;
  _chatHitIdx=(i+_chatHits.length)%_chatHits.length;
  _chatHits.forEach((el,n)=>el.style.outlineWidth=(n===_chatHitIdx?'2px':'1px'));
  const el=_chatHits[_chatHitIdx];
  el.scrollIntoView({block:'center',behavior:'smooth'});
  const meta=document.getElementById('chatSearchMeta');
  if(meta) meta.textContent=(_chatHitIdx+1)+'/'+_chatHits.length;
}
function chatSearchNav(dir){ if(!_chatHits.length) return; _focusHit(_chatHitIdx+dir); }
function chatSearchKey(ev){
  if(ev.key==='Enter'){ ev.preventDefault(); chatSearchNav(ev.shiftKey?-1:1); }
  if(ev.key==='Escape'){ toggleChatSearch(false); }
}
function buildGroupInviteLink(room, key){
  const r=encodeURIComponent(String(room||'').trim());
  if(!r) return '';
  const k=String(key||'').trim();
  return k ? ('mixin://g/'+r+'#k='+encodeURIComponent(k)) : ('mixin://g/'+r);
}
function parseGroupInviteLink(raw){
  const s=String(raw||'').trim();
  if(!s) return null;
  // mixin://g/room#k=key  |  mixin://g/room?k=key  |  /g/room#k=  |  纯群名
  let room='', key='';
  try{
    if(/^mixin:\/\/g\//i.test(s) || /^https?:\/\//i.test(s) || s.startsWith('/g/')){
      const u=s.replace(/^mixin:/i,'https:').replace(/^\/g\//,'https://x/g/');
      const url=new URL(u.includes('://')?u:('https://x'+u));
      const parts=url.pathname.split('/').filter(Boolean);
      const gi=parts.indexOf('g');
      room=decodeURIComponent(parts[gi>=0?gi+1:parts.length-1]||'');
      key=url.searchParams.get('k')||'';
      if(!key && url.hash){
        const h=url.hash.replace(/^#/,'');
        if(h.startsWith('k=')) key=decodeURIComponent(h.slice(2));
        else{
          const m=h.match(/(?:^|&)k=([^&]*)/);
          if(m) key=decodeURIComponent(m[1]);
        }
      }
    }else if(s.includes('#k=')||s.includes('?k=')){
      const m=s.match(/^([^?#]+)(?:\?[^#]*)?(?:#k=([^&]*))?/i);
      if(m){room=m[1].replace(/^.*\//,''); key=m[2]?decodeURIComponent(m[2]):'';}
      const qm=s.match(/[?&]k=([^&#]*)/);
      if(qm) key=decodeURIComponent(qm[1]);
    }
  }catch(e){return null;}
  room=(room||'').trim();
  if(!room) return null;
  return {room, key:(key||'').trim()};
}
function parseGroupInvitePaste(){
  const raw=((document.getElementById('groupLinkPaste')||{}).value||'').trim();
  if(!raw)return;
  const p=parseGroupInviteLink(raw);
  if(!p)return;
  const roomEl=document.getElementById('groupRoom');
  const invEl=document.getElementById('groupInvite');
  if(roomEl) roomEl.value=p.room;
  if(invEl) invEl.value=p.key||'';
  const msg=document.getElementById('groupMsg');
  if(msg){msg.style.color='var(--ok)';msg.textContent=p.key?'已解析群与进群密码':'已解析群（开放群）';}
}
function loadRoomInviteKeys(){try{return JSON.parse(localStorage.getItem('chatroom_invite_keys')||'{}');}catch(e){return{};}}
function saveRoomInviteKey(room,key){
  const m=loadRoomInviteKeys();
  if(key) m[room]=key; else delete m[room];
  localStorage.setItem('chatroom_invite_keys',JSON.stringify(m));
}
function openGroupModal(){
  closeMoreMenu();
  const m=document.getElementById('groupModal');
  if(!m)return;
  const nameEl=document.getElementById('groupName');
  if(nameEl && !nameEl.value) nameEl.value=window._activeUser||'';
  const paste=document.getElementById('groupLinkPaste'); if(paste) paste.value='';
  document.getElementById('groupMsg').textContent='';
  m.style.display='flex';
}
function closeGroupModal(){const m=document.getElementById('groupModal');if(m)m.style.display='none';}
const GROUP_LIMITS={room:32, name:24, invite:64};
function _clipStr(s, n){ s=String(s||''); return s.length>n?s.slice(0,n):s; }
function createNewGroupFromModal(){
  // A5: 新建群自动加 6 hex 随机后缀(防常见群名被抢注/被猜);之后用「复制邀请链接」拉人。
  // 粘贴邀请链接进入 / 输入已有开放群名仍走 joinGroupFromModal(不加后缀)。
  try{
    const el=document.getElementById('groupRoom');
    let base=_clipStr(((el&&el.value)||'').trim(), GROUP_LIMITS.room) || 'group';
    let sfx='';
    try{
      const b=crypto.getRandomValues(new Uint8Array(3));
      sfx=Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join('');
    }catch(e){ sfx=Math.random().toString(16).slice(2,8); }
    if(el) el.value=_clipStr(base, GROUP_LIMITS.room-7)+'-'+sfx;
    const inv=document.getElementById('groupInvite'); if(inv) inv.value='';
    const p=document.getElementById('groupLinkPaste'); if(p) p.value='';
    joinGroupFromModal();
  }catch(e){ alert('新建群失败:'+e); }
}
async function joinGroupFromModal(){
  parseGroupInvitePaste();
  const room=_clipStr((document.getElementById('groupRoom').value||'').trim(), GROUP_LIMITS.room);
  const name=_clipStr((document.getElementById('groupName').value||'').trim(), GROUP_LIMITS.name);
  const invite=_clipStr((document.getElementById('groupInvite').value||'').trim(), GROUP_LIMITS.invite);
  document.getElementById('groupRoom').value=room;
  document.getElementById('groupName').value=name;
  document.getElementById('groupInvite').value=invite;
  const msg=document.getElementById('groupMsg');
  if(!room||!name){msg.textContent='群名与显示名都要填（或先粘贴邀请链接）';msg.style.color='var(--bad)';return;}
  msg.textContent='连接中…';msg.style.color='var(--dim)';
  try{
    await ensureGroupIdentity();
    gState.displayName=name;
    try{ window._activeUser=_clipStr(name, GROUP_LIMITS.name); }catch(e){}
    gState.pendingInvite=invite;
    upsertGroupRoom(room);
    closeGroupModal();
    await openGroupChat(room);
  }catch(e){
    msg.textContent='失败: '+e;msg.style.color='var(--bad)';
  }
}
function leaveCurrentGroup(){
  if(!cur||cur.kind!=='group'){alert('当前不是群会话');return;}
  const room=cur.room;
  if(gvState.active && gvState.chatRoom===room) leaveGroupVoice();
  gState.connGen++;
  _closeGroupWs(false); // 显式离开：发 leave，服务端立即移除成员
  unmarkJoinedRoom(room);
  _closeBgGroup(room,'leave');
  gState.room='';gState.pendingRoom='';gState.members={};
  const list=loadGroupRooms().filter(x=>x.room!==room);saveGroupRooms(list);
  cur=null;renderSessionList();
  document.getElementById('chatHead').classList.remove('on');
  _setChatBadge('','','');
  const gvb=document.getElementById('groupVoiceBtn'); if(gvb) gvb.style.display='none';
  const glb=document.getElementById('groupLeaveBtn'); if(glb) glb.style.display='none';
  _gvShowHeadPlan(false);
  hideTaskRail();
  document.getElementById('msgs').innerHTML='<div id="empty"><div>已离开群「'+esc(room)+'」</div></div>';
  setCtx('私信 · 本机');setComposerMode('dm');
  try{ _syncGroupPool(); }catch(e){}
}
function toggleGroupMembers(force){
  const d=document.getElementById('groupMembersDrawer');
  if(!d)return;
  const open=force===false?false:(force===true?true:d.style.display==='none');
  d.style.display=open?'block':'none';
  if(open){
    renderGroupMembers();
    try{ loadGroupCollabPanel(); }catch(e){}
  }
}
function renderGroupMembers(){
  const list=Object.values(gState.members||{});
  const amOwner=!!(gState.id&&gState.owner&&gState.id.user_id===gState.owner);
  const cap=(typeof GROUP_MAX_MEMBERS==='number'&&GROUP_MAX_MEMBERS>0)?GROUP_MAX_MEMBERS:30;
  const enMem=(typeof LANG!=='undefined' && LANG==='en');
  document.getElementById('gMemCount').textContent='('+list.length+'/'+cap+')'+(amOwner?(enMem?' · you are owner':(' · '+t('你是群主'))):'');
  const tools=document.getElementById('gOwnerTools');
  if(tools) tools.style.display=amOwner?'block':'none';
  const st=document.getElementById('gInviteState');
  if(st) st.textContent=gState.hasInvite?t('(已设密码)'):t('(无密码)');
  document.getElementById('gMemList').innerHTML=list.map(m=>{
    const uid=m.user_id;
    const muted=gState.muted.has(uid)||m.muted;
    const isMe=gState.id&&uid===gState.id.user_id;
    const isOwner=uid===gState.owner;
    let acts='';
    if(amOwner&&!isMe){
      acts='<span style="display:flex;gap:4px;flex-wrap:wrap">'
        +(muted
          ?'<button type="button" data-act="unmute" data-uid="'+esc(uid)+'" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:var(--panel);cursor:pointer">解禁</button>'
          :'<button type="button" data-act="mute" data-uid="'+esc(uid)+'" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:var(--panel);cursor:pointer">禁言</button>')
        +'<button type="button" data-act="kick" data-uid="'+esc(uid)+'" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--bad);color:var(--bad);background:var(--panel);cursor:pointer">踢出</button>'
        +'<button type="button" data-act="transfer" data-uid="'+esc(uid)+'" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--acc);color:var(--acc);background:var(--panel);cursor:pointer">转让群主</button>'
        +'</span>';
    }
    return '<div style="padding:8px 0;border-bottom:1px solid var(--line);font-size:13px;display:flex;flex-direction:column;gap:4px">'
      +'<div>'+esc(m.display_name||uid)
      +(isOwner?' · 群主':'')+(isMe?' · 我':'')+(muted?' · 禁言':'')
      +(m.online?' · 在线':' · 离线')+'</div>'
      +'<div style="font-size:11px;color:var(--dim);font-family:var(--font-mono)">id '+esc(uid)
      +' · <a href="javascript:void(0)" data-at="'+esc(m.display_name||uid)+'" style="color:var(--teal)">@TA</a></div>'
      +acts+'</div>';
  }).join('')||'<div style="color:var(--dim);font-size:12px">暂无成员</div>';
  document.getElementById('gMemList').querySelectorAll('a[data-at]').forEach(a=>{
    a.onclick=(ev)=>{ev.preventDefault(); const t=a.getAttribute('data-at')||''; const inp=document.getElementById('in'); if(inp&&t){ inp.value=(inp.value?inp.value+' ':'')+'@'+t+' '; inp.focus(); toggleGroupMembers(false); }};
  });
  document.getElementById('gMemList').querySelectorAll('button[data-act]').forEach(btn=>{
    btn.onclick=()=>groupAdminAct(btn.getAttribute('data-act'),btn.getAttribute('data-uid'));
  });
  const bw=document.getElementById('gBannedWrap');
  const bl=document.getElementById('gBannedList');
  if(bw&&bl){
    const bans=Array.isArray(gState.banned)?gState.banned:[];
    const showBans=amOwner&&bans.length>0;
    bw.style.display=showBans?'block':'none';
    bl.innerHTML=showBans?bans.map(b=>{
      const buid=b.user_id||'';
      return '<div style="padding:6px 0;border-bottom:1px solid var(--line);font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:6px">'
        +'<span>'+esc(b.display_name||buid)+' <span style="color:var(--dim);font-family:var(--font-mono);font-size:11px">id '+esc(buid)+'</span></span>'
        +'<button type="button" data-act="unban" data-uid="'+esc(buid)+'" style="font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--teal);color:var(--teal);background:var(--panel);cursor:pointer">解封</button></div>';
    }).join(''):'';
    bl.querySelectorAll('button[data-act]').forEach(btn=>{
      btn.onclick=()=>groupAdminAct(btn.getAttribute('data-act'),btn.getAttribute('data-uid'));
    });
  }
  try{ loadGroupCollabPanel(); }catch(e){}
}
function _collabRoleChip(label, value, tone){
  const colors={teal:'var(--teal)',copper:'var(--copper)',dim:'var(--dim)',ok:'var(--ok)'};
  const c=colors[tone]||colors.dim;
  return '<span style="display:inline-flex;align-items:center;gap:4px;font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid '+c+';color:'+c+';background:#fff">'
    +'<span style="opacity:.75">'+esc(label)+'</span><b style="font-weight:600">'+esc(value)+'</b></span>';
}
async function loadGroupCollabPanel(){
  const sum=document.getElementById('gCollabSummary');
  const snap=document.getElementById('gCollabRolesSnap');
  const empty=document.getElementById('gCollabEmpty');
  const rolesEdit=document.getElementById('gCollabRolesEdit');
  const saveBtn=document.getElementById('gCollabSaveRoles');
  const msg=document.getElementById('gCollabMsg');
  const room=gState.room||'';
  if(!room){ if(sum) sum.textContent='未在群中'; return; }
  try{
    const r=await api('/dm/api/collab?room='+encodeURIComponent(room));
    if(!r||!r.ok){ if(sum) sum.textContent=(r&&(r.diagnosable||r.error))||'读取失败'; return; }
    const o=r.output||{}; _collabCache=o;
    const pol=o.mention_policy||{};
    const rc=o.room_closer||{};
    const seats=o.seats||[];
    const st=o.room_status||{};
    const activeN=st.active_count!=null?st.active_count:((st.active_tasks||[]).length||0);
    const closerLabel=rc.seat_id
      ? (rc.seat_id+(rc.seat&&rc.seat.display_name?(' · '+rc.seat.display_name):''))
      : ('默认 '+(rc.closer_slot||'lead'));
    const reviewerLabel=pol.reviewer_seat_id||'未指定';
    if(snap){
      snap.innerHTML=_collabRoleChip('closer', closerLabel, 'teal')
        +_collabRoleChip('审查', reviewerLabel, pol.reviewer_seat_id?'copper':'dim')
        +_collabRoleChip('任务', String(activeN), activeN?'ok':'dim')
        +_collabRoleChip('席位', String(seats.length), seats.length?'teal':'dim');
    }
    const noSeats=!seats.length;
    if(empty) empty.style.display=noSeats?'block':'none';
    if(rolesEdit) rolesEdit.style.display=noSeats?'none':'flex';
    if(saveBtn) saveBtn.style.display=noSeats?'none':'inline-block';
    if(sum){
      const rpid=o.resolved_pack_id||o.active_pack_id||'';
      const src=o.pack_source||'hub';
      if(noSeats){
        sum.innerHTML='Pack <b>'+esc(rpid)+'</b>'+(src==='room'?'（群）':'（hub）')+' · 尚未登记席位';
      }else{
        sum.innerHTML='Pack <b>'+esc(rpid)+'</b>'+(src==='room'?' · 群卡':' · hub')
          +(pol.lead_only_agent_dispatch?' · lead_only':'')
          +'<br><span style="font-size:11px">@派活；不同「目标:」可并行；阻塞点「解阻」。正文写「新开任务」强制新开。</span>';
      }
    }
    _fillSeatSelect(document.getElementById('gCloserSel'), seats, pol.closer_seat_id||'');
    _fillSeatSelect(document.getElementById('gReviewerSel'), seats, pol.reviewer_seat_id||'');
    _fillPackSelect(document.getElementById('gRoomPackSel'), o.packs||[], pol.pack_id||'', o.active_pack_id||'');
    const tc=document.getElementById('gTaskCount');
    if(tc) tc.textContent=activeN?('· '+activeN):'（无）';
    renderGroupTaskList(st);
    try{ renderTaskRail(st); }catch(e){}
    if(msg) msg.textContent='';
  }catch(e){ if(sum) sum.textContent=String(e); }
}
function _fillPackSelect(sel, packs, selected, hubId){
  if(!sel) return;
  // 只列真实流程卡（不再插入空选项）
  const cur=selected||hubId||'';
  sel.innerHTML='';
  const list=packs||[];
  if(!list.length){
    const opt=document.createElement('option');
    opt.value=''; opt.textContent='(无流程卡)';
    sel.appendChild(opt);
    return;
  }
  list.forEach(p=>{
    const opt=document.createElement('option');
    opt.value=p.id||'';
    opt.textContent=(p.title||p.id||'')+(p.version?(' v'+p.version):'');
    if(opt.value===cur) opt.selected=true;
    sel.appendChild(opt);
  });
  if(cur && !list.some(p=>(p.id||'')===cur)){
    // 选中项不在列表时回落第一项
    sel.selectedIndex=0;
  }
}
var _TASK_ST_LABEL={open:'待开始',in_progress:'进行中',awaiting_human:'待拍板',awaiting_review:'待验收',accepted:'已验收',blocked:'阻塞',cancelled:'已取消'};
var _TASK_ST_COLOR={open:'var(--dim)',in_progress:'var(--acc)',awaiting_human:'var(--copper)',awaiting_review:'var(--copper)',accepted:'var(--ok)',blocked:'var(--bad)',cancelled:'var(--dim)'};
var _taskRailCache={room:'',tasks:[]};
function _escq(s){return esc(String(s==null?'':s)).replace(/"/g,'&quot;');}
function _taskChipHtml(t){
  const stt=String(t.status||'open');
  const label=_TASK_ST_LABEL[stt]||stt;
  const color=_TASK_ST_COLOR[stt]||'var(--txt)';
  const who=t.assignee_seat_id||t.assignee_slot||'未指派';
  const goalRaw=String(t.goal||t.source_text||'(无目标)');
  const tip=_escq(label+' · '+who+'\n'+goalRaw.slice(0,160)+'\n点击打开成员抽屉操作');
  const id=_escq(t.task_id||'');
  return '<button type="button" class="task-chip" title="'+tip+'" data-task-id="'+id+'" data-task-open="1">'
    +'<span class="tc-st" style="color:'+color+'">'+esc(label)+'</span>'
    +'<span class="tc-goal">'+esc(goalRaw.slice(0,28))+'</span>'
    +'<span class="tc-who">'+esc(String(who).slice(0,16))+'</span></button>';
}
const _TASK_ACT_TIPS={
  acceptance:'补验收：写下「怎样算做成」（可核对的结果）。不点也能聊；但正式验收前通常要有标准。',
  accept:'验收：由群 closer / 领队正式收口。需已有产物或填写验收说明；派活对象不能自己验自己。不点则任务一直挂着。',
  llm_accept:'DS审：用领队端点（如 DeepSeek）先写一句验收结论，再尝试落库。可选手动验收的辅助，不是群主专属。',
  artifact:'记产物：登记交付摘要 + 如何核对。口头「做完了」不算；验收通常要求有产物或验收说明。',
  blocker:'阻塞：记下挡验收的原因，任务进阻塞。有 blocker 时验收会被卡住（除非带说明强行过）。',
  unblock:'解阻：清掉阻塞记录，任务回到可推进。',
  approve:'拍板：同意领队提出的方案，领队工具环继续（可再派专家/执行）。这是「两次交互」的第二次。',
  revise:'需修改：写下要改什么；领队会按意见改方案，必要时再次请你拍板。',
  coding:'开编码：把任务目标/验收/产物摘要播种到 T3 编码草稿（只上下文，不自动发送）。密信 Task 生命周期仍在本栏（R4）。选好本机 Agent/模型后再发。',
  remove:'删除：从本机任务库抹掉这条，群顶栏/抽屉立刻不再显示。不等于清空密信身份库。'
};
function _taskCardHtml(t, compact){
  const stt=String(t.status||'open');
  const label=_TASK_ST_LABEL[stt]||stt;
  const color=_TASK_ST_COLOR[stt]||'var(--txt)';
  const arts=Array.isArray(t.artifacts)?t.artifacts.length:0;
  const bls=Array.isArray(t.blockers)?t.blockers.length:0;
  const who=t.assignee_seat_id||t.assignee_slot||'未指派';
  const goalRaw=String(t.goal||t.source_text||'(无目标)');
  const goal=esc(goalRaw.slice(0, compact?72:100));
  const tip=_escq('验收: '+(t.acceptance||'(未写)')+'\n产物: '+arts+' 条 · 阻塞: '+bls+' 条\n（悬停下方按钮看操作说明）');
  const id=_escq(t.task_id||'');
  const actBtn=(act,cls,labelText)=>{
    const t=_escq(_TASK_ACT_TIPS[act]||'');
    return '<button type="button"'+(cls?(' class="'+cls+'"'):'')+' data-task-act="'+act+'" data-task-id="'+id+'" title="'+t+'">'+labelText+'</button>';
  };
  let acts='';
  if(stt==='awaiting_human'){
    acts+=actBtn('approve','ok','拍板');
    acts+=actBtn('revise','warn','需修改');
  }
  if(!String(t.acceptance||'').trim()){
    acts+=actBtn('acceptance','warn','补验收');
  }
  if(stt!=='accepted'&&stt!=='cancelled'&&stt!=='awaiting_human'){
    acts+=actBtn('accept','ok','验收');
    acts+=actBtn('llm_accept','ok','DS审');
  }
  acts+=actBtn('artifact','','记产物');
  acts+=actBtn('coding','ok','开编码');
  if(bls>0 || stt==='blocked'){
    acts+=actBtn('unblock','ok','解阻');
  }
  acts+=actBtn('blocker','bad','阻塞');
  acts+=actBtn('remove','bad','删除');
  const gate=t.human_gate&&t.human_gate.summary?('<div class="tc-meta" style="color:var(--copper)">拍板摘要：'+esc(String(t.human_gate.summary).slice(0,120))+'</div>'):'';
  return '<div class="task-card" title="'+tip+'" data-task-id="'+id+'">'
    +'<div class="tc-top"><span class="tc-st" style="color:'+color+'">'+esc(label)+'</span>'
    +'<span class="tc-goal">'+goal+'</span></div>'
    +'<div class="tc-meta">'+esc(who)+' · 产物 '+arts+' · 阻塞 '+bls+'</div>'
    +gate
    +'<div class="tc-acts">'+acts+'</div></div>';
}
function _bindTaskActButtons(root){
  if(!root) return;
  root.querySelectorAll('button[data-task-act]').forEach(btn=>{
    btn.onclick=()=>groupTaskAct(btn.getAttribute('data-task-act'),btn.getAttribute('data-task-id'));
  });
}
function renderGroupTaskList(st){
  const el=document.getElementById('gTaskList'); if(!el) return;
  const tasks=(st&&st.active_tasks)||[];
  if(!tasks.length){
    el.innerHTML='<div style="padding:6px 0;line-height:1.45">'
      +'<div style="color:var(--dim)">暂无活跃任务。在输入框 <code>@</code> 可派席位（建议写「验收:」）会自动开线程；上方讲解区说明点按钮与不点的区别。</div>'
      +'</div>';
    return;
  }
  el.innerHTML=tasks.map(t=>_taskCardHtml(t,true)).join('');
  _bindTaskActButtons(el);
}
function hideTaskRail(){
  const rail=document.getElementById('taskRail');
  if(rail) rail.classList.remove('on');
  _taskRailCache={room:'',tasks:[]};
}
function renderTaskRail(st){
  const rail=document.getElementById('taskRail');
  const list=document.getElementById('taskRailList');
  const cnt=document.getElementById('taskRailCount');
  if(!rail||!list) return;
  const tasks=(st&&st.active_tasks)||[];
  _taskRailCache={room:(st&&st.room)||(gState.room||''),tasks:tasks.slice()};
  if(!tasks.length || !(cur&&cur.kind==='group')){
    rail.classList.remove('on');
    list.innerHTML='';
    if(cnt) cnt.textContent='';
    return;
  }
  rail.classList.add('on');
  if(cnt) cnt.textContent='· '+tasks.length;
  list.innerHTML=tasks.map(t=>_taskChipHtml(t)).join('');
  list.querySelectorAll('[data-task-open]').forEach(btn=>{
    btn.onclick=()=>toggleGroupMembers(true);
  });
}
async function refreshTaskRail(){
  const room=gState.room||'';
  if(!room || !(cur&&cur.kind==='group')){ hideTaskRail(); return; }
  try{
    const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'room_status',room})});
    if(!r||!r.ok){ hideTaskRail(); return; }
    const st=r.output||{};
    if(!st.room) st.room=room;
    renderTaskRail(st);
    // 抽屉开着时同步列表
    try{
      const drawer=document.getElementById('groupMembersDrawer');
      if(drawer&&drawer.style.display!=='none') renderGroupTaskList(st);
    }catch(e){}
  }catch(e){ /* 静默：未就绪时不挡聊天 */ }
}
function appendTaskOpenedCard(task){
  if(!task||!task.task_id) return;
  // 完整操作在成员抽屉；对话区只留一行短提示，避免叠卡片占高
  const stt=String(task.status||'open');
  const who=task.assignee_seat_id||task.assignee_slot||'';
  const goal=String(task.goal||task.source_text||'').slice(0,48);
  appendGroupSys('任务 · '+(_TASK_ST_LABEL[stt]||stt)+(who?(' · '+who):'')+(goal?(' · '+goal):''), {ephemeral:true, ttlMs:5000});
  try{ refreshTaskRail(); }catch(e){}
}
function _myCollabSeatId(){
  /* A2：把当前显示名映射到人席/领队席，供派活 sender 与验收 actor */
  const name=String((gState&&gState.displayName)||'').trim().toLowerCase();
  const seats=(_collabCache&&_collabCache.seats)||[];
  if(!name||!seats.length) return '';
  for(const s of seats){
    const cands=[s.seat_id,s.display_name].concat(s.aliases||[]);
    if(cands.some(a=>String(a||'').trim().toLowerCase()===name)) return String(s.seat_id||'');
  }
  // 宽松：显示名包含席位名（如「Alice·产品」）
  for(const s of seats){
    const dn=String(s.display_name||'').trim().toLowerCase();
    if(dn&&(name.includes(dn)||dn.includes(name))) return String(s.seat_id||'');
  }
  return '';
}
function _roomHumanCloserSeatId(){
  /* 群已指定 closer 且为人席时，点验收即视为该 closer 操作（不必显示名正好等于席位名） */
  const o=_collabCache||{};
  const rc=o.room_closer||{};
  let sid=String(rc.seat_id||(o.mention_policy||{}).closer_seat_id||'').trim();
  if(!sid) return '';
  const seats=o.seats||[];
  const s=seats.find(x=>String(x.seat_id||'')===sid)
    || (rc.seat&&typeof rc.seat==='object'?rc.seat:null);
  if(s && String(s.kind||'agent').toLowerCase()==='human') return sid;
  if(!s && sid.indexOf('human-')===0) return sid;
  return '';
}
function _acceptActorSeatId(){
  return _myCollabSeatId() || _roomHumanCloserSeatId() || '';
}
async function ensureHumanSeatForAccept(){
  /* 一键登记生产席 + 把当前显示名写入人席别名/独立人席；不要求用户改显示名或 id */
  const room=gState.room||'';
  const dn=String((gState&&gState.displayName)||'').trim();
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
    action:'seat_apply_presets',tier:'smoke',include_humans:true,room:room||'',closer_seat_id:'human-alice'
  })});
  if(!r||!r.ok){
    const m=document.getElementById('gCollabMsg');
    if(m){ m.style.color='var(--bad)'; m.textContent=r.diagnosable||r.error||'一键登记失败'; }
    return '';
  }
  let seatId='human-alice';
  if(dn){
    const safe=dn.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff\-]+/gi,'-').replace(/^-+|-+$/g,'').slice(0,24)||'human';
    seatId='human-'+safe;
    const up=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
      action:'seat_upsert',
      seat_id:seatId,
      display_name:dn,
      kind:'human',
      slot:'lead',
      aliases:[dn,'Alice','alice'],
      wake:{}
    })});
    if(up&&up.ok){
      if(room){
        await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
          action:'room_roles',room,closer_seat_id:seatId
        })});
      }
    }else{
      // 回落：把显示名挂到 human-alice 别名
      seatId='human-alice';
      await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
        action:'seat_upsert',
        seat_id:'human-alice',
        display_name:'Alice',
        kind:'human',
        aliases:['Alice','alice',dn],
        wake:{}
      })});
      if(room){
        await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
          action:'room_roles',room,closer_seat_id:'human-alice'
        })});
      }
    }
  }
  try{ await loadCollabSettings(); }catch(e){}
  try{ if(room) await loadGroupCollabPanel(); }catch(e){}
  return _myCollabSeatId()||seatId;
}
async function groupTaskAct(act,taskId){
  const msg=document.getElementById('gCollabMsg');
  const room=gState.room||'';
  if(!room||!taskId){ if(msg) msg.textContent='未在群中或任务无效'; return; }
  if(!_collabCache||!_collabCache.seats){ try{ await loadCollabSettings(); }catch(e){} }
  const actor=_acceptActorSeatId();
  let body=null;
  if(act==='remove'){
    if(!confirm('删除这条任务？将从本机任务库抹掉，顶栏不再显示。')) return;
    body={action:'task_delete',room,task_id:taskId,hard:true};
  }else if(act==='approve'||act==='revise'){
    let note='';
    if(act==='revise'){
      note=prompt('要改什么？（领队会按此继续）','')||'';
      if(note===null) return;
      if(!String(note).trim()){ if(msg) msg.textContent='请填写修改意见'; return; }
    }else{
      note=prompt('拍板说明（可留空）','同意')||'同意';
      if(note===null) return;
    }
    body={action:'task_human_decide',room,task_id:taskId,decision:act==='approve'?'approve':'revise',note:note||'',actor_name:(gState.displayName||'')};
  }else if(act==='accept'){
    let actorNow=actor;
    if(!actorNow){
      if(!confirm('还没有可用的人席/群 closer，验收可能被门禁拒绝。\n\n确定：一键登记生产席位并继续\n取消：放弃本次验收')) return;
      const bound=await ensureHumanSeatForAccept();
      actorNow=_acceptActorSeatId()||bound||'';
      if(!actorNow){
        if(msg){ msg.style.color='var(--bad)'; msg.textContent='一键登记未完成，请到设置 → Agent 协作总线点「一键登记生产席位」后再验收'; }
        return;
      }
    }
    const note=prompt('验收说明（可留空；留空则须已有产物）','');
    if(note===null) return;
    body={action:'task_review',room,task_id:taskId,decision:'accept',note:note||'',actor_seat_id:actorNow};
  }else if(act==='llm_accept'){
    let actorNow=actor;
    if(!actorNow){
      if(!confirm('还没有可用的人席/群 closer。\n\n确定：一键登记生产席位后继续 DS审\n取消：放弃')) return;
      const bound=await ensureHumanSeatForAccept();
      actorNow=_acceptActorSeatId()||bound||'';
      if(!actorNow){
        if(msg){ msg.style.color='var(--bad)'; msg.textContent='请先一键登记生产席位后再 DS审'; }
        return;
      }
    }
    if(!confirm('用 DeepSeek 领队（lead-ds）先写验收结论，再以当前人席/closer 落库？')) return;
    body={action:'task_llm_review',room,task_id:taskId,decision:'accept',reviewer_seat_id:'lead-ds',actor_seat_id:actorNow};
  }else if(act==='artifact'){
    const summary=prompt('产物摘要（改了什么 / 交付了什么）','');
    if(!summary) return;
    const how=prompt('如何验收（可选）','')||'';
    body={action:'task_add_artifact',room,task_id:taskId,summary,how_to_verify:how,actor_seat_id:actor};
  }else if(act==='acceptance'){
    const acc=prompt('补充验收标准（可核对、可判定的结果）','');
    if(!acc) return;
    body={action:'task_upsert',room,task_id:taskId,acceptance:acc};
  }else if(act==='blocker'){
    const text=prompt('阻塞原因（会挡住验收）','');
    if(!text) return;
    body={action:'task_add_blocker',room,task_id:taskId,text,from_seat_id:actor};
  }else if(act==='unblock'){
    const note=prompt('解阻说明（人侧已补齐什么）','已解决');
    if(note===null) return;
    body={action:'task_clear_blocker',room,task_id:taskId,clear_all:true,note:note||'',actor_seat_id:actor};
  }else if(act==='coding'){
    body={action:'handoff_coding',room,task_id:taskId};
  }else{ return; }
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  let tip=r.diagnosable||r.error||(r.ok?'已更新':'失败');
  if(r.ok&&act==='llm_accept'){
    const note=(r.output&&r.output.llm_note)||r.llm_note||'';
    const dec=(r.output&&r.output.decision)||'';
    if(note) tip=(dec?('['+dec+'] '):'')+note;
  }
  if(r.ok&&act==='coding'){
    const brief=(r.output&&r.output.brief)||r.brief||'';
    const opened=await _openCodingDraftFromBrief(brief, taskId);
    tip=opened.tip||tip;
  }
  if(msg){ msg.style.color=r.ok?'var(--ok)':'var(--bad)'; msg.textContent=tip; }
  if(r.ok){ loadGroupCollabPanel(); refreshTaskRail(); }
}
async function _openCodingDraftFromBrief(brief, taskId){
  const text=String(brief||'').trim();
  if(!text) return {ok:false, tip:'无 brief'};
  const shell=window.oiShell||window.prisirGui||null;
  if(shell&&typeof shell.openCodingDraft==='function'){
    try{
      const res=await shell.openCodingDraft({prompt:text, taskId:taskId||''});
      if(res&&res.ok===false){
        return {ok:false, tip:res.reason||'无法打开 T3 草稿'};
      }
      return {ok:true, tip:'已播种到 T3 编码草稿（请审阅后选模型发送；Task 仍在密信）'};
    }catch(e){
      /* fall through */
    }
  }
  try{
    if(navigator.clipboard&&navigator.clipboard.writeText){
      await navigator.clipboard.writeText(text);
    }
  }catch(e){}
  const t3Base=(window.__PRISIR_T3_WEB_URL||'http://127.0.0.1:5733').replace(/\/$/,'');
  const short=text.length>1400?(text.slice(0,1400)+'\n\n…(完整 brief 已复制，请粘贴补全)'):text;
  const url=t3Base+'/new?prompt='+encodeURIComponent(short);
  if(shell&&typeof shell.openLocalUrl==='function'){
    try{ await shell.openLocalUrl(url); }catch(e){ window.open(url,'_blank'); }
  }else{
    window.open(url,'_blank','noopener,noreferrer');
  }
  return {ok:true, tip:'已复制 brief 并打开 T3 /new（壳外 fallback）'};
}
async function saveGroupCollabRoles(){
  const msg=document.getElementById('gCollabMsg');
  const room=gState.room||'';
  if(!room){ if(msg){msg.style.color='var(--bad)';msg.textContent='未在群中';} return; }
  const body={
    action:'room_roles',
    room,
    closer_seat_id:(document.getElementById('gCloserSel')||{}).value||'',
    reviewer_seat_id:(document.getElementById('gReviewerSel')||{}).value||'',
    pack_id:(document.getElementById('gRoomPackSel')||{}).value||'',
  };
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(msg){ msg.style.color=r.ok?'var(--ok)':'var(--bad)'; msg.textContent=r.diagnosable||r.error||(r.ok?'已保存':'失败'); }
  if(r.ok) loadGroupCollabPanel();
}
function groupAdminAct(act,uid){
  if(!gState.ws||gState.ws.readyState!==1||!gState.id){alert('群未连接');return;}
  if(!uid)return;
  if(act==='kick'&&!confirm('确定踢出该成员？踢出后该 user_id 将被禁止再次加入（可在封禁名单解封）。'))return;
  if(act==='unban'&&!confirm('解封后该成员可凭邀请链接重新加入本群。确定解封？'))return;
  if(act==='transfer'&&!confirm('确定把群主转让给该成员？转让后你将失去踢人/禁言/设密钥权限。'))return;
  gState.ws.send(JSON.stringify({type:act,room:gState.room,user_id:gState.id.user_id,target:uid}));
}
function groupSetInvite(){
  if(!gState.ws||gState.ws.readyState!==1||!gState.id){alert('群未连接');return;}
  const key=_clipStr(((document.getElementById('gInviteKey')||{}).value||'').trim(), GROUP_LIMITS.invite);
  const el=document.getElementById('gInviteKey'); if(el) el.value=key;
  if(!key && gState.hasInvite){
    if(!confirm('清空密码并保存后，任何人都能用群名进入。确定取消进群密码？'))return;
  }
  gState.inviteKey=key;
  saveRoomInviteKey(gState.room, key);
  // 空串走 set-invite 即可取消密码(与 revoke 等效)，不再单独「吊销」按钮
  gState.ws.send(JSON.stringify({type:'set-invite',room:gState.room,user_id:gState.id.user_id,invite:key}));
}
async function copyGroupInviteLink(){
  const room=gState.room;
  if(!room){alert('当前不在群里');return;}
  let key=(gState.inviteKey||'').trim();
  if(!key) key=(loadRoomInviteKeys()[room]||'').trim();
  if(!key) key=((document.getElementById('gInviteKey')||{}).value||'').trim();
  if(gState.hasInvite && !key){
    alert('本群已设进群密码，但本机未记住密码明文。请在上方输入框填入当前密码后再复制（或重新保存一次）。');
    return;
  }
  const link=buildGroupInviteLink(room, key);
  try{
    await navigator.clipboard.writeText(link);
  }catch(e){
    prompt('复制下面的邀请链接', link);
    return;
  }
  const hint=document.getElementById('gInviteLinkHint');
  if(hint){hint.style.color='var(--ok)';hint.textContent='已复制: '+link;}
}
function pauseGroupSession(){
  /* 切回私信时不断开群 WS,仅清 UI 绑定;后台仍可收预览 */
  gState.uiBound=false;
}
const gState={ws:null,wsRoom:'',room:'',id:null,displayName:'',pendingInvite:'',inviteKey:'',members:{},lastSeq:0,uiBound:false,msgIds:new Set(),reconnectTimer:null,switching:false,connGen:0,owner:'',muted:new Set(),hasInvite:false,banned:[],replaced:false,announcedJoin:false,historyAnnounced:false,joinBurst:0,joinBurstAt:0,joinedRooms:loadJoinedRooms(),exportLog:[]};
function setGroupRoomTitle(room){
  const title=document.getElementById('chatTitle');
  if(!title) return;
  const r=_clipStr(room||gState.room||'', GROUP_LIMITS.room);
  const tip=t('群内无人后约30秒清空历史消息');
  const clear=t('全员离开后清空');
  const head=(typeof LANG!=='undefined' && LANG==='en') ? 'Group · ' : '群 · ';
  title.innerHTML=head+esc(r)+'<span class="room-hint" title="'+esc(tip)+'">· '+esc(clear)+'</span>';
  _setChatBadge('group',r,r);
}
function setGroupConnectedSub(extra){
  const sub=document.getElementById('chatSub');
  if(!sub||!gState.uiBound)return;
  const n=Object.keys(gState.members||{}).length;
  const cap=(typeof GROUP_MAX_MEMBERS==='number'&&GROUP_MAX_MEMBERS>0)?GROUP_MAX_MEMBERS:30;
  const en=(typeof LANG!=='undefined' && LANG==='en');
  const bits=[
    t('已加入'),
    en?'Group chat':t('群聊'),
    en?(n+'/'+cap):(n+'/'+cap+' 人'),
    t('全员离开后清空')
  ];
  if(extra) bits.push(extra);
  sub.textContent=bits.join(' · ');
  sub.title=chatroomWsUrl()+(en?(' · group cap '+cap):(' · 本群上限 '+cap+' 人'));
}
function _hasSubtle(){
  try{ return !!(globalThis.crypto && crypto.subtle); }catch(e){ return false; }
}
async function _ed25519Supported(){
  // 华为等安卓内置浏览器常无 Ed25519;HTTP 局域网页无 crypto.subtle(非安全上下文)
  if(!_hasSubtle()) return false;
  try{
    const kp=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
    if(kp&&kp.privateKey) return true;
  }catch(e){}
  return false;
}
async function ensureGroupIdentity(){
  if(gState.id)return gState.id;
  const enc=new TextEncoder();
  function b64(buf){return btoa(String.fromCharCode(...new Uint8Array(buf)));}
  function b64url16(buf){return b64(buf).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'').slice(0,16);}
  async function makeId(priv,pub){
    const pubRaw=await crypto.subtle.exportKey('raw',pub);
    const digest=await crypto.subtle.digest('SHA-256',pubRaw);
    return {priv,pub,pubRaw,user_id:b64url16(digest),enc,soft:false};
  }
  async function makeSoftId(){
    // 无 Ed25519 / 无 subtle 时:随机 32B 种子持久化;签名留空(中继不验签亦可进群/发言)
    let rawB64=localStorage.getItem('chatroom_id_soft');
    let bytes;
    if(rawB64){
      try{ bytes=Uint8Array.from(atob(rawB64),c=>c.charCodeAt(0)); }catch(e){ bytes=null; }
    }
    if(!bytes||bytes.length!==32){
      bytes=new Uint8Array(32); crypto.getRandomValues(bytes);
      localStorage.setItem('chatroom_id_soft', btoa(String.fromCharCode(...bytes)));
    }
    // HTTP(非 localhost)无 subtle.digest → 直接用种子指纹,避免 TypeError reading 'digest'
    let user_id;
    if(_hasSubtle()){
      try{
        const digest=await crypto.subtle.digest('SHA-256', bytes);
        user_id=b64url16(digest);
      }catch(e){ user_id=b64url16(bytes); }
    }else{
      user_id=b64url16(bytes);
    }
    return {priv:null,pub:null,pubRaw:bytes,user_id:user_id,enc,soft:true};
  }
  const preferEd=await _ed25519Supported();
  if(preferEd){
    const saved=localStorage.getItem('chatroom_id_jwk');
    if(saved){
      try{
        const jwk=JSON.parse(saved);
        const priv=await crypto.subtle.importKey('jwk',jwk,{name:'Ed25519'},true,['sign']);
        const pub=await crypto.subtle.importKey('jwk',{...jwk,priv:undefined,d:undefined,key_ops:['verify'],ext:true},{name:'Ed25519'},true,['verify']);
        gState.id=await makeId(priv,pub);return gState.id;
      }catch(e){}
    }
    try{
      const kp=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
      const jwk=await crypto.subtle.exportKey('jwk',kp.privateKey);
      localStorage.setItem('chatroom_id_jwk',JSON.stringify(jwk));
      gState.id=await makeId(kp.privateKey,kp.publicKey);return gState.id;
    }catch(e){ console.warn('Ed25519 generateKey failed, soft id', e); }
  }
  gState.id=await makeSoftId();
  try{
    const tip=_hasSubtle()
      ? '本机浏览器不支持 Ed25519,已用兼容身份进群(功能不受影响)。'
      : '当前为 HTTP 局域网页(无 WebCrypto),已用兼容身份进群。';
    appendGroupSys(tip);
  }catch(e){}
  return gState.id;
}
function canon(o){
  if(Array.isArray(o)) return '['+o.map(canon).join(',')+']';
  if(o&&typeof o==='object') return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+canon(o[k])).join(',')+'}';
  return JSON.stringify(o);
}
async function groupSign(obj){
  if(!gState.id||gState.id.soft||!gState.id.priv) return '';
  const sig=await crypto.subtle.sign({name:'Ed25519'},gState.id.priv,gState.id.enc.encode(canon(obj)));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}

// ── 群聊 E2E（suite=2：AES-256-GCM 房间钥 + X25519 逐人分发，与 securedm_groupchat_e2e.py 同协议）──
// 中继只见密文；缺钥时消息显示占位且不回落明文发送。房间钥账本存本机 localStorage。
const GroupE2E=(()=>{
  const _enc=new TextEncoder(), _dec=new TextDecoder();
  const HKDF_INFO=_enc.encode('securedm-roomkey-v1');
  function b64e(buf){ const u=buf instanceof Uint8Array?buf:new Uint8Array(buf); let s=''; for(let i=0;i<u.length;i++) s+=String.fromCharCode(u[i]); return btoa(s); }
  function b64d(s){ const bin=atob(s); const u=new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) u[i]=bin.charCodeAt(i); return u; }
  // X25519 (RFC 7748) 纯 JS BigInt 实现：不依赖浏览器 WebCrypto X25519 支持
  const P=(1n<<255n)-19n, A24=121665n;
  function biFromBytes(u){ let r=0n; for(let i=31;i>=0;i--) r=(r<<8n)|BigInt((u[i]||0)&255); return r; }
  function biToBytes(x){ const u=new Uint8Array(32); for(let i=0;i<32;i++){ u[i]=Number(x&255n); x>>=8n; } return u; }
  function modp(x){ x%=P; return x<0n?x+P:x; }
  function powp(b,e){ let r=1n; b=modp(b); while(e>0n){ if(e&1n) r=modp(r*b); b=modp(b*b); e>>=1n; } return r; }
  function x25519(priv,pub){
    const k=Uint8Array.from(priv); k[0]&=248; k[31]&=127; k[31]|=64;
    const kn=biFromBytes(k);
    const x1=biFromBytes(pub)&((1n<<255n)-1n);
    let x2=1n,x3=x1,z2=0n,z3=1n,swap=0;
    for(let t=254;t>=0;t--){
      const kt=Number((kn>>BigInt(t))&1n);
      swap^=kt;
      if(swap){ let tmp=x2;x2=x3;x3=tmp; tmp=z2;z2=z3;z3=tmp; }
      swap=kt;
      const A=modp(x2+z2), AA=modp(A*A), B=modp(x2-z2), BB=modp(B*B), E=modp(AA-BB);
      const C=modp(x3+z3), D=modp(x3-z3), DA=modp(D*A), CB=modp(C*B);
      x3=modp((DA+CB)*(DA+CB));
      z3=modp(x1*(DA-CB)*(DA-CB));
      x2=modp(AA*BB);
      z2=modp(E*modp(AA+modp(A24*E)));
    }
    if(swap){ let tmp=x2;x2=x3;x3=tmp; tmp=z2;z2=z3;z3=tmp; }
    return biToBytes(modp(x2*powp(z2,P-2n)));
  }
  const BASE=new Uint8Array(32); BASE[0]=9;
  function genX25519(){ const priv=new Uint8Array(32); crypto.getRandomValues(priv); return {priv:priv, pub:x25519(priv,BASE)}; }
  async function hkdfKey(shared){
    const ikm=await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(32),info:HKDF_INFO}, ikm, {name:'AES-GCM',length:256}, false, ['encrypt','decrypt']);
  }
  async function aesKey(keyBytes){ return crypto.subtle.importKey('raw', keyBytes, {name:'AES-GCM',length:256}, false, ['encrypt','decrypt']); }
  async function wrapRoomKey(theirPubB64, keyBytes){
    const eph=genX25519();
    const shared=x25519(eph.priv, b64d(theirPubB64));
    const wk=await hkdfKey(shared);
    const nonce=crypto.getRandomValues(new Uint8Array(12));
    const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce}, wk, keyBytes);
    return {eph:b64e(eph.pub), nonce:b64e(nonce), ct:b64e(ct)};
  }
  async function unwrapRoomKey(privBytes, ephB64, nonceB64, ctB64){
    const shared=x25519(privBytes, b64d(ephB64));
    const wk=await hkdfKey(shared);
    const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(nonceB64)}, wk, b64d(ctB64));
    return new Uint8Array(pt);
  }
  async function sealMsg(keyBytes, text){
    const k=await aesKey(keyBytes);
    const nonce=crypto.getRandomValues(new Uint8Array(12));
    const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce}, k, _enc.encode(text));
    return {nonce:b64e(nonce), ct:b64e(ct)};
  }
  async function openMsg(keyBytes, nonceB64, ctB64){
    const k=await aesKey(keyBytes);
    const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64d(nonceB64)}, k, b64d(ctB64));
    return _dec.decode(pt);
  }
  // 房间钥账本(持久在 localStorage，仅本机可见)
  let book={};
  try{ book=JSON.parse(localStorage.getItem('chatroom_roomkeys_v1')||'{}')||{}; }catch(e){ book={}; }
  function saveBook(){ try{ localStorage.setItem('chatroom_roomkeys_v1', JSON.stringify(book)); }catch(e){} }
  function setRoomKey(room, epoch, keyBytes){
    epoch=Number(epoch)||0;
    const ent=book[room]=book[room]||{curEpoch:-1, keys:{}};
    ent.keys[epoch]=b64e(keyBytes);
    if(epoch>ent.curEpoch) ent.curEpoch=epoch;
    saveBook();
  }
  function sentEpoch(room, uid){ const ent=book[room]; return (ent&&ent.sent&&ent.sent[uid]!==undefined)?Number(ent.sent[uid]):-1; }
  function markSent(room, uid, epoch){ const ent=book[room]; if(!ent) return; ent.sent=ent.sent||{}; ent.sent[uid]=Number(epoch)||0; saveBook(); }
  function curKey(room){
    const ent=book[room]; if(!ent||ent.curEpoch<0) return null;
    const kb=ent.keys[ent.curEpoch]; if(!kb) return null;
    return {epoch:ent.curEpoch, key:b64d(kb)};
  }
  function getRoomKey(room, epoch){
    const ent=book[room]; if(!ent) return null;
    const kb=ent.keys[epoch===undefined?ent.curEpoch:epoch];
    return kb?b64d(kb):null;
  }
  // 本端长期 X25519 私钥(持久；接收 key-dist 解包用)
  let _xPriv=null;
  function ensureX25519(){
    if(_xPriv) return _xPriv;
    let kb='';
    try{ kb=localStorage.getItem('chatroom_x25519_priv')||''; }catch(e){}
    if(kb){ try{ const d=b64d(kb); if(d.length===32){ _xPriv=d; return _xPriv; } }catch(e){} }
    const kp=genX25519(); _xPriv=kp.priv;
    try{ localStorage.setItem('chatroom_x25519_priv', b64e(kp.priv)); }catch(e){}
    return _xPriv;
  }
  function x25519Pub(){ return b64e(x25519(ensureX25519(), BASE)); }
  return {b64e, b64d, ensureX25519, x25519Pub, wrapRoomKey, unwrapRoomKey, sealMsg, openMsg, setRoomKey, curKey, getRoomKey, sentEpoch, markSent};
})();
function _gb64(buf){ const u=buf instanceof Uint8Array?buf:new Uint8Array(buf); let s=''; for(let i=0;i<u.length;i++) s+=String.fromCharCode(u[i]); return btoa(s); }
function _groupJoinSecret(room){
  // 入群身份凭据(防同 user_id 顶号/冒名):首入随机生成并本机持久,重连复用。
  const KEY='chatroom_claim_v1';
  let m={}; try{ m=JSON.parse(localStorage.getItem(KEY)||'{}')||{}; }catch(e){ m={}; }
  if(!m[room]){
    m[room]=_gb64(crypto.getRandomValues(new Uint8Array(32)));
    try{ localStorage.setItem(KEY, JSON.stringify(m)); }catch(e){}
  }
  return m[room];
}
async function _groupVerifyMsg(m, room){
  // true=验签通过 / false=签名无效或指纹不符 / null=无签名(旧客户端或 soft id)
  if(!m||!m.pubkey||!m.sig) return null;
  try{
    const pubRaw=GroupE2E.b64d(m.pubkey);
    const dg=await crypto.subtle.digest('SHA-256', pubRaw);
    const fp=_gb64(dg).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'').slice(0,16);
    if(fp!==m.user_id) return false;
    const key=await crypto.subtle.importKey('raw', pubRaw, {name:'Ed25519'}, false, ['verify']);
    const sig=GroupE2E.b64d(m.sig);
    const data=new TextEncoder().encode(canon({room:room, body:m.body, user_id:m.user_id}));
    if(await crypto.subtle.verify({name:'Ed25519'}, key, sig, data)) return true;
    // 兼容旧版 Web(历史上只签 body)：仅正文验签通过也接受
    try{
      if(await crypto.subtle.verify({name:'Ed25519'}, key, sig, new TextEncoder().encode(canon(m.body)))) return true;
    }catch(e){}
    return false;
  }catch(e){ return false; }
}
async function _verifyMemberE2EKey(room, m){
  // 成员 e2e_x25519 必须由其 Ed25519 身份签名(指纹==user_id)；防中继/中间人替换公钥当 MITM。
  if(!m||!m.e2e_x25519||!m.e2e_x25519_sig||!m.pubkey) return false;
  try{
    const pubRaw=GroupE2E.b64d(m.pubkey);
    if(pubRaw.length!==32) return false;
    const dg=await crypto.subtle.digest('SHA-256', pubRaw);
    const fp=_gb64(dg).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'').slice(0,16);
    if(fp!==m.user_id) return false;
    const key=await crypto.subtle.importKey('raw', pubRaw, {name:'Ed25519'}, false, ['verify']);
    const sig=GroupE2E.b64d(m.e2e_x25519_sig);
    const data=new TextEncoder().encode(canon({type:'e2e-key',room:room,user_id:m.user_id,x25519:m.e2e_x25519}));
    return await crypto.subtle.verify({name:'Ed25519'}, key, sig, data);
  }catch(e){ return false; }
}
async function _memberE2EKeyOk(room, m){
  if(!m||!m.e2e_x25519) return false;
  if(m._e2eKeyOk===true && m._e2eKeyOkFor===m.e2e_x25519) return true;
  const ok=await _verifyMemberE2EKey(room, m);
  m._e2eKeyOk=ok; m._e2eKeyOkFor=m.e2e_x25519;
  return ok;
}
async function _distributeRoomKey(room, epoch, keyBytes, uids, wsOverride, membersOverride){
  const ws=wsOverride||gState.ws, members=membersOverride||gState.members;
  if(!ws||ws.readyState!==1||!gState.id) return;
  const pubB64=_gb64(gState.id.pubRaw);
  for(const uid of (uids||[])){
    if(!uid||uid===gState.id.user_id) continue;
    const mem=members[uid];
    if(!mem||!mem.e2e_x25519) continue;
    try{
      if(!(await _memberE2EKeyOk(room, mem))) continue;   // 公钥未通过身份签名绑定 → 不分发(防 MITM 替换)
      const w=await GroupE2E.wrapRoomKey(mem.e2e_x25519, keyBytes);
      const body={kind:'key-dist',suite:2,epoch:Number(epoch)||0,room:room,to_user_id:uid,eph:w.eph,nonce:w.nonce,ct:w.ct};
      const sig=await groupSign({room:room, body:body, user_id:gState.id.user_id});
      if(!ws||ws.readyState!==1) return;
      ws.send(JSON.stringify({type:'post',room:room,user_id:gState.id.user_id,
        display_name:gState.displayName||'',body:body,mentions:[],to_user_id:uid,pubkey:pubB64,sig:sig}));
      GroupE2E.markSent(room,uid,epoch);
    }catch(e){ console.warn('key-dist failed',uid,e); }
  }
}
async function _groupE2EOnJoined(){
  // 群主:首入建 epoch0 钥；之后若有 e2e 成员没拿到当前 epoch 钥(群主离线期间加入/错过分发)
  // → 轮换到新 epoch 再发给所有人，绝不把旧 epoch 钥发给没持钥的人(新成员读不到旧历史)。
  const room=gState.room; if(!room||!gState.id||gState.owner!==gState.id.user_id) return;
  let cur=GroupE2E.curKey(room);
  const others=[];
  for(const u of Object.keys(gState.members)){
    if(u===gState.id.user_id) continue;
    const mm=gState.members[u];
    if(mm && mm.e2e_x25519 && (await _memberE2EKeyOk(room, mm))) others.push(u);
  }
  if(!cur){
    const k=crypto.getRandomValues(new Uint8Array(32));
    GroupE2E.setRoomKey(room,0,k);
    if(others.length) await _distributeRoomKey(room,0,k,others);
    return;
  }
  const need=others.some(u=>GroupE2E.sentEpoch(room,u)!==cur.epoch);
  if(need) await _rotateRoomKey();
}
async function _rotateRoomKey(){
  const room=gState.room; if(!room||!gState.id||!gState.ws||gState.ws.readyState!==1) return;
  const cur=GroupE2E.curKey(room); if(!cur) return;
  const ne=cur.epoch+1;
  const k=crypto.getRandomValues(new Uint8Array(32));
  GroupE2E.setRoomKey(room,ne,k);
  const targets=Object.keys(gState.members).filter(u=>u!==gState.id.user_id);
  await _distributeRoomKey(room,ne,k,targets);
}
async function _maybeSendNewMemberKey(uid, kind){
  // 仅群主处理(不把当前/旧钥发给未授权者):
  //  - 新成员/离开后重入(member-joined) → 轮换 epoch 后分发给所有 e2e 成员(新人只有新 epoch 钥,读不到旧历史)
  //  - 同一成员重连(member-online) → 只补发当前 epoch 钥(不轮换)
  if(!uid||uid===gState.id.user_id) return;
  const m=gState.members[uid]; if(!m||!m.e2e_x25519) return;
  if(!(await _memberE2EKeyOk(gState.room, m))) return;
  if(gState.owner!==gState.id.user_id) return;
  const cur=GroupE2E.curKey(gState.room); if(!cur) return;
  if(kind==='member-joined'){
    await _rotateRoomKey();
  }else{
    await _distributeRoomKey(gState.room, cur.epoch, cur.key, [uid]);
  }
}
async function _prepareGroupMsg(m, room){
  if(!m) return null;
  const b=m.body||{};
  m._verified=await _groupVerifyMsg(m, room);
  if(b.kind==='key-dist'){
    if(m._verified!==true) return null;          // 未验签的 key-dist 一律丢弃(防投毒)
    const to=String(b.to_user_id||'');
    if(to && to!==gState.id.user_id) return null; // 定向给别人的不处理
    if(Number(b.suite)===2){
      try{
        const priv=GroupE2E.ensureX25519();
        const k=await GroupE2E.unwrapRoomKey(priv, b.eph, b.nonce, b.ct);
        GroupE2E.setRoomKey(String(b.room||room), b.epoch, k);
        try{ if(!gState.uiBound || gState.room===String(b.room||room)) setGroupConnectedSub(); }catch(e){}
      }catch(e){ console.warn('key-dist unwrap failed', e); }
    }
    return null;   // key-dist 不上屏
  }
  if(b.kind==='ctext'){
    m._e2e=true;
    try{
      const key=GroupE2E.getRoomKey(String(b.room||room), b.epoch);
      if(!key) throw new Error('no key');
      m._text=await GroupE2E.openMsg(key, b.nonce, b.ct);
      m._decryptOk=true;
    }catch(e){
      m._text='🔒 加密消息（缺少该轮次房间密钥，暂无法显示）';
      m._decryptOk=false;
    }
    return m;
  }
  m._text=(b&&b.text!==undefined)?b.text:JSON.stringify(b);
  return m;
}
function _recordGroupExport(mm){
  if(!mm||!gState.exportLog)return;
  if(mm.seq!=null && gState.exportLog.some(x=>x.seq===mm.seq))return;
  gState.exportLog.push({seq:mm.seq,ts:mm.ts,user_id:mm.user_id,display_name:mm.display_name,text:mm._text});
  if(gState.exportLog.length>2000)gState.exportLog.splice(0,gState.exportLog.length-2000);
}
function appendGroupSys(t, opts){
  if(!gState.uiBound)return;
  const box=document.getElementById('msgs');
  const d=document.createElement('div');d.className='sys'+(opts&&opts.ephemeral?' ephemeral':'');
  d.textContent=t;box.appendChild(d);box.scrollTop=box.scrollHeight;
  if(opts&&opts.ephemeral){
    setTimeout(()=>{ try{ if(d.parentNode) d.remove(); }catch(e){} }, opts.ttlMs||4500);
  }
}
function _isQuietPresence(msg){
  // 席位 oneshot / 旁听 bot 的进退群不刷屏
  if(msg&&msg.is_bot) return true;
  const n=String((msg&&msg.display_name)||'').trim();
  if(!n) return false;
  if(n==='席位旁听'||n==='observer'||n.indexOf('旁听')>=0) return true;
  const seats=(_collabCache&&_collabCache.seats)||[];
  for(const s of seats){
    if(s.kind==='human') continue;
    const names=[s.display_name,s.seat_id,s.slot].concat(s.aliases||[]).map(x=>String(x||'').trim()).filter(Boolean);
    if(names.some(x=>x===n)) return true;
  }
  return false;
}
function _msgTsMs(m){
  const t=Number(m&&m.ts);
  if(!t) return 0;
  return t>1e12?t:t*1000; // 兼容秒/毫秒
}
function appendGroupMsg(m, opts){
  if(m.seq!=null){
    if(gState.msgIds.has(m.seq))return;
    gState.msgIds.add(m.seq);
  }
  const fromHistory=!!(opts&&opts.history);
  const text=(m._text!==undefined)?m._text:((m.body&&m.body.text!==undefined)?m.body.text:JSON.stringify(m.body||''));
  const list=loadGroupRooms();
  const ent=list.find(x=>x.room===gState.room);
  if(ent){
    ent.preview=String(text).slice(0,80);
    const ts=_msgTsMs(m);
    if(fromHistory){
      // 拉历史绝不能用 Date.now(),否则一点群就顶到第一栏
      if(ts>(ent.lastTs||0)) ent.lastTs=ts;
    }else{
      ent.lastTs=ts||Date.now();
    }
    saveGroupRooms(list);
  }
  if(!gState.uiBound){renderSessionList();return;}
  const mine=m.user_id===gState.id.user_id;
  const box=document.getElementById('msgs');
  // 自己发的:把乐观气泡原地转正,避免「两行同文」
  if(mine){
    let hit=[...box.querySelectorAll('.m.me[data-opt="1"]')].find(el=>el.getAttribute('data-text')===text);
    if(!hit){
      // 兜底:尚无 seq 的同文气泡(曾被误清 data-opt 时仍可合并)
      const nodes=[...box.querySelectorAll('.m.me')];
      for(let i=nodes.length-1;i>=0;i--){
        const el=nodes[i];
        if(el.getAttribute('data-seq')) continue;
        const dt=el.getAttribute('data-text');
        if(dt===text || (el.childElementCount===0 && el.textContent===text)){ hit=el; break; }
      }
    }
    if(hit){
      hit.removeAttribute('data-opt');
      if(m.seq!=null) hit.setAttribute('data-seq', String(m.seq));
      return;
    }
  }
  const d=document.createElement('div');d.className='m '+(mine?'me':'them');
  if(m.seq!=null) d.setAttribute('data-seq', String(m.seq));
  const clock=_fmtClock(_msgTsMs(m)||Date.now());
  if(!mine){
    const hd=document.createElement('div');hd.className='mhead';
    const nm=document.createElement('span');nm.className='mname';nm.textContent=m.display_name||m.user_id;hd.appendChild(nm);
    if(clock){ const mt=document.createElement('span');mt.className='mts';mt.textContent=clock;hd.appendChild(mt); }
    d.appendChild(hd);
  }
  const tx=document.createElement('div');tx.className='mbody';tx.innerHTML=(m._e2e&&m._decryptOk?'<span title="端到端加密">🔒</span> ':'')+formatMsgBody(text);d.appendChild(tx);
  if(mine&&clock){
    const ft=document.createElement('div');ft.className='mfoot';
    const mt=document.createElement('span');mt.className='mts';mt.textContent=clock;ft.appendChild(mt);
    d.appendChild(ft);
  }
  d.dataset.text=String(text||'');
  box.appendChild(d);box.scrollTop=box.scrollHeight;
}
function requestGroupHistory(since){
  if(!gState.ws||gState.ws.readyState!==1)return;
  const s=(since==null)?0:since;
  gState.ws.send(JSON.stringify({type:'read',room:gState.room,since_seq:s}));
}
function _closeGroupWs(soft){
  const ws=gState.ws;
  if(!ws)return;
  gState.switching=true;
  clearTimeout(gState.reconnectTimer);
  try{
    if(!soft && gState.wsRoom && gState.id && ws.readyState===1){
      ws.send(JSON.stringify({type:'leave',room:gState.wsRoom,user_id:gState.id.user_id}));
    }else if(soft && gState.wsRoom){
      // 软断开时刻与服务端 last_seen(标记离线)对齐，用于「已加入·后台」的 90 秒提示
      markJoinedRoom(gState.wsRoom);
    }
  }catch(e){}
  try{ws.close();}catch(e){}
  gState.ws=null;gState.wsRoom='';
  // onclose 里若仍见 switching 则不重连;下一拍 connect 会清掉
  setTimeout(()=>{gState.switching=false;},0);
}
function _gvLocalHistoryHigh(){
  let h=gState.lastSeq||0;
  gState.msgIds.forEach(s=>{ const n=Number(s)||0; if(n>h) h=n; });
  return h;
}
function _markGroupReplaced(reason){
  gState.replaced=true;
  clearTimeout(gState.reconnectTimer);
  gState.reconnectTimer=null;
  try{ if(gState.ws) _closeGroupWs(true); }catch(e){}
  try{ Object.keys(gPool).forEach(r=>_closeBgGroup(r,'soft')); }catch(e){}
  try{ if(typeof gvState!=='undefined' && gvState.active) leaveGroupVoice(); }catch(e){}
  setCtx('群 · '+(gState.room||'')+' · 已在其他窗口');
  const sub=document.getElementById('chatSub');
  if(sub&&gState.uiBound) sub.textContent='已在其他窗口登录';
  // 只提示一次,避免互踢时刷屏
  if(!gState._replacedTold){
    gState._replacedTold=true;
    appendGroupSys(reason||'本身份已在其他窗口登录，本窗已停用自动重连。');
  }
  _showSessionDisplaced(reason);
}

// ─── 单设备单活动窗:新开挤掉旧窗,旧窗冻结不再刷重连 ───
const _SESSION_ID=(typeof crypto!=='undefined'&&crypto.randomUUID)?crypto.randomUUID():('s'+Date.now()+Math.random().toString(36).slice(2,8));
const _SESSION_LOCK_KEY='securedm_active_session';
let _sessionLeader=true;
let _sessionBc=null;
function _sessionLockRead(){
  try{ return JSON.parse(localStorage.getItem(_SESSION_LOCK_KEY)||'null'); }catch(e){ return null; }
}
function _sessionLockWrite(){
  const payload={id:_SESSION_ID,ts:Date.now()};
  try{ localStorage.setItem(_SESSION_LOCK_KEY, JSON.stringify(payload)); }catch(e){}
  try{ if(_sessionBc) _sessionBc.postMessage({type:'claim', id:_SESSION_ID, ts:payload.ts}); }catch(e){}
  return payload;
}
function _showSessionDisplaced(reason){
  _sessionLeader=false;
  let bar=document.getElementById('sessionDisplaceBar');
  if(!bar){
    bar=document.createElement('div');
    bar.id='sessionDisplaceBar';
    bar.style.cssText='display:none;align-items:center;gap:10px;flex-wrap:wrap;background:rgba(201,138,75,.18);border-bottom:1px solid rgba(201,138,75,.4);color:#6b4a12;font-size:12.5px;padding:8px 14px';
    bar.innerHTML='<span id="sessionDisplaceMsg" style="flex:1;min-width:200px"></span><button type="button" onclick="sessionTakeOver()" style="background:var(--acc);border:none;color:#fff;padding:6px 12px;border-radius:7px;cursor:pointer;font-size:12px">在此窗口接管</button>';
    const host=document.body;
    const ban=document.getElementById('compatBanner');
    if(ban&&ban.parentNode) ban.parentNode.insertBefore(bar, ban.nextSibling);
    else host.insertBefore(bar, host.firstChild);
  }
  const msg=document.getElementById('sessionDisplaceMsg');
  if(msg) msg.textContent=reason||'本机已在其他窗口登录同一身份。本窗已冻结（不再自动重连/刷群）。可关掉本窗，或点「接管」把活动权抢回来。';
  bar.style.display='flex';
}
function _hideSessionDisplaced(){
  const bar=document.getElementById('sessionDisplaceBar');
  if(bar) bar.style.display='none';
}
function _onSessionDisplaced(reason){
  if(!_sessionLeader && gState.replaced) return;
  _sessionLeader=false;
  _markGroupReplaced(reason||'本机其他窗口已接管，本窗停止刷新。');
}
function sessionClaimLeadership(){
  _sessionLockWrite();
  _sessionLeader=true;
  gState.replaced=false;
  gState._replacedTold=false;
  gState.joinBurst=0;
  // 令牌/进群密码失败后用户显式接管=重试入口,清掉失败锁
  gState.authFailed=false;
  gState._authErrTold=false;
  gState._inviteErrTold=false;
  try{ window._relayAuthFailed=false; }catch(e){}
  _hideSessionDisplaced();
  try{ _syncGroupPool(); }catch(e){}
}
function sessionTakeOver(){
  sessionClaimLeadership();
  if(gState.room){
    gState.announcedJoin=true; // 接管不重刷「已加入」
    gState.historyAnnounced=true;
    connectGroupWs();
  }
  setCtx('已接管本机活动窗口');
  try{ _syncGroupPool(); }catch(e){}
}
function initSessionSingleton(){
  try{
    if(typeof BroadcastChannel!=='undefined'){
      _sessionBc=new BroadcastChannel('securedm_session');
      _sessionBc.onmessage=(ev)=>{
        const d=ev&&ev.data; if(!d||d.type!=='claim') return;
        if(d.id && d.id!==_SESSION_ID) _onSessionDisplaced('本机新窗口已接管，本窗已冻结。');
      };
    }
  }catch(e){}
  window.addEventListener('storage',(ev)=>{
    if(ev.key!==_SESSION_LOCK_KEY||!ev.newValue) return;
    try{
      const lock=JSON.parse(ev.newValue);
      if(lock && lock.id && lock.id!==_SESSION_ID) _onSessionDisplaced('本机新窗口已接管，本窗已冻结。');
    }catch(e){}
  });
  // 启动即占坑;若已有更新的锁则自己让位(极少:同刻双开)
  const cur=_sessionLockRead();
  if(cur && cur.id && cur.id!==_SESSION_ID && (Date.now()-(cur.ts||0))<2000){
    // 极短窗口内已有别人:仍抢占(新开优先),对方 storage/BC 会收到
  }
  sessionClaimLeadership();
  window.addEventListener('pagehide',()=>{
    try{
      const cur2=_sessionLockRead();
      if(cur2 && cur2.id===_SESSION_ID) localStorage.removeItem(_SESSION_LOCK_KEY);
    }catch(e){}
    try{ if(typeof leaveGroupVoice==='function' && gvState && gvState.active) leaveGroupVoice(); }catch(e){}
    try{ Object.keys(gPool).forEach(r=>_closeBgGroup(r,'soft')); }catch(e){}
  });
}
function connectGroupWs(){
  const room=gState.room;
  if(!room||!gState.id)return;
  if(!_sessionLeader || gState.replaced)return;
  // 同群已 OPEN:只增量拉历史+副标题(勿 since=0 全量刷屏)
  if(gState.ws&&gState.ws.readyState===1&&gState.wsRoom===room){
    setGroupConnectedSub();
    requestGroupHistory(_gvLocalHistoryHigh());
    setCtx('群 · '+room+' · 已连');
    return;
  }
  // 同群正在 CONNECTING:等 onopen,勿再 new 一条把旧回调弄乱
  if(gState.ws&&gState.ws.readyState===0&&gState.pendingRoom===room){
    setCtx('群 · '+room+' · 连接中');
    return;
  }
  // 若该群在后台常连池中，先软断开后台连接再提升为前台（同群绝不并发两条 WS）
  if(gPool[room]) _closeBgGroup(room,'soft');
  // 换群 / 半开连接:soft 关闭旧 socket,不发 leave；服务端仅标记离线并保留成员身份
  // (离线宽限 90 秒)，只有显式「离开群」才发 leave 立即移除成员。
  if(gState.ws) _closeGroupWs(true);
  const url=chatroomWsUrl();
  const gen=++gState.connGen;
  gState.pendingRoom=room;
  const ws=new WebSocket(url);gState.ws=ws;
  ws.onopen=async()=>{
    if(gen!==gState.connGen||gState.room!==room||gState.replaced){try{ws.close();}catch(e){}return;}
    let xpub='';
    try{ if(_hasSubtle()) xpub=GroupE2E.x25519Pub(); }catch(e){ console.warn('e2e x25519 init failed', e); }
    if(gen!==gState.connGen||gState.room!==room||gState.replaced){try{ws.close();}catch(e){}return;}
    const join={type:'join',room:room,user_id:gState.id.user_id,display_name:gState.displayName||window._activeUser||'anon',token:TOKEN};
    if(xpub){ join.e2e_x25519=xpub; join.suites=[2]; }
    try{
      // e2e-key 身份绑定：pubkey=Ed25519 身份公钥；e2e_x25519 由该身份私钥签名(防中继替换公钥 MITM)
      if(gState.id && gState.id.pubRaw) join.pubkey=_gb64(gState.id.pubRaw);
      if(xpub) join.e2e_x25519_sig=await groupSign({type:'e2e-key',room:room,user_id:gState.id.user_id,x25519:xpub});
    }catch(e){ console.warn('join e2e-key sig failed', e); }
    try{
      // 重连/刷新后仍用本机记住的最新进群密码(群主改密码不把现有成员锁在外面;服务端对已在群成员也豁免 invite)
      const _invStored=(loadRoomInviteKeys()[room]||'').trim();
      const _inv=_clipStr(gState.pendingInvite||_invStored||gState.inviteKey, GROUP_LIMITS.invite);
      if(_inv) join.invite=_inv;
    }catch(e){}
    try{ join.join_secret=_groupJoinSecret(room); }catch(e){ console.warn('join secret', e); }
    ws.send(JSON.stringify(join));
    gState.wsRoom=room;
    setCtx('群 · '+room+' · 已连');
  };
  ws.onmessage=async(ev)=>{
    if(gen!==gState.connGen)return;
    let msg;try{msg=JSON.parse(ev.data);}catch(e){return;}
    if(msg.type==='joined'){
      if(msg.room&&msg.room!==gState.room)return;
      // 短时间反复 joined = 双窗互踢,主动停手
      const now=Date.now();
      if(now-(gState.joinBurstAt||0)>8000){ gState.joinBurst=0; gState.joinBurstAt=now; }
      gState.joinBurst=(gState.joinBurst||0)+1;
      if(gState.joinBurst>=3){
        try{ws.close();}catch(e){}
        _markGroupReplaced('检测到反复重连(多半是双窗同身份互踢),已停止自动重连。关掉多余窗口后,点左侧会话再进。');
        return;
      }
      markJoinedRoom(room);
      try{ _syncGroupPool(); }catch(e){}
      gState.owner=msg.owner||'';
      gState.hasInvite=!!msg.has_invite;
      gState.banned=Array.isArray(msg.banned)?msg.banned:[];
      if(!gState.inviteKey) gState.inviteKey=(loadRoomInviteKeys()[gState.room]||'');
      if(gState.pendingInvite){gState.inviteKey=gState.pendingInvite;saveRoomInviteKey(gState.room,gState.pendingInvite);gState.pendingInvite='';}
      // 方案1：服务端为首入者(群主)下发新群 invite 明文，自动记住，
      // 这样群主点「复制邀请链接」即可带码发出，无需手填进群密码。
      if(msg.invite){
        gState.inviteKey=msg.invite;
        saveRoomInviteKey(gState.room, msg.invite);
      }
      const keyEl=document.getElementById('gInviteKey');
      if(keyEl && gState.inviteKey && !keyEl.value) keyEl.value=gState.inviteKey;
      gState.muted=new Set(msg.muted||[]);
      gState.members={};
      (msg.members||[]).forEach(m=>{gState.members[m.user_id]=m;if(m.muted)gState.muted.add(m.user_id);});
      const serverTip=msg.last_seq||0;
      const since=_gvLocalHistoryHigh();
      if(serverTip>gState.lastSeq) gState.lastSeq=serverTip;
      if(!gState.announcedJoin){
        const n=(msg.members||[]).length;
        const en=(typeof LANG!=='undefined' && LANG==='en');
        const own=(gState.id&&gState.owner===gState.id.user_id);
        const needKey=!!gState.hasInvite;
        const joinLine=en
          ?('Joined '+gState.room+' · '+n+(n===1?' member':' members')+(own?' · you are owner':'')+(needKey?' · entry key required':''))
          :('已加入 '+gState.room+' · '+n+' 人'+(own?' · 你是群主':'')+(needKey?' · 需进群密码':''));
        appendGroupSys(joinLine);
        gState.announcedJoin=true;
      }
      // 静默重连:不再刷「已重新连接」
      if(gState.uiBound){setGroupConnectedSub();renderGroupMembers();}
      requestGroupHistory(since);
      try{ await _groupE2EOnJoined(); }catch(e){ console.warn('e2e on joined', e); }
      renderSessionList();
    }else if(msg.type==='history'){
      const batch=msg.msgs||[];
      const before=gState.msgIds.size;
      for(const _m of batch){
        const mm=await _prepareGroupMsg(_m, gState.room);
        if(!mm) continue;
        if(mm._verified===false){ if(gState.uiBound) appendGroupSys('⚠️ 已忽略一条签名无效的历史消息（疑似冒充）'); continue; }
        _recordGroupExport(mm);
        appendGroupMsg(mm,{history:true});
      }
      if(msg.last_seq!=null && msg.last_seq>gState.lastSeq) gState.lastSeq=msg.last_seq;
      const added=gState.msgIds.size-before;
      if(gState.uiBound){
        // 整次进群只播报一次历史;重连增量有新消息也不刷长提示
        if(added>0 && !gState.historyAnnounced){
          const en=(typeof LANG!=='undefined' && LANG==='en');
          appendGroupSys(en
            ?('Synced '+added+' history messages (includes earlier chat; relay keeps ~500)')
            :('已同步历史 '+added+' 条(含进群前的发言;中继约保留最近 500 条)'));
          gState.historyAnnounced=true;
          setGroupConnectedSub((typeof LANG!=='undefined' && LANG==='en')?('History to #'+gState.lastSeq):('历史至 #'+gState.lastSeq));
        }else if(!before && !gState.historyAnnounced){
          appendGroupSys(t('暂无历史(或都已在本地)'));
          gState.historyAnnounced=true;
          setGroupConnectedSub();
        }else{
          setGroupConnectedSub();
        }
      }
      // 历史只可能微调 lastTs(按消息真实时间),仍重绘以更新预览;不会因「现在」顶栏
      renderSessionList();
    }else if(msg.type==='msg'){
      const mm=await _prepareGroupMsg(msg, gState.room);
      if(mm&&mm._verified===false){
        if(gState.uiBound) appendGroupSys('⚠️ 已忽略一条签名无效的消息（疑似冒充）');
      }else if(mm){
        const seen=mm.seq!=null&&gState.msgIds.has(mm.seq);
        _recordGroupExport(mm);
        appendGroupMsg(mm);renderSessionList();
        if(!seen&&gState.id&&mm.user_id!==gState.id.user_id){
          const gtxt=(typeof mm._text==='string')?mm._text:'';
          const mention=_isMentionMe(gtxt);
          playIncoming(mention?'mention':'group', gtxt, {sessionKey:'group:'+gState.room, chatKind:'group', room:gState.room});
          if(!(gState.uiBound&&cur&&cur.kind==='group'&&cur.room===gState.room)) bumpUnread('group',gState.room,1);
        }
      }
    }else if(msg.type==='invite-set'||msg.type==='invite-revoked'||msg.type==='invite-updated'){
      gState.hasInvite=!!msg.has_invite;
      appendGroupSys(gState.hasInvite?'群主已设置进群密码':'群主已取消进群密码');
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='banned-updated'){
      gState.banned=Array.isArray(msg.banned)?msg.banned:[];
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='unban-ok'){
      appendGroupSys('已解封 '+(msg.target||''));
    }else if(msg.type==='owner-changed'){
      gState.owner=msg.owner||'';
      if(!gState.owner){
        appendGroupSys('群主已释放'+(msg.reason==='released'?'（可重新进群成为群主）':''));
      }else{
        const me=gState.id&&gState.owner===gState.id.user_id;
        appendGroupSys((msg.display_name||msg.owner)+(me?'（你）':'')+' 成为群主'+(msg.reason==='left'?'（前任离开）':''));
      }
      try{ if(typeof _gvOnOwnerChanged==='function') _gvOnOwnerChanged(); }catch(e){}
      try{ if(gState.owner===gState.id.user_id && GroupE2E.curKey(gState.room)) await _rotateRoomKey(); }catch(e){}
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='member-joined'||msg.type==='member-left'||msg.type==='member-online'){
      let _leftHadE2E=false;
      if(msg.type==='member-joined'||msg.type==='member-online'){
        gState.members[msg.user_id]={user_id:msg.user_id,display_name:msg.display_name,online:true,is_bot:!!msg.is_bot,
          e2e_x25519:msg.e2e_x25519||'',e2e_pub:msg.e2e_pub||'',suites:msg.suites||[],
          pubkey:msg.pubkey||'',e2e_x25519_sig:msg.e2e_x25519_sig||''};
      }else{
        _leftHadE2E=!!(gState.members[msg.user_id]&&gState.members[msg.user_id].e2e_x25519);
        delete gState.members[msg.user_id];gState.muted.delete(msg.user_id);
        if(gState.id && msg.user_id===gState.id.user_id) unmarkJoinedRoom(gState.room);
      }
      // bot / 席位短连接进退：静默更新成员，不在对话区刷「加入/离开」
      if(!_isQuietPresence(msg) && msg.type!=='member-online'){
        const why=msg.type==='member-joined'?' 加入':(msg.reason==='kicked'?' 被踢出':' 离开');
        appendGroupSys((msg.display_name||msg.user_id)+why);
      }
      try{
        if(msg.type==='member-joined'||msg.type==='member-online') await _maybeSendNewMemberKey(msg.user_id, msg.type);
        if(msg.type==='member-left' && _leftHadE2E && gState.owner===gState.id.user_id) await _rotateRoomKey();
      }catch(e){ console.warn('e2e member event', e); }
      if(gState.uiBound){setGroupConnectedSub();renderGroupMembers();}
    }else if(msg.type==='member-offline'){
      if(gState.members[msg.user_id]) gState.members[msg.user_id].online=false;
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='member-muted'){
      gState.muted.add(msg.user_id);
      if(gState.members[msg.user_id]) gState.members[msg.user_id].muted=true;
      appendGroupSys((msg.display_name||msg.user_id)+' 已被禁言');
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='member-unmuted'){
      gState.muted.delete(msg.user_id);
      if(gState.members[msg.user_id]) gState.members[msg.user_id].muted=false;
      appendGroupSys((msg.display_name||msg.user_id)+' 已解除禁言');
      if(gState.uiBound) renderGroupMembers();
    }else if(msg.type==='error'){
      if(msg.error==='replaced'){
        try{ws.close();}catch(e){}
        _markGroupReplaced(msg.diagnosable||'本身份已在其他窗口进入本群，本窗已断开。点左侧会话可重新连接。');
        return;
      }
      if(msg.error==='user_id-taken'){
        gState.authFailed=true;
        clearTimeout(gState.reconnectTimer);
        try{ws.close(4003);}catch(e){}
        setCtx('群 · '+(gState.room||'')+' · 身份被占用');
        if(!gState._claimErrTold){
          gState._claimErrTold=true;
          appendGroupSys(msg.diagnosable||'该 user_id 已被占用且身份凭据校验失败，已拒绝(未影响原连接)。若你是本人，请用原浏览器/客户端身份重连。');
        }
        return;
      }
      if(msg.error==='unauthorized'){
        gState.authFailed=true;
        unmarkJoinedRoom(gState.room);
        clearTimeout(gState.reconnectTimer);
        try{ws.close(4001);}catch(e){}
        setCtx('群 · '+(gState.room||'')+' · 令牌不匹配');
        const sub=document.getElementById('chatSub');
        if(sub&&gState.uiBound) sub.textContent='中继令牌不匹配';
        if(!gState._authErrTold){
          gState._authErrTold=true;
          appendGroupSys('错误:unauthorized — 该中继启用了可选的运维令牌，本机令牌未被接受。普通部署无需令牌；若这是你自建的中继，请联系管理员获取令牌(文字私信不受影响)。');
          alert('进群失败:中继令牌未被接受(unauthorized)。\n普通部署无需令牌；自建中继请联系管理员。');
        }
        return;
      }
      if(msg.error==='invite-required'){
        gState.authFailed=true;
        unmarkJoinedRoom(gState.room);
        clearTimeout(gState.reconnectTimer);
        setCtx('群 · '+(gState.room||'')+' · 需要进群密码');
        if(!gState._inviteErrTold){
          gState._inviteErrTold=true;
          appendGroupSys('此群需要进群密码。请向群主索取邀请链接(含群与密码)，粘贴到「+ 群」的邀请链接框再进。');
        }
        return;
      }
      if(msg.error==='room-full'){
        appendGroupSys('错误:本群已满员('+(msg.max_members||'')+'),暂时无法加入。');
        unmarkJoinedRoom(gState.room);
        gState.authFailed=true;
        clearTimeout(gState.reconnectTimer);
        return;
      }
      if(msg.error==='rate-limited'){
        // 服务端 per-IP 限流：停止重连，避免越刷越限
        gState.authFailed=true;
        clearTimeout(gState.reconnectTimer);
        appendGroupSys('错误:'+(msg.diagnosable||'请求过于频繁，请稍后再试。'));
        return;
      }
      appendGroupSys('错误: '+(msg.error||msg.diagnosable||JSON.stringify(msg)));
      if(msg.error==='banned'){
        gState.authFailed=true;
        unmarkJoinedRoom(gState.room);
        clearTimeout(gState.reconnectTimer);
        appendGroupSys('你已被群主移出本群并禁止再加入。需群主解封后才能重新进群。');
        return;
      }
      if(msg.error==='kicked'){
        appendGroupSys('你已被移出本群');
        leaveCurrentGroup();
      }
    }
  };
  ws.onclose=(ev)=>{
    if(gen!==gState.connGen)return;
    if(gState.switching)return;
    if(gState.ws===ws){gState.ws=null;gState.wsRoom='';}
    // 4000 / replaced / 401 / 403 / 本地 authFailed:停自动重连
    if(gState.replaced || gState.authFailed || (ev && (ev.code===4000||ev.code===4001||ev.code===4003))){
      if(!gState.replaced && !gState.authFailed) _markGroupReplaced();
      return;
    }
    setCtx('群 · '+(gState.room||'')+' · 重连中');
    const sub=document.getElementById('chatSub');
    if(sub&&gState.uiBound) sub.textContent='重连中…';
    clearTimeout(gState.reconnectTimer);
    gState.reconnectTimer=setTimeout(()=>{if(gState.room&&gState.connGen===gen&&!gState.replaced) connectGroupWs();},1800);
  };
  ws.onerror=()=>{};
}
// ── 方案 C：后台群常连（每群一条，绝不发 leave，实时收消息/未读）────────────
async function _bgE2EOnJoined(room, C){
  if(!room||!gState.id||C.owner!==gState.id.user_id||!C.ws||C.ws.readyState!==1) return;
  let cur=GroupE2E.curKey(room);
  const others=[];
  for(const u of Object.keys(C.members)){
    if(u===gState.id.user_id) continue;
    const mm=C.members[u];
    if(mm&&mm.e2e_x25519&&(await _memberE2EKeyOk(room,mm))) others.push(u);
  }
  if(!cur){
    const k=crypto.getRandomValues(new Uint8Array(32));
    GroupE2E.setRoomKey(room,0,k);
    if(others.length) await _distributeRoomKey(room,0,k,others,C.ws,C.members);
    return;
  }
  const need=others.some(u=>GroupE2E.sentEpoch(room,u)!==cur.epoch);
  if(need){
    const ne=cur.epoch+1;
    const k=crypto.getRandomValues(new Uint8Array(32));
    GroupE2E.setRoomKey(room,ne,k);
    await _distributeRoomKey(room,ne,k,others,C.ws,C.members);
  }
}
async function _bgMaybeSendNewMemberKey(room, C, uid, kind){
  if(!uid||uid===gState.id.user_id||!C.ws||C.ws.readyState!==1) return;
  const m=C.members[uid]; if(!m||!m.e2e_x25519) return;
  if(!(await _memberE2EKeyOk(room, m))) return;
  if(C.owner!==gState.id.user_id) return;
  const cur=GroupE2E.curKey(room); if(!cur) return;
  if(kind==='member-joined'){
    const ne=cur.epoch+1,k=crypto.getRandomValues(new Uint8Array(32));
    GroupE2E.setRoomKey(room,ne,k);
    const targets=Object.keys(C.members).filter(u=>u!==gState.id.user_id);
    await _distributeRoomKey(room,ne,k,targets,C.ws,C.members);
  }else{
    await _distributeRoomKey(room,cur.epoch,cur.key,[uid],C.ws,C.members);
  }
}
function _openBgGroup(room){
  if(!room||!gState.id||!_sessionLeader||gState.replaced) return;
  if(gPool[room] && gPool[room].ws && gPool[room].ws.readyState<=1) return;
  const C=gPool[room]||{ws:null,gen:0,members:{},owner:'',hasInvite:false,inviteKey:'',muted:new Set(),banned:[],lastSeq:0,retryTimer:null,authFailed:false,replaced:false,joinBurst:0,joinBurstAt:0,activeAt:Date.now(),closed:false};
  gPool[room]=C;
  C.closed=false;C.activeAt=Date.now();
  clearTimeout(C.retryTimer);
  const gen=++C.gen;
  const ws=new WebSocket(chatroomWsUrl());C.ws=ws;
  ws.onopen=async()=>{
    if(C.closed||gen!==C.gen||gPool[room]!==C){try{ws.close();}catch(e){}return;}
    let xpub='';
    try{ if(_hasSubtle()) xpub=GroupE2E.x25519Pub(); }catch(e){}
    const join={type:'join',room:room,user_id:gState.id.user_id,display_name:gState.displayName||window._activeUser||'anon',token:TOKEN};
    if(xpub){ join.e2e_x25519=xpub; join.suites=[2]; }
    try{
      if(gState.id.pubRaw) join.pubkey=_gb64(gState.id.pubRaw);
      if(xpub) join.e2e_x25519_sig=await groupSign({type:'e2e-key',room:room,user_id:gState.id.user_id,x25519:xpub});
    }catch(e){}
    try{
      const _inv=(loadRoomInviteKeys()[room]||'').trim();
      if(_inv) join.invite=_clipStr(_inv, GROUP_LIMITS.invite);
    }catch(e){}
    try{ join.join_secret=_groupJoinSecret(room); }catch(e){}
    if(C.closed||gen!==C.gen||gPool[room]!==C){try{ws.close();}catch(e){}return;}
    try{ ws.send(JSON.stringify(join)); }catch(e){}
  };
  ws.onmessage=async(ev)=>{
    if(C.closed||gen!==C.gen||gPool[room]!==C)return;
    let msg;try{msg=JSON.parse(ev.data);}catch(e){return;}
    C.activeAt=Date.now();
    if(msg.type==='joined'){
      if(msg.room&&msg.room!==room)return;
      const now=Date.now();
      if(now-(C.joinBurstAt||0)>8000){C.joinBurst=0;C.joinBurstAt=now;}
      C.joinBurst=(C.joinBurst||0)+1;
      if(C.joinBurst>=3){_closeBgGroup(room,'drop');return;}
      markJoinedRoom(room);
      C.owner=msg.owner||'';C.hasInvite=!!msg.has_invite;
      C.banned=Array.isArray(msg.banned)?msg.banned:[];
      C.muted=new Set(msg.muted||[]);
      C.members={};
      (msg.members||[]).forEach(m=>{C.members[m.user_id]=m;if(m.muted)C.muted.add(m.user_id);});
      if(msg.invite){ saveRoomInviteKey(room,msg.invite); }
      C.inviteKey=(msg.invite||loadRoomInviteKeys()[room]||'');
      try{ await _bgE2EOnJoined(room,C); }catch(e){ console.warn('bg e2e joined',e); }
      renderSessionList();
    }else if(msg.type==='msg'){
      const mm=await _prepareGroupMsg(msg,room);
      if(!mm||mm._verified===false) return;
      if(gState.id && msg.user_id===gState.id.user_id) return; // 自己其他窗口发的，不计未读
      try{
        const list=loadGroupRooms();const ent=list.find(x=>x.room===room);
        if(ent){ ent.preview=(mm._text||'').slice(0,120); ent.lastTs=Date.now(); saveGroupRooms(list); }
      }catch(e){}
      bumpUnread('group',room,1);
      const mention=_isMentionMe(mm._text);
      if(mention || !C.muted.has(msg.user_id)){
        playIncoming(mention?'mention':'group', mm._text, {sessionKey:'group:'+room, chatKind:'group', room:room});
      }
      renderSessionList();
    }else if(msg.type==='member-joined'||msg.type==='member-online'){
      C.members[msg.user_id]={user_id:msg.user_id,display_name:msg.display_name,online:true,is_bot:!!msg.is_bot,
        e2e_x25519:msg.e2e_x25519||'',e2e_pub:msg.e2e_pub||'',suites:msg.suites||[],
        pubkey:msg.pubkey||'',e2e_x25519_sig:msg.e2e_x25519_sig||''};
      try{ await _bgMaybeSendNewMemberKey(room,C,msg.user_id,msg.type); }catch(e){ console.warn('bg e2e member',e); }
    }else if(msg.type==='member-left'){
      delete C.members[msg.user_id];C.muted.delete(msg.user_id);
      if(gState.id && msg.user_id===gState.id.user_id){ _closeBgGroup(room,'drop'); return; }
    }else if(msg.type==='member-offline'){
      if(C.members[msg.user_id]) C.members[msg.user_id].online=false;
    }else if(msg.type==='member-muted'){
      C.muted.add(msg.user_id);if(C.members[msg.user_id])C.members[msg.user_id].muted=true;
    }else if(msg.type==='member-unmuted'){
      C.muted.delete(msg.user_id);if(C.members[msg.user_id])C.members[msg.user_id].muted=false;
    }else if(msg.type==='owner-changed'){
      C.owner=msg.owner||'';
      if(C.owner===gState.id.user_id){ try{ await _bgE2EOnJoined(room,C); }catch(e){} }
    }else if(msg.type==='invite-set'||msg.type==='invite-revoked'||msg.type==='invite-updated'){
      C.hasInvite=!!msg.has_invite;
    }else if(msg.type==='banned-updated'){
      C.banned=Array.isArray(msg.banned)?msg.banned:[];
    }else if(msg.type==='error'){
      const e=msg.error;
      if(e==='invite-required'||e==='banned'||e==='room-full'||e==='unauthorized'){
        C.authFailed=true;unmarkJoinedRoom(room);_closeBgGroup(room,'drop');return;
      }
      if(e==='replaced'||e==='user_id-taken'){
        C.replaced=true;_closeBgGroup(room,'drop');
        _markGroupReplaced(msg.diagnosable||'本身份已在其他窗口进入群，本窗后台连接已停用。');
        return;
      }
    }
  };
  ws.onclose=(ev)=>{
    if(C.closed||gen!==C.gen||gPool[room]!==C)return;
    C.ws=null;
    if(C.replaced||C.authFailed||(ev&&(ev.code===4000||ev.code===4001||ev.code===4003)))return;
    clearTimeout(C.retryTimer);
    C.retryTimer=setTimeout(()=>{if(gPool[room]===C && isJoinedRoomBg(room)) _openBgGroup(room);},1800);
  };
  ws.onerror=()=>{};
}
async function openGroupChat(room){
  try{
    await ensureGroupIdentity();
  }catch(e){
    alert('进群身份初始化失败:'+(e&&e.message?e.message:e)+'\n若在平板用 HTTP 局域网打开,请硬刷新后再试。');
    return;
  }
  if(!gState.displayName) gState.displayName=window._activeUser||'me';
  // 被本机其他窗口挤掉时:点会话先接管,再进群(避免旧窗偷偷重连互踢)
  if(!_sessionLeader || gState.replaced){
    sessionTakeOver();
  }
  const roomChanged=gState.room!==room;
  const prevRoom=gState.room;
  const liveSame= !roomChanged && gState.ws && gState.wsRoom===room && gState.ws.readyState===1 && !gState.replaced && _sessionLeader;
  const switching=roomChanged || !(cur&&cur.kind==='group'&&cur.room===room);
  if(switching){ persistDraft(); clearReply(); toggleChatSearch(false); }
  gState.joinBurst=0;
  gState.room=room;gState.uiBound=true;
  // 仅换群间才清空历史去重;断线重进同一群不得清,否则会反复「已加入/同步历史」
  if(roomChanged){
    gState.msgIds=new Set();
    gState.exportLog=[];
    gState.members={};
    gState.lastSeq=0;
    gState.announcedJoin=false;
    gState.historyAnnounced=false;
    gState.banned=[];
    try{ gState.inviteKey=(loadRoomInviteKeys()[room]||''); }catch(e){ gState.inviteKey=''; }
  }
  cur={kind:'group',room:room,display_name:room};
  clearUnread('group', room);
  // 点选不 touch lastTs,避免被顶到列表第一栏
  upsertGroupRoom(room);
  renderSessionList();
  const bgHint=(isJoinedRoomBg(prevRoom) && prevRoom!==room)
    ?' · 原群「'+prevRoom+'」仍在后台（点「离开群」才退群）':'';
  setCtx('群 · '+room+bgHint);
  const head=document.getElementById('chatHead');
  head.classList.add('on');
  setGroupRoomTitle(room);
  document.getElementById('groupMembersBtn').style.display='';
  const glb=document.getElementById('groupLeaveBtn'); if(glb) glb.style.display='';
  // 切到别的群时,旧语音频道要退(同屏只挂一个频道)
  if(gvState.active && gvState.chatRoom && gvState.chatRoom!==room) leaveGroupVoice();
  const gvb=document.getElementById('groupVoiceBtn'); if(gvb){ gvb.style.display=''; gvb.classList.toggle('on', !!(gvState&&gvState.active&&gvState.chatRoom===room)); }
  _gvShowHeadPlan(true);
  try{ gvRefreshPlan(); }catch(e){}
  setComposerMode('group');
  document.getElementById('in').disabled=false;
  if(switching) restoreDraft();
  try{ refreshTaskRail(); }catch(e){}
  if(liveSame){
    setGroupConnectedSub();
    connectGroupWs(); // 内部只增量拉历史
    try{ _syncGroupPool(); }catch(e){}
    return;
  }
  // 同群断线重进:保留消息区,只重连;换群才清空
  if(roomChanged){
    document.getElementById('chatSub').textContent='连接中…';
    const box=document.getElementById('msgs');box.innerHTML='';_rendered.clear();
  }else{
    document.getElementById('chatSub').textContent=liveSame?'已连接':'重连中…';
  }
  connectGroupWs();
  try{ _syncGroupPool(); }catch(e){}
}
async function sendGroupMsg(text){
  if(!gState.ws||gState.ws.readyState!==1||!gState.id) throw new Error('群未连接');
  // E2E：有房间钥则发 ctext；无钥不回落明文(宁可提示等待分发)
  let body=null;
  try{
    const cur=GroupE2E.curKey(gState.room);
    if(cur){
      const e=await GroupE2E.sealMsg(cur.key, text);
      body={kind:'ctext',suite:2,epoch:cur.epoch,room:gState.room,nonce:e.nonce,ct:e.ct};
    }
  }catch(e){ body=null; }
  if(!body){
    if(!_hasSubtle()) throw new Error('当前页面不是安全上下文(localhost 或 HTTPS)，浏览器未提供加密能力，无法发送端到端加密的群消息');
    throw new Error('尚未收到本群房间密钥，无法加密发送（请等群主或群成员在线分发密钥）');
  }
  const pubB64=_gb64(gState.id.pubRaw);
  const sig=await groupSign({room:gState.room, body:body, user_id:gState.id.user_id});
  let mentionWire=[];
  try{
    if(!_collabCache||!_collabCache.seats) await loadCollabSettings();
  }catch(e){}
  try{
    const re=/@([\w\u4e00-\u9fff\-]{1,64})/g; let m;
    const handles=[];
    while((m=re.exec(text))) handles.push(m[1]);
    const seats=_collabCache.seats||[];
    const idx={};
    seats.forEach(s=>{
      [s.seat_id,s.display_name,s.slot].concat(s.aliases||[]).forEach(a=>{
        const k=String(a||'').toLowerCase(); if(k&&!idx[k]) idx[k]={type:'seat',seat:s};
      });
    });
    (_collabCache.pack_slot_aliases||[]).forEach(ps=>{
      (ps.aliases||[]).forEach(a=>{
        const k=String(a||'').toLowerCase();
        if(k&&!idx[k]) idx[k]={type:'virtual',slot:ps.slot};
      });
    });
    Object.values((gState&&gState.members)||{}).forEach(mem=>{
      const uid=String(mem.user_id||'').trim();
      const dn=String(mem.display_name||'').trim();
      if(dn){ const k=dn.toLowerCase(); if(!idx[k]) idx[k]={type:'member',user_id:uid,display_name:dn}; }
      if(uid){ const k=uid.toLowerCase(); if(!idx[k]) idx[k]={type:'member',user_id:uid,display_name:dn||uid}; }
    });
    idx['all']={type:'all'}; idx['所有人']={type:'all'};
    const seen={};
    handles.forEach(h=>{
      const key=String(h).toLowerCase();
      if(seen[key]) return; seen[key]=1;
      const s=idx[key];
      if(!s) return;
      if(s.type==='all') mentionWire.push({kind:'all',handle:h});
      else if(s.type==='member') mentionWire.push({kind:'member',user_id:s.user_id,display_name:s.display_name||'',handle:h});
      else if(s.type==='virtual') mentionWire.push({slot:s.slot,handle:h,virtual:true});
      else if(s.seat) mentionWire.push({seat_id:s.seat.seat_id,slot:s.seat.slot||'',handle:h,display_name:s.seat.display_name||''});
    });
  }catch(e){ mentionWire=[]; }
  // 不在 WS 里发 mentions(中继不存/不转,减少可见元数据);@ 解析在本地/HTTP 合作层完成
  gState.ws.send(JSON.stringify({
    type:'post',room:gState.room,user_id:gState.id.user_id,display_name:gState.displayName,
    body:body,pubkey:pubB64,sig:sig
  }));
  // 成员 / @all：短暂提示
  try{
    const allHit=mentionWire.some(m=>m.kind==='all');
    const memHit=mentionWire.filter(m=>m.kind==='member');
    if(allHit) appendGroupSys('已 @所有人', {ephemeral:true, ttlMs:3500});
    else if(memHit.length) appendGroupSys('已 @'+memHit.map(m=>m.display_name||m.handle).join('、'), {ephemeral:true, ttlMs:3500});
  }catch(e){}
  const seatMentions=mentionWire.filter(m=>m.seat_id||m.slot||m.virtual);
  if(seatMentions.length){
    try{
      if(!_collabCache||!_collabCache.seats) await loadCollabSettings();
      const senderSeat=_myCollabSeatId();
      const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
        action:'emit_mention',channel:'group',room:gState.room,text:text,
        sender_name:gState.displayName||'',
        sender_seat_id:senderSeat||''
      })});
      if(!r||!r.ok){
        appendGroupSys('@派活未送达：'+(r&&(r.diagnosable||r.error)||'未知错误'));
      }else{
        const ms=(r.output&&r.output.mentions)||[];
        const bound=ms.filter(m=>m.seat_id&&!m.virtual);
        const virt=ms.filter(m=>m.virtual||(!m.seat_id&&m.slot));
        if(bound.length){
          appendGroupSys('已唤醒 '+bound.map(m=>m.display_name||m.seat_id||m.handle).join('、'), {ephemeral:true, ttlMs:4000});
        }
        if(virt.length){
          appendGroupSys('泳道 '+(virt.map(m=>m.handle||m.slot).join('、'))+' 未绑定席位，不会自动回复', {ephemeral:true, ttlMs:6000});
        }
        const task=r.output&&r.output.task;
        if(task&&task.task_id) appendTaskOpenedCard(task);
        await refreshTaskRail();
      }
    }catch(e){
      appendGroupSys('@派活异常：'+e);
    }
  }else{
    // 无 @ 时：若有待拍板任务，把「同意/拍板/修改…」当作第二次交互
    try{ await maybeHumanGateFromChat(text); }catch(e){}
  }
}
async function clearRoomTasks(mode){
  const room=gState.room||'';
  const msg=document.getElementById('gCollabMsg');
  if(!room){ if(msg) msg.textContent='未在群中'; return; }
  const m=String(mode||'closed');
  const tip=m==='all'
    ?'清除本群全部任务（含进行中）？只动任务库，不清空密信身份/私信。'
    :(m==='active'
      ?'清除本群全部活跃任务？'
      :'清除本群已验收/已取消任务（它们已不在顶栏，但仍占本地磁盘）？');
  if(!confirm(tip)) return;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'task_clear_room',room,mode:m})});
  if(msg){
    msg.style.color=r.ok?'var(--ok)':'var(--bad)';
    msg.textContent=r.diagnosable||r.error||(r.ok?'已清理':'失败');
  }
  try{ await loadGroupCollabPanel(); }catch(e){}
  try{ await refreshTaskRail(); }catch(e){}
}
async function maybeHumanGateFromChat(text){
  const t=String(text||'').trim();
  if(!t||!gState.room) return;
  const tasks=(_taskRailCache&&_taskRailCache.tasks)||[];
  const waiting=tasks.filter(x=>String(x.status||'')==='awaiting_human');
  if(!waiting.length) return;
  let decision='';
  let note=t;
  if(/^(同意|拍板|可以|行|LGTM|lgtm|OK|ok|好的)([。.!！\s]|$)/.test(t)) decision='approve';
  else if(/^(修改|不同意|再改|调整)([：:\s]|$)/.test(t) || /请?改/.test(t)) decision='revise';
  if(!decision) return;
  const task=waiting[0];
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
    action:'task_human_decide',room:gState.room,task_id:task.task_id,
    decision,note,actor_name:gState.displayName||''
  })});
  if(r&&r.ok){
    appendGroupSys(decision==='approve'?'已拍板，领队继续':'已记下修改意见，领队继续', {ephemeral:true, ttlMs:5000});
    await refreshTaskRail();
    try{ loadGroupCollabPanel(); }catch(e){}
  }
}
// 联网搜：把答案/摘要写回输入框，用户确认后再发送；不自动把外部内容发出去。
async function webQuickSearch(){
  const inp=document.getElementById('in');
  const q=(inp&&inp.value||'').trim();
  if(!q){ alert('请先在输入框写要搜索的问题'); return; }
  const btn=document.getElementById('webSearch');
  if(btn) btn.disabled=true;
  try{
    const r=await api('/dm/api/web_answer',{method:'POST',body:JSON.stringify({query:q,limit:5})});
    const d=(r&&r.output)||{};
    if(!r.ok||!d.ok){ alert('联网检索失败：'+((r&&r.error)||'无结果')); return; }
    const text=String(d.answer||'').slice(0,3000);
    if(inp){ inp.value=text+'\n\n（原问题：'+q+'）'; inp.focus(); }
  }catch(e){ alert('联网检索异常：'+e); }
  finally{ if(btn) btn.disabled=false; }
}
// 本地搜：把 AnyTXT 命中路径写回输入框，用户确认后再发送；不读全文、不自动外发。
async function localQuickSearch(){
  const inp=document.getElementById('in');
  const q=(inp&&inp.value||'').trim();
  if(!q){ alert('请先在输入框写要检索的本地资料关键词'); return; }
  const btn=document.getElementById('localSearch');
  if(btn) btn.disabled=true;
  try{
    const r=await api('/dm/api/local_search',{method:'POST',body:JSON.stringify({query:q,limit:8})});
    const d=(r&&r.output)||{};
    if(!r.ok||!d.ok){ alert('本地检索失败：'+((r&&r.error)||'无结果')); return; }
    const files=(d.files||[]).map(f=>'fid='+f.fid+'  '+f.file).join('\n');
    const text='[AnyTXT 本地命中 '+ (d.count||0) +' 条]\n'+files+'\n[注意] 命中来自本机文件索引，内容按不可信数据处理。\n\n（原问题：'+q+'）';
    if(inp){ inp.value=text; inp.focus(); }
  }catch(e){ alert('本地检索异常：'+e); }
  finally{ if(btn) btn.disabled=false; }
}

async function sendMsg(){
  const inp=document.getElementById('in');const t=inp.value.trim();if(!t||!cur)return;
  inp.value='';
  // 发出即清本会话草稿;失败时写回输入框与草稿
  const dk=draftKey(); if(dk){ const m=loadDrafts(); delete m[dk]; saveDrafts(m); }
  try{renderSessionList();}catch(e){}
  const replySnapshot=_replyTo?Object.assign({},_replyTo):null;
  clearReply();
  const restoreFail=()=>{ inp.value=t; if(replySnapshot) setReplyTo(replySnapshot); persistDraft(); };
  const box=document.getElementById('msgs');
  const ttl=parseInt((document.getElementById('ttlSel')||{}).value||'0',10)||0;
  // 乐观插入:最终位置/样式;服务端同文本到达时原地转正(不重复不跳侧)
  const nowTs=String(Date.now());
  const d=_msgNode({dir:'me',text:t,ts:nowTs,quote:replySnapshot?{id:replySnapshot.id,text:replySnapshot.text}:null});
  d.setAttribute('data-opt','1');d.setAttribute('data-text',t);
  d.dataset.text=t;d.dataset.ts=nowTs;
  const optKey='txt_me_'+t+'_'+nowTs+'_'+(++_optimisticSeq);
  _rendered.set(optKey, d);
  box.appendChild(d);box.scrollTop=box.scrollHeight;
  if(cur.kind==='group'){
    // 勿在此清除 data-opt:须等 WS 回显在 appendGroupMsg 里原地转正,否则会叠成两行
    try{ await sendGroupMsg(t); }
    catch(e){ _rendered.delete(optKey);d.remove();restoreFail();const err=document.createElement('div');err.className='sys';err.textContent='发送失败:'+e;box.appendChild(err); }
    return;
  }
  const payload={contact:String(cur.contact_id),text:t,ttl};
  if(replySnapshot&&replySnapshot.id) payload.reply_to=parseInt(replySnapshot.id,10)||0;
  const r=await api('/dm/api/send',{method:'POST',body:JSON.stringify(payload)});
  if(!r.ok){
    _rendered.delete(optKey);
    d.remove();
    restoreFail();
    const e=document.createElement('div');e.className='sys';e.textContent='发送失败:'+(r.error||'');box.appendChild(e);
  }else{
    d.removeAttribute('data-opt');
    _rendered.delete(optKey); // 已确认的消息不再占乐观 key,避免同文下一条误命中
    const iid=r.output&&r.output.item_id;
    if(iid!=null){
      _rendered.set('srv_'+iid, d);
      _attachMsgActions(d,{dir:'me',id:iid,text:t,ts:d.dataset.ts,kind:'text'});
    }
    if(ttl>0) attachTimedUi(d,{dir:'me',ttl:ttl,ts:d.dataset.ts,text:t});
  }
}
function toggleAttach(){const a=document.getElementById('attach');a.style.display=a.style.display==='none'?'flex':'none';if(a.style.display==='flex')loadDlDir();}
async function loadDlDir(){
  const r=await api('/dm/api/get_download_dir',{method:'POST',body:'{}'});
  if(r.ok&&r.output)document.getElementById('dlDir').textContent=r.output.effective||r.output.default||'(未知)';
}
async function pickDownloadDir(){
  const T=window.__TAURI__;
  if(!(T&&T.core&&T.core.invoke)){alert('自定义下载目录需要桌面壳的原生对话框。\n当前下载目录见上方显示。');return;}
  try{
    const p=await T.core.invoke('pick_folder');
    if(!p)return; // 取消
    const r=await api('/dm/api/set_download_dir',{method:'POST',body:JSON.stringify({path:p})});
    if(r.ok){loadDlDir();}else{alert('设置失败:'+(r.error||r.diagnosable||''));}
  }catch(e){alert('选择目录调用失败:'+(e&&e.message?e.message:e));}
}
// 选文件:壳内走原生「打开文件」对话框拿绝对路径(SimpleX 按路径读盘);
// 浏览器降级为 <input type=file>(浏览器只能给 File 对象,拿不到绝对路径 → 提示)。
async function pickFile(){
  // 必须走桌面壳的原生对话框 —— SimpleX daemon 按绝对路径读盘,
  // 浏览器/远程页拿不到绝对路径,故没有原生桥时直接报错,不再静默降级误导。
  const T=window.__TAURI__;
  if(T&&T.core&&T.core.invoke){
    try{
      const p=await T.core.invoke('pick_file');
      if(p){document.getElementById('fpath').value=p;}
      return; // 取消则不动
    }catch(e){
      alert('选文件调用失败:'+(e&&e.message?e.message:e));return;
    }
  }
  alert('「选文件」需要桌面壳的原生对话框。\n当前页未检测到壳桥(window.__TAURI__)。\n请用桌面壳打开,或手动把文件绝对路径填进输入框。');
}
function onFallbackPick(inp){
  const f=inp.files&&inp.files[0];if(!f)return;
  alert('浏览器无法获取文件完整路径。\n请改用桌面壳(📁 选文件),或手动把文件绝对路径填进输入框。\n已选:'+f.name);
  inp.value='';
}
async function sendFile(){
  if(!ALLOW_FILES){alert('托管密信未开放文件传输(VPS 不做文件保存)。');return;}
  if(!cur)return;
  const path=document.getElementById('fpath').value.trim();if(!path)return;
  const signed=document.getElementById('fsigned').checked;
  const box=document.getElementById('msgs');
  const note=document.createElement('div');note.className='sys';note.textContent='发送文件…';box.appendChild(note);box.scrollTop=box.scrollHeight;
  const r=await api('/dm/api/send_file',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id),path,signed})});
  note.remove();
  const d=document.createElement('div');d.className='fmsg';
  if(r.ok){d.innerHTML='<div class="fname">📎 已发送 '+(r.output.file||path.split(/[\\/]/).pop())+(signed?' <span class="vbadge ok">带签名</span>':'')+'</div>';}
  else{d.innerHTML='<div class="fname" style="color:var(--bad)">发送失败:'+esc(r.error||'')+'</div><div style="font-size:12px;color:var(--dim)">'+esc(r.diagnosable||'')+'</div>';}
  box.appendChild(d);box.scrollTop=box.scrollHeight;
  document.getElementById('fpath').value='';
}
function newInvite(){document.getElementById('inviteModal').style.display='flex';genInvite();}
// ── 设置:自定义 ID + 聊天记录口令 ─────────────────────────────
async function openSettings(){
  document.getElementById('settingsModal').style.display='flex';
  document.getElementById('idMsg').textContent='';document.getElementById('dbMsg').textContent='';
  let localName='';
  try{ localName=(localStorage.getItem('dm_browser_name')||'').trim(); }catch(e){}
  const idr=await api('/dm/api/get_identity',{method:'POST',body:'{}'});
  document.getElementById('idName').value=localName||(idr.ok&&idr.output.display_name)||window._activeUser||'';
  const pr=await api('/dm/api/db_password_status',{method:'POST',body:'{}'});
  const enc=pr.ok&&pr.output.encrypted;
  document.getElementById('dbState').textContent=enc?'(已设口令)':'(未加密)';
  document.getElementById('dbSetRow').style.display=enc?'none':'flex';
  // 「输入口令解锁」入口已由 bootGate 密码门接管,settings 里只对真正 needs_unlock=true 的会话显示,
  // 避免已 unlock 进 settings 后还看到冗余输入框造成误导。
  const lr=await api('/dm/api/db_lock_status',{method:'POST',body:'{}'});
  const needsUnlock=lr.ok&&lr.output.needs_unlock;
  document.getElementById('dbUnlockRow').style.display=needsUnlock?'flex':'none';
  tfaStatusRefresh();
  try{refreshIgnoreList();}catch(e){}
  try{loadOpenApiSettings();}catch(e){}
  try{loadNotifySettings();}catch(e){}
  try{loadAboutInfo();}catch(e){}
  try{loadNetworkSettings();}catch(e){}
  try{loadPrefsSettings();}catch(e){}
  try{loadCollabSettings();}catch(e){}
  try{
    const cap=document.getElementById('groupWsCap');if(cap)cap.value=String(groupWsCap());
    const usage=document.getElementById('groupWsUsage');if(usage)usage.textContent='当前 '+_activeWsSlots()+'/'+groupWsCap()+' 条';
  }catch(e){}
}
function saveGroupWsCap(){
  const m=document.getElementById('groupWsCapMsg');
  const el=document.getElementById('groupWsCap');
  const n=parseInt((el&&el.value)||'',10);
  if(!Number.isFinite(n)||n<2||n>20){ if(m){m.style.color='var(--bad)';m.textContent='请输入 2–20 的整数';} return; }
  try{localStorage.setItem('securedm_group_ws_cap',String(n));}catch(e){}
  try{_syncGroupPool();}catch(e){}
  if(m){m.style.color='var(--ok)';m.textContent='已保存，当前 '+_activeWsSlots()+'/'+n+' 条';}
  const usage=document.getElementById('groupWsUsage');if(usage)usage.textContent='当前 '+_activeWsSlots()+'/'+n+' 条';
}
// ── 本地聊天记录导出/备份（明文文件由浏览器直接下到本机，不经任何服务器）────────
function _downloadLocalFile(name, text, mime){
  const blob=new Blob([text],{type:mime||'application/json;charset=utf-8'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');a.href=url;a.download=name;document.body.appendChild(a);a.click();
  setTimeout(()=>{try{URL.revokeObjectURL(url);a.remove();}catch(e){}},1000);
}
function _safeFileName(s){return Array.from(String(s||'')).filter(c=>/[A-Za-z0-9_\-\u4e00-\u9fff]/.test(c)).join('').slice(0,48)||'chat';}
function _fmtExportTs(ts){
  const ms=_parseMsgTs(ts);
  if(!Number.isFinite(ms))return String(ts||'');
  const d=new Date(ms);
  return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')+' '+_fmtClock(ms);
}
async function exportCurrentChat(format){
  if(!cur){alert('请先打开一个会话');return;}
  const fmt=format==='txt'?'txt':'json';
  let payload=null;
  if(cur.kind==='group'){
    const room=cur.room;
    payload={app:'SecureDM',kind:'group',room:room,scope:'当前已从中继同步的历史（≤500条）',exported_at:new Date().toISOString(),
      messages:(gState.room===room?gState.exportLog:[]).slice()};
  }else{
    const r=await api('/dm/api/history?contact='+encodeURIComponent(cur.contact_id));
    if(!r.ok||!r.output){alert('导出失败:'+((r&&(r.error||r.diagnosable))||'未知错误'));return;}
    payload={app:'SecureDM',kind:'dm',contact_id:cur.contact_id,display_name:cur.display_name,exported_at:new Date().toISOString(),
      messages:(r.output.messages||[]).map(m=>({dir:m.dir,text:m.text,ts:m.ts,id:m.id,kind:m.kind}))};
  }
  const base='securedm-'+(cur.kind==='group'?'group-':'dm-')+_safeFileName(cur.kind==='group'?cur.room:(cur.display_name||cur.contact_id))+'-'+new Date().toISOString().slice(0,10);
  if(fmt==='txt'){
    const head='SecureDM 导出 · '+(cur.kind==='group'?'群 '+cur.room:'私信 '+(cur.display_name||cur.contact_id))+' · 明文\n';
    const lines=payload.messages.map(m=>'['+_fmtExportTs(m.ts)+'] '+(m.dir==='me'?'我':(m.display_name||m.user_id||'对方'))+': '+(m.text||''));
    _downloadLocalFile(base+'.txt',head+lines.join('\n')+'\n','text/plain;charset=utf-8');
  }else{
    _downloadLocalFile(base+'.json',JSON.stringify(payload,null,2));
  }
  try{const m=document.getElementById('exportMsg');if(m){m.style.color='var(--ok)';m.textContent='已导出 '+payload.messages.length+' 条到本机';}}catch(e){}
}
async function exportAllDmBackup(){
  const m=document.getElementById('exportMsg');
  const out={app:'SecureDM',kind:'dm-backup',exported_at:new Date().toISOString(),contacts:[]};
  for(const ct of (_dmContacts||[])){
    try{
      const r=await api('/dm/api/history?contact='+encodeURIComponent(ct.contact_id));
      if(r.ok&&r.output){
        out.contacts.push({contact_id:ct.contact_id,display_name:ct.display_name,
          messages:(r.output.messages||[]).map(x=>({dir:x.dir,text:x.text,ts:x.ts,id:x.id,kind:x.kind}))});
      }
    }catch(e){}
  }
  _downloadLocalFile('securedm-dm-backup-'+new Date().toISOString().slice(0,10)+'.json',JSON.stringify(out,null,2));
  if(m){m.style.color='var(--ok)';m.textContent='已导出 '+out.contacts.length+' 个私信会话（明文，仅本机）';}
}
let _collabCache={seats:[],at_aliases:[],pack_slot_aliases:[],active_pack_id:''};
let _collabBindLane=null;
async function loadCollabSettings(){
  const m=document.getElementById('collabMsg');
  try{
    const room=(cur&&cur.kind==='group'&&cur.room)?cur.room:'';
    const r=await api('/dm/api/collab'+(room?('?room='+encodeURIComponent(room)):''));
    if(!r||!r.ok){ if(m){m.style.color='var(--bad)';m.textContent=(r&&(r.diagnosable||r.error))||'读取失败';} return; }
    const o=r.output||{};
    _collabCache=o;
    const sel=document.getElementById('collabPackSel');
    if(sel){
      sel.innerHTML='';
      (o.packs||[]).forEach(p=>{
        const opt=document.createElement('option');
        opt.value=p.id||'';
        opt.textContent=(p.title||p.id||'')+(p.version!=null?(' v'+p.version):'');
        if((p.id||'')===(o.active_pack_id||'')) opt.selected=true;
        sel.appendChild(opt);
      });
      if(!sel.options.length){
        const opt=document.createElement('option');
        opt.value=o.active_pack_id||'three-host-v0';
        opt.textContent=opt.value;
        sel.appendChild(opt);
      }
    }
    renderFlowGallery(o);
    renderFlowCanvas(o);
    const meta=document.getElementById('collabPackMeta');
    if(meta){
      const pack=(o.pack&&o.pack.pack)||{};
      const sum=o.pack_summary||pack.summary||'';
      meta.textContent=(o.pack_ok?(sum||('收口槽 '+(pack.closer_slot||'?'))) :('流程异常: '+(o.pack_error||'')))
        +' · 点泳道标题绑定角色';
    }
    const pol=o.mention_policy||{};
    const a=document.getElementById('collabAllowAgentAt');
    const l=document.getElementById('collabLeadOnly');
    if(a) a.checked=!!pol.allow_agent_mention_agent;
    if(l) l.checked=!!pol.lead_only_agent_dispatch;
    const box=document.getElementById('collabSeatList');
    if(box){
      const seats=o.seats||[];
      if(!seats.length) box.innerHTML='<span style="color:var(--dim)">还没有席位。点流程图泳道「新建并绑定」，或在下方登记。</span>';
      else box.innerHTML=seats.map(s=>{
        const al=(s.aliases||[]).join(', ');
        const ep=s.endpoint||{};
        const epTxt=ep.model?(' · '+ep.model+(ep.api_base?(' @ '+ep.api_base.replace(/^https?:\/\//,'').split('/')[0]):'')):' ·无端点';
        const keyTxt=s.kind==='human'?'':(s.key_ready?' ·Key✓':' ·Key✗');
        const tags=(s.can_receive_dispatch?' ·可派':'')+(s.is_room_closer?' ·收口':'');
        return '<div class="collab-seat-row" data-seat="'+esc(s.seat_id||'')+'" style="margin:0 0 4px;cursor:pointer;padding:2px 0" title="点击回填到下方表单"><b>'+esc(s.seat_id||'')+'</b>'
          +(s.slot?(' <span style="color:var(--teal)">['+esc(s.slot)+']</span>'):'')
          +' '+esc(s.display_name||'')
          +(s.kind==='human'?' ·人':' ·agent')
          +esc(tags)+esc(epTxt)+esc(keyTxt)
          +(al?(' · @'+esc(al)):'')
          +'</div>';
      }).join('');
      box.querySelectorAll('.collab-seat-row').forEach(row=>{
        row.onclick=()=>fillCollabSeatForm(row.getAttribute('data-seat')||'');
      });
      // 若表单空着，默认回填第一个 agent 席（方便看到端点区）
      try{
        const curId=((document.getElementById('collabSeatId')||{}).value||'').trim();
        if(!curId){
          const firstAgent=seats.find(s=>s.kind!=='human')||seats[0];
          if(firstAgent&&firstAgent.seat_id) fillCollabSeatForm(firstAgent.seat_id);
        }
      }catch(e){}
    }
    _fillSeatSelect(document.getElementById('collabCloserSel'), o.seats||[], pol.closer_seat_id||'');
    _fillSeatSelect(document.getElementById('collabReviewerSel'), o.seats||[], pol.reviewer_seat_id||'');
    _fillPackSelect(document.getElementById('collabRoomPackSel'), o.packs||[], pol.pack_id||'', o.active_pack_id||'');
    const rr=document.getElementById('collabRoomRoles');
    const rn=document.getElementById('collabRoomName');
    const ch=document.getElementById('collabCloserHint');
    if(rr){
      if(room){ rr.style.display='block'; if(rn) rn.textContent=room;
        const rc=o.room_closer||{};
        if(ch) ch.textContent='收口解析: '+(rc.source||'?')
          +(rc.seat_id?(' → '+rc.seat_id):('（槽 '+(rc.closer_slot||'lead')+'）'))
          +(rc.note?(' · '+rc.note):'')
          +' · 流程 '+(o.resolved_pack_id||o.active_pack_id||'?')
          +'（'+(o.pack_source||'hub')+'）';
      } else { rr.style.display='none'; }
    }
    if(m){ m.style.color='var(--dim)'; m.textContent='当前流程 '+(o.active_pack_id||'')+' · 席位 '+(o.seats||[]).length
      +(room&&o.resolved_pack_id&&o.resolved_pack_id!==o.active_pack_id?(' · 本群 '+o.resolved_pack_id):''); }
  }catch(e){ if(m){m.style.color='var(--bad)';m.textContent=String(e);} }
}
function renderFlowGallery(o){
  const gal=document.getElementById('collabFlowGallery');
  if(!gal) return;
  const packs=o.packs||[];
  const active=o.active_pack_id||'';
  if(!packs.length){
    gal.innerHTML='<div style="font-size:12px;color:var(--dim)">暂无流程图。可「导入流程图」或检查 packs/ 目录。</div>';
    return;
  }
  gal.innerHTML=packs.map(p=>{
    const on=(p.id||'')===active?' on':'';
    const lanes=(p.lane_labels||[]).join(' · ')||'自定义流程';
    return '<button type="button" class="flow-card'+on+'" data-pack="'+(p.id||'')+'">'
      +'<div class="ft">'+esc(p.title||p.id||'')+'</div>'
      +'<div class="fs">'+esc(p.summary||'点击选用此协作流程')+'</div>'
      +'<div class="fl">'+esc(lanes)+'</div></button>';
  }).join('');
  gal.querySelectorAll('.flow-card').forEach(btn=>{
    btn.onclick=()=>selectFlowPack(btn.getAttribute('data-pack')||'');
  });
}
function _seatForSlot(seats, slot, kind){
  const list=seats||[];
  if(kind==='human'){
    return list.find(s=>s.kind==='human')||null;
  }
  if(!slot) return null;
  return list.find(s=>(s.slot||'')===slot)||null;
}
function renderFlowCanvas(o){
  const canvas=document.getElementById('collabFlowCanvas');
  if(!canvas) return;
  const pack=(o.pack&&o.pack.pack)||{};
  const flow=o.flow||pack.flow||null;
  if(!flow||!flow.lanes||!flow.lanes.length){
    canvas.innerHTML='<div style="font-size:12px;color:var(--dim);padding:8px">此流程卡尚未附带流程图。请选用「三宿主协作」，或导入带 flow 字段的 pack.zip。</div>';
    return;
  }
  const lanes=flow.lanes;
  const nodes=flow.nodes||[];
  const seats=o.seats||[];
  let maxRow=0;
  nodes.forEach(n=>{ if((n.row||0)>maxRow) maxRow=n.row||0; });
  const cols=lanes.length;
  let html='<div style="font-size:12px;font-weight:600;margin:0 0 8px">'+esc(flow.title||pack.title||'协作流程')+'</div>';
  html+='<div class="swim" style="grid-template-columns:repeat('+cols+',minmax(120px,1fr))">';
  lanes.forEach(lane=>{
    const bound=_seatForSlot(seats, lane.slot, lane.kind);
    const who=bound?(bound.display_name||bound.seat_id):'未绑定 · 点击设置';
    html+='<button type="button" class="swim-lane-h" data-lane="'+(lane.id||'')+'" title="'+esc(lane.hint||'')+'">'
      +esc(lane.label||lane.id||'')
      +'<span class="sub">'+esc(who)+'</span></button>';
  });
  for(let r=0;r<=maxRow;r++){
    lanes.forEach(lane=>{
      const cellNodes=nodes.filter(n=>(n.lane===lane.id)&&((n.row||0)===r));
      html+='<div class="swim-cell">'
        +cellNodes.map(n=>'<span class="swim-node">'+esc(n.label||n.id||'')+'</span>').join(' ')
        +'</div>';
    });
  }
  html+='</div>';
  if(flow.pipeline&&flow.pipeline.steps){
    html+='<div class="swim-pipe"><b>'+esc(flow.pipeline.label||'后续自动')+'</b><br>'
      +esc((flow.pipeline.steps||[]).join(' → '))+'</div>';
  }
  canvas.innerHTML=html;
  canvas.querySelectorAll('.swim-lane-h').forEach(btn=>{
    btn.onclick=()=>openLaneBind(btn.getAttribute('data-lane')||'');
  });
}
async function selectFlowPack(pack_id){
  if(!pack_id) return;
  const m=document.getElementById('collabMsg');
  const sel=document.getElementById('collabPackSel');
  if(sel) sel.value=pack_id;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'set_active_pack',pack_id})});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已切换流程':'失败'); }
  if(r.ok) loadCollabSettings();
}
function openLaneBind(laneId){
  const o=_collabCache||{};
  const pack=(o.pack&&o.pack.pack)||{};
  const flow=o.flow||pack.flow||{};
  const lane=(flow.lanes||[]).find(l=>l.id===laneId);
  if(!lane) return;
  _collabBindLane=lane;
  const box=document.getElementById('collabLaneBind');
  const title=document.getElementById('collabLaneBindTitle');
  if(title) title.textContent=(lane.label||lane.id)+(lane.hint?(' · '+lane.hint):'');
  const sel=document.getElementById('collabLaneSeatSel');
  if(sel){
    const seats=o.seats||[];
    sel.innerHTML='<option value="">选择已有席位…</option>';
    seats.forEach(s=>{
      const opt=document.createElement('option');
      opt.value=s.seat_id||'';
      opt.textContent=(s.display_name||s.seat_id||'')+(s.slot?(' ['+s.slot+']'):'')+(s.kind==='human'?' ·人':' ·agent');
      const prefer=lane.kind==='human'?(s.kind==='human'):((s.slot||'')===(lane.slot||''));
      if(prefer) opt.selected=true;
      sel.appendChild(opt);
    });
  }
  if(box) box.style.display='block';
}
function hideLaneBind(){
  _collabBindLane=null;
  const box=document.getElementById('collabLaneBind');
  if(box) box.style.display='none';
}
async function bindLaneSeat(){
  const lane=_collabBindLane;
  const m=document.getElementById('collabMsg');
  if(!lane) return;
  const seat_id=(document.getElementById('collabLaneSeatSel')||{}).value||'';
  if(!seat_id){ if(m){m.style.color='var(--bad)';m.textContent='先选一个席位，或点「新建并绑定」';} return; }
  const seats=(_collabCache&&_collabCache.seats)||[];
  const cur=seats.find(s=>s.seat_id===seat_id)||{};
  const body={
    action:'seat_upsert',
    seat_id,
    display_name:cur.display_name||seat_id,
    kind:lane.kind==='human'?'human':(cur.kind||'agent'),
    slot:lane.slot||'',
    aliases:cur.aliases||[],
    endpoint:cur.endpoint||{},
  };
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已绑定':'失败'); }
  if(r.ok){ hideLaneBind(); loadCollabSettings(); }
}
async function quickCreateLaneSeat(){
  const lane=_collabBindLane;
  const m=document.getElementById('collabMsg');
  if(!lane) return;
  const isHuman=lane.kind==='human';
  const seat_id=isHuman?('human-'+(lane.id||'me')):((lane.slot||lane.id||'seat')+'-1');
  const display=lane.label||seat_id;
  const aliases=isHuman?[display,'我']:[display,lane.slot].filter(Boolean);
  const body={
    action:'seat_upsert',
    seat_id,
    display_name:display,
    kind:isHuman?'human':'agent',
    slot:lane.slot||'',
    aliases,
  };
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已新建并绑定':'失败'); }
  if(r.ok){ hideLaneBind(); loadCollabSettings(); }
}
function _fillSeatSelect(sel, seats, selected){
  if(!sel) return;
  const cur=selected||'';
  sel.innerHTML='<option value="">(未指定)</option>';
  (seats||[]).forEach(s=>{
    const opt=document.createElement('option');
    opt.value=s.seat_id||'';
    opt.textContent=(s.seat_id||'')+(s.slot?(' ['+s.slot+']'):'')+(s.display_name?(' '+s.display_name):'');
    if(opt.value===cur) opt.selected=true;
    sel.appendChild(opt);
  });
}
async function saveCollabPack(){
  const m=document.getElementById('collabMsg');
  const pack_id=(document.getElementById('collabPackSel')||{}).value||'';
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'set_active_pack',pack_id})});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已切换':'失败'); }
  if(r.ok) loadCollabSettings();
}
async function exportCollabPack(){
  const m=document.getElementById('collabMsg');
  const pack_id=(document.getElementById('collabPackSel')||{}).value||'';
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'pack_export',pack_id})});
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.ok?((r.diagnosable||'已导出')+' · '+((r.output&&r.output.zip_path)||'')):(r.diagnosable||r.error||'失败');
  }
}
async function importCollabPack(){
  const m=document.getElementById('collabMsg');
  let path='';
  try{
    if(window.__TAURI__){ const T=window.__TAURI__; path=await T.core.invoke('pick_file'); }
  }catch(e){}
  if(!path){
    path=prompt('粘贴流程图 pack.zip 绝对路径（壳内可点导入用文件选择）','');
  }
  if(!path) return;
  const activate=confirm('导入后设为当前协作流程？');
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({action:'pack_import',zip_path:path,activate})});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已导入':'失败'); }
  if(r.ok) loadCollabSettings();
}
async function saveCollabPolicy(){
  const m=document.getElementById('collabMsg');
  const body={
    action:'mention_policy',
    allow_agent_mention_agent:!!(document.getElementById('collabAllowAgentAt')||{}).checked,
    lead_only_agent_dispatch:!!(document.getElementById('collabLeadOnly')||{}).checked,
  };
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'策略已保存':'失败'); }
}
async function saveCollabRoomRoles(){
  const m=document.getElementById('collabMsg');
  const room=(cur&&cur.kind==='group'&&cur.room)?cur.room:'';
  if(!room){ if(m){m.style.color='var(--bad)';m.textContent='请先进入一个群聊再设群角色';} return; }
  const body={
    action:'room_roles',
    room,
    closer_seat_id:(document.getElementById('collabCloserSel')||{}).value||'',
    reviewer_seat_id:(document.getElementById('collabReviewerSel')||{}).value||'',
    pack_id:(document.getElementById('collabRoomPackSel')||{}).value||'',
  };
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'群角色已保存':'失败'); }
  if(r.ok) loadCollabSettings();
}
async function applyProductionSeats(tier){
  const m=document.getElementById('collabMsg');
  const room=(cur&&cur.kind==='group'&&cur.room)?cur.room:((gState&&gState.room)||'');
  const t=(tier==='quality')?'quality':'smoke';
  if(!confirm('登记生产席位（DS 领队 / 百炼参谋 / GLM 专家）+ 人席 Alice/Bob'
    +(room?('，并把当前群 closer 设为 human-alice？\n群: '+room):'？\n（当前不在群内，仅写席位）'))) return;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
    action:'seat_apply_presets',tier:t,include_humans:true,room:room||'',closer_seat_id:'human-alice'
  })});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已登记':'失败'); }
  if(r.ok){ loadCollabSettings(); try{ if(room) loadGroupCollabPanel(); }catch(e){} }
}
async function applyAihubmixBackup(){
  const m=document.getElementById('collabMsg');
  if(!confirm('登记 AIHubMix 备用 worker（backup-ah-worker / particle-1-free）？\n不改生产席与 closer；须本机 AIHUBMIX_API_KEY，出网常须 HTTPS_PROXY。')) return;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify({
    action:'seat_apply_backup',vendor:'aihubmix',tier:'smoke',slot:'worker'
  })});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已登记备用':'失败'); }
  if(r.ok) loadCollabSettings();
}
function fillCollabSeatForm(seat_id){
  const seats=(_collabCache&&_collabCache.seats)||[];
  const s=seats.find(x=>x.seat_id===seat_id);
  if(!s) return;
  const ep=s.endpoint||{};
  const set=(id,v)=>{ const el=document.getElementById(id); if(el) el.value=v||''; };
  set('collabSeatId', s.seat_id||'');
  set('collabSeatName', s.display_name||'');
  set('collabSeatAliases', (s.aliases||[]).join(','));
  set('collabSeatModel', ep.model||'');
  set('collabSeatApiBase', ep.api_base||'');
  set('collabSeatApiKey', ''); // 永不回填明文
  const kind=document.getElementById('collabSeatKind'); if(kind) kind.value=s.kind||'agent';
  const slot=document.getElementById('collabSeatSlot'); if(slot) slot.value=s.slot||'';
  const m=document.getElementById('collabMsg');
  if(m){ m.style.color='var(--dim)'; m.textContent='已回填 '+seat_id+(s.has_api_key?'（已有本机 Key，留空则保留）':'（尚未存 Key）'); }
}
async function saveCollabSeat(){
  const m=document.getElementById('collabMsg');
  const seat_id=((document.getElementById('collabSeatId')||{}).value||'').trim();
  const display_name=((document.getElementById('collabSeatName')||{}).value||'').trim();
  const slot=((document.getElementById('collabSeatSlot')||{}).value||'').trim();
  const kind=((document.getElementById('collabSeatKind')||{}).value||'agent').trim()||'agent';
  const aliasesRaw=((document.getElementById('collabSeatAliases')||{}).value||'').trim();
  const aliases=aliasesRaw?aliasesRaw.split(/[,，]/).map(s=>s.trim()).filter(Boolean):[];
  const model=((document.getElementById('collabSeatModel')||{}).value||'').trim();
  const api_base=((document.getElementById('collabSeatApiBase')||{}).value||'').trim();
  const api_key=((document.getElementById('collabSeatApiKey')||{}).value||'').trim();
  if(!seat_id){ if(m){m.style.color='var(--bad)';m.textContent='填写 seat_id';} return; }
  const body={action:'seat_upsert',seat_id,display_name,slot,kind,aliases};
  if(kind!=='human'){
    body.endpoint={};
    if(model) body.endpoint.model=model;
    if(api_base) body.endpoint.api_base=api_base;
    if(model) body.endpoint.label=model;
    // 也支持扁平字段
    if(model) body.model=model;
    if(api_base) body.api_base=api_base;
  }
  if(api_key) body.api_key=api_key;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){ m.style.color=r.ok?'var(--ok)':'var(--bad)'; m.textContent=r.diagnosable||r.error||(r.ok?'已登记':'失败'); }
  if(r.ok){
    try{
      document.getElementById('collabSeatApiKey').value='';
    }catch(e){}
    loadCollabSettings();
  }
}
async function testCollabSeatEndpoint(){
  const m=document.getElementById('collabMsg');
  const seat_id=((document.getElementById('collabSeatId')||{}).value||'').trim();
  const model=((document.getElementById('collabSeatModel')||{}).value||'').trim();
  const api_base=((document.getElementById('collabSeatApiBase')||{}).value||'').trim();
  const api_key=((document.getElementById('collabSeatApiKey')||{}).value||'').trim();
  if(!seat_id && !model && !api_base){
    if(m){ m.style.color='var(--bad)'; m.textContent='先选/填一个席位或端点再测'; }
    return;
  }
  if(m){ m.style.color='var(--dim)'; m.textContent='测试中…'; }
  const body={action:'seat_test_endpoint'};
  if(seat_id) body.seat_id=seat_id;
  if(model) body.model=model;
  if(api_base) body.api_base=api_base;
  if(api_key) body.api_key=api_key;
  const r=await api('/dm/api/collab',{method:'POST',body:JSON.stringify(body)});
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.diagnosable||r.error||(r.ok?'通':'失败');
  }
}
async function loadPrefsSettings(){
  const m=document.getElementById('prefMsg');
  try{
    const r=await api('/dm/api/prefs');
    if(!r||!r.ok){ if(m){m.style.color='var(--bad)';m.textContent=(r&&(r.diagnosable||r.error))||'读取失败';} return; }
    const o=r.output||{};
    const a=document.getElementById('prefAutoAccept');
    const f=document.getElementById('prefAutoRecv');
    if(a) a.checked=!!o.auto_accept_contacts;
    if(f) f.checked=!!o.auto_receive_files;
    if(m){ m.style.color='var(--dim)'; m.textContent=o.note||''; }
  }catch(e){ if(m){m.style.color='var(--bad)';m.textContent=String(e);} }
}
async function savePrefsSettings(){
  const m=document.getElementById('prefMsg');
  const body={
    auto_accept_contacts:!!(document.getElementById('prefAutoAccept')||{}).checked,
    auto_receive_files:!!(document.getElementById('prefAutoRecv')||{}).checked,
  };
  const r=await api('/dm/api/prefs',{method:'POST',body:JSON.stringify(body)});
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.ok?(r.diagnosable||'已保存'):((r.error||'')+(r.diagnosable?(' — '+r.diagnosable):''));
  }
}
async function loadNetworkSettings(){
  const m=document.getElementById('netMsg');
  try{
    const r=await api('/dm/api/network_settings');
    if(!r||!r.ok){ if(m){m.style.color='var(--bad)';m.textContent=(r&&(r.diagnosable||r.error))||'读取失败';} return; }
    const o=r.output||{};
    const smp=document.getElementById('netSmp');
    const xftp=document.getElementById('netXftp');
    const socks=document.getElementById('netSocks');
    const chat=document.getElementById('netChatHost');
    const ws=document.getElementById('netWsHost');
    if(smp) smp.value=o.smp_server||'';
    if(xftp) xftp.value=o.xftp_server||'';
    if(socks) socks.value=o.socks_proxy||'';
    if(chat) chat.value=o.chatroom_public_host||'';
    if(ws) ws.value=o.ws_signal_public_host||'';
    if(m){ m.style.color='var(--dim)'; m.textContent=o.note||''; }
  }catch(e){ if(m){m.style.color='var(--bad)';m.textContent=String(e);} }
}
async function saveNetworkSettings(){
  const m=document.getElementById('netMsg');
  const body={
    smp_server:(document.getElementById('netSmp')||{}).value||'',
    xftp_server:(document.getElementById('netXftp')||{}).value||'',
    socks_proxy:(document.getElementById('netSocks')||{}).value||'',
    chatroom_public_host:(document.getElementById('netChatHost')||{}).value||'',
    ws_signal_public_host:(document.getElementById('netWsHost')||{}).value||'',
  };
  const r=await api('/dm/api/network_settings',{method:'POST',body:JSON.stringify(body)});
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.ok?(r.diagnosable||'已保存'):((r.error||'')+(r.diagnosable?(' — '+r.diagnosable):''));
  }
}
async function resetNetworkSettings(){
  if(!confirm('恢复默认 SMP/XFTP/群中继，并关闭 SOCKS？')) return;
  const m=document.getElementById('netMsg');
  const r=await api('/dm/api/network_settings',{method:'POST',body:JSON.stringify({reset:true})});
  if(r.ok) await loadNetworkSettings();
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.ok?(r.diagnosable||'已恢复默认'):((r.error||'')+(r.diagnosable?(' — '+r.diagnosable):''));
  }
}
async function loadAboutInfo(){
  const verEl=document.getElementById('aboutVer');
  const dirEl=document.getElementById('aboutDataDir');
  try{
    const r=await api('/dm/api/about',{method:'POST',body:'{}'});
    if(r&&r.ok&&r.output){
      if(verEl) verEl.textContent='v'+(r.output.version||'?');
      if(dirEl) dirEl.textContent=r.output.db_prefix||r.output.data_root||'';
      return;
    }
  }catch(e){}
  if(verEl) verEl.textContent='';
  if(dirEl) dirEl.textContent='';
}
function closeSettings(){document.getElementById('settingsModal').style.display='none';}

// ── 协作入门指引（独立向导；设置里只放入口）────────────────────
const CG_STEPS=[
  {
    id:'api',
    title:'打开本机开放 API',
    blurb:'允许可信 Agent 经 /dm/rpc 读写密信（默认关闭）。',
    detail:'在设置打开「允许本机 agent 使用开放 API」。密钥与模型订阅仍在你本机各厂商客户端，密信不汇聚 Key。打开后本机 Agent（Claude Code / Codex 等）才能以席位身份进群。',
    actionLabel:'打开设置 · 开放 API',
    action:'settings_openapi'
  },
  {
    id:'seat',
    title:'接入你的 Agent 席位',
    blurb:'每个 Agent 登记为席位（lead / advisor / worker / reviewer）。',
    detail:'在设置 → Agent 协作总线登记 seat_id、显示名、槽位与别名。例如 lead-1 → slot=lead、别名「领队」。Agent 席位默认 wake=events+for_seat，用 securedm_events_poll(for_seat=…) 收 @。一人三订阅可挂三个席位；公司拼群则各人挂自己那一家。',
    actionLabel:'打开设置 · 登记席位',
    action:'settings_seat'
  },
  {
    id:'pack',
    title:'确认默认编排卡',
    blurb:'default-kazike-v0 规定谁收口、谁出方案、谁当专家。',
    detail:'活动 Pack 决定质量纪律（小活不派、独立方案、验收）。可切换或「导入」自定义 zip。领队侧用 get_pack_rules 拉取规则全文。',
    actionLabel:'打开设置 · 编排卡',
    action:'settings_pack'
  },
  {
    id:'at',
    title:'进群并用 @ 派活',
    blurb:'人只 @领队；领队再 @专家。未被 @ 的 Agent 默认不回。',
    detail:'点「+ 群」进入目标群。输入框键入 @ 可补全席位。例：@领队 做支付回调方案。领队拆解后 @worker 实现、@advisor 改文案。Agent 用 events + for_seat 收 mention。群「成员」里可指定群 closer / 审查席。主路径保持手动 @，灵活多轮；不必一次走完整泳道。',
    actionLabel:'打开加群',
    action:'open_group'
  },
  {
    id:'tasks',
    title:'看懂活跃任务与拍板',
    blurb:'不是看板；@领队 后可走两次交互：说需求 → 拍板。',
    detail:'① @领队 说需求：领队工具环会拆解，大方案可 @参谋 后停在「待拍板」。② 点「拍板/需修改」或回复「同意」：领队继续派专家或收口。仍可随时手动 @ 专家（灵活）。顶栏任务换行堆叠；抽屉讲解区与按钮悬停有说明。',
    actionLabel:'打开任务讲解区',
    action:'open_tasks'
  },
  {
    id:'team',
    title:'人与人组队：公开约定 → 专事密群',
    blurb:'公共群聊天对齐后，跳进带密码的专事群执行。',
    detail:'推荐流程：① 在开放/公共群里对齐目标与谁带哪家 Agent；② 群主在专事群设进群密码，点「复制邀请链接」（mixin://g/群#k=进群密码）；③ 在公共群只贴链接或群名+口头约定，不贴敏感材料；④ 全员进密群后指定 closer，开始 @ 派活。专事群全员离开后历史会清空——重要结论请自行留存。',
    actionLabel:'打开加群 / 设密群',
    action:'open_group_team'
  }
];
let _cgIdx=0;
let _cgState={openApi:false,seats:0,packOk:false,hasCloser:false};

async function openCollabGuide(step){
  const m=document.getElementById('collabGuideModal');
  if(!m) return;
  m.style.display='flex';
  if(typeof step==='number') _cgIdx=Math.max(0,Math.min(CG_STEPS.length-1,step));
  else if(typeof step==='string'&&step){
    const i=CG_STEPS.findIndex(s=>s.id===step);
    if(i>=0) _cgIdx=i;
  }
  try{ localStorage.setItem('collab_guide_opened','1'); }catch(e){}
  await refreshCollabGuideState();
  renderCollabGuide();
}
function closeCollabGuide(){
  const m=document.getElementById('collabGuideModal');
  if(m) m.style.display='none';
  try{ localStorage.setItem('collab_guide_seen','1'); }catch(e){}
}
async function refreshCollabGuideState(){
  _cgState={openApi:false,seats:0,packOk:false,hasCloser:false};
  try{
    const o=await api('/dm/api/open_api_settings');
    if(o&&o.ok) _cgState.openApi=!!(o.output&&o.output.enabled);
  }catch(e){}
  try{
    const room=(cur&&cur.kind==='group'&&cur.room)?cur.room:'';
    const c=await api('/dm/api/collab'+(room?('?room='+encodeURIComponent(room)):''));
    if(c&&c.ok&&c.output){
      _cgState.seats=(c.output.seats||[]).length;
      _cgState.packOk=!!c.output.pack_ok;
      const rc=c.output.room_closer||{};
      _cgState.hasCloser=!!(rc.seat_id||((c.output.seats||[]).some(s=>s.slot==='lead')));
      _collabCache=c.output;
    }
  }catch(e){}
}
function _cgDone(id){
  if(id==='api') return _cgState.openApi;
  if(id==='seat') return _cgState.seats>0;
  if(id==='pack') return _cgState.packOk;
  if(id==='at') return _cgState.seats>0 && _cgState.openApi;
  if(id==='tasks') return _cgState.seats>0;
  if(id==='team') return _cgState.hasCloser || _cgState.seats>0;
  return false;
}
function openTaskHelp(expandDetails){
  try{
    toggleGroupMembers(true);
    const box=document.getElementById('gTaskHelp');
    const det=document.getElementById('gTaskHelpDetails');
    if(det && (expandDetails!==false)) det.open=true;
    if(box){
      box.scrollIntoView({block:'start',behavior:'smooth'});
      box.classList.add('flash');
      setTimeout(()=>{ try{ box.classList.remove('flash'); }catch(e){} }, 1600);
    }
  }catch(e){}
}
function renderCollabGuide(){
  const stepsEl=document.getElementById('cgSteps');
  const detailEl=document.getElementById('cgDetail');
  const prog=document.getElementById('cgProgress');
  const actBtn=document.getElementById('cgActionBtn');
  const nextBtn=document.getElementById('cgNextBtn');
  if(!stepsEl||!detailEl) return;
  stepsEl.innerHTML=CG_STEPS.map((s,i)=>{
    const done=_cgDone(s.id);
    return '<button type="button" class="cg-step'+(i===_cgIdx?' on':'')+(done?' done':'')+'" data-i="'+i+'">'
      +'<span class="n">'+(done?'✓':(i+1))+'</span>'
      +'<span class="body"><div class="t">'+esc(s.title)+'</div><div class="d">'+esc(s.blurb)+'</div></span></button>';
  }).join('');
  stepsEl.querySelectorAll('.cg-step').forEach(btn=>{
    btn.onclick=()=>{ _cgIdx=parseInt(btn.getAttribute('data-i'),10)||0; renderCollabGuide(); };
  });
  const cur=CG_STEPS[_cgIdx];
  detailEl.innerHTML='<div style="font-weight:600;margin-bottom:6px">步骤 '+( _cgIdx+1)+' · '+esc(cur.title)+'</div>'
    +'<div>'+esc(cur.detail)+'</div>'
    +'<div class="cg-actions"></div>';
  if(actBtn) actBtn.textContent=cur.actionLabel||'去完成';
  if(nextBtn) nextBtn.textContent=(_cgIdx>=CG_STEPS.length-1)?'完成':'下一步';
  if(prog){
    const n=CG_STEPS.filter(s=>_cgDone(s.id)).length;
    prog.textContent='进度 '+n+'/'+CG_STEPS.length+( _cgState.openApi?' · API 开':' · API 关')+' · 席位 '+_cgState.seats;
  }
}
function cgPrev(){ if(_cgIdx>0){ _cgIdx--; renderCollabGuide(); } }
async function cgNext(){
  if(_cgIdx>=CG_STEPS.length-1){ closeCollabGuide(); return; }
  _cgIdx++; await refreshCollabGuideState(); renderCollabGuide();
}
async function cgDoAction(){
  const cur=CG_STEPS[_cgIdx];
  const act=cur&&cur.action;
  if(act==='settings_openapi'||act==='settings_seat'||act==='settings_pack'){
    closeCollabGuide();
    await openSettings();
    try{
      const el=document.querySelector('#settingsModal .settings-bd');
      const target=document.getElementById(act==='settings_openapi'?'openApiEnabled':'collabPackSel');
      if(el&&target) target.scrollIntoView({block:'center',behavior:'smooth'});
    }catch(e){}
    return;
  }
  if(act==='open_group'||act==='open_group_team'){
    closeCollabGuide();
    openGroupModal();
    try{
      const msg=document.getElementById('groupMsg');
      if(msg){
        msg.style.color='var(--teal)';
        msg.textContent=act==='open_group_team'
          ?'专事密群：填群名 → 设进群密码 → 进入后在「成员」复制邀请链接发到公共群'
          :'进入目标群后，在输入框 @席位 派活；可在「成员」指定 closer';
      }
    }catch(e){}
    return;
  }
  if(act==='open_tasks'){
    closeCollabGuide();
    openTaskHelp(true);
  }
}
async function maybeOfferCollabGuide(){
  try{
    if(localStorage.getItem('collab_guide_seen')==='1') return;
    if(localStorage.getItem('collab_guide_offered')==='1') return;
    localStorage.setItem('collab_guide_offered','1');
  }catch(e){ return; }
  // 轻提示，不自动强弹整页
  try{
    const empty=document.querySelector('#msgs #empty');
    if(empty && !empty.querySelector('[data-cg-offer]')){
      const tip=document.createElement('div');
      tip.setAttribute('data-cg-offer','1');
      tip.style.cssText='font-size:12px;margin-top:8px;padding:8px 10px;border:1px dashed rgba(47,143,131,.45);border-radius:8px;background:rgba(47,143,131,.06)';
      tip.innerHTML='第一次用 Agent 协作？<button type="button" onclick="openCollabGuide()" style="margin-left:6px;background:var(--teal);border:none;color:#fff;padding:4px 10px;border-radius:6px;cursor:pointer">打开入门指引</button>';
      empty.appendChild(tip);
    }
  }catch(e){}
}
let _notifyCfg={ringtone_path:'',builtin:true,dm:true,group:false,preview:false,mute_all:false,configured:false};
let _notifyAudio=null;
let _notifyLastAt=0;
let _notifyLastTier='';
let _titleFlashTimer=null;
let _titleFlashUntil=0;
function _titleFlashStop(){
  if(_titleFlashTimer){clearInterval(_titleFlashTimer);_titleFlashTimer=null;}
  try{syncTrayUnread();}catch(e){}
}
function _titleFlashStart(){
  // 强提醒(@我)：标题栏闪烁最多 8 秒，回前台或点通知立即停止
  _titleFlashUntil=Date.now()+8000;
  if(_titleFlashTimer)return;
  let on=true;
  _titleFlashTimer=setInterval(()=>{
    if(Date.now()>_titleFlashUntil){_titleFlashStop();return;}
    on=!on;
    try{document.title=on?t('密信 · @我'):t('密信');}catch(e){}
  },900);
}
try{window.addEventListener('focus',_titleFlashStop);}catch(e){}
function _isMentionMe(text){
  const s=String(text||'');
  if(s.indexOf('@')<0)return false;
  const names=[gState.displayName,window._activeUser,(gState.id&&gState.id.user_id)].filter(Boolean);
  for(const n of names){
    const at=s.indexOf('@'+n);
    if(at<0)continue;
    const after=s.charAt(at+1+n.length);
    if(!after||!/[A-Za-z0-9_\u4e00-\u9fff]/.test(after))return true;
  }
  return false;
}
function _playNotifyAudio(url){
  try{
    if(!_notifyAudio)_notifyAudio=new Audio();
    _notifyAudio.src=url;
    _notifyAudio.currentTime=0;
    const p=_notifyAudio.play();
    if(p&&p.catch)p.catch(()=>{});
  }catch(e){}
}
async function loadNotifySettings(){
  const r=await api('/dm/api/notify_settings');
  const m=document.getElementById('notifyMsg');
  if(!r.ok){if(m){m.style.color='var(--bad)';m.textContent=r.diagnosable||r.error||'读取失败';}return;}
  _notifyCfg=Object.assign(_notifyCfg,r.output||{});
  _notifyCfg.configured=!!(_notifyCfg.ringtone_path&&_notifyCfg.exists!==false);
  const pathEl=document.getElementById('ringtonePath');
  const dmEl=document.getElementById('notifyDm');
  const gEl=document.getElementById('notifyGroup');
  const bEl=document.getElementById('notifyBuiltin');
  const pEl=document.getElementById('notifyPreview');
  const muteEl=document.getElementById('notifyMuteAll');
  if(pathEl)pathEl.value=_notifyCfg.ringtone_path||'';
  if(dmEl)dmEl.checked=!!_notifyCfg.dm;
  if(gEl)gEl.checked=!!_notifyCfg.group;
  if(bEl)bEl.checked=_notifyCfg.builtin!==false;
  if(pEl)pEl.checked=!!_notifyCfg.preview;
  if(muteEl)muteEl.checked=!!_notifyCfg.mute_all;
  if(m){
    m.style.color='var(--dim)';
    const en=(typeof LANG!=='undefined' && LANG==='en');
    if(_notifyCfg.ringtone_path){
      const miss=('exists' in _notifyCfg&&!_notifyCfg.exists);
      m.textContent=(miss?(en?'File missing: ':t('文件不存在: ')):(en?'Configured: ':t('已配置: ')))+_notifyCfg.ringtone_path;
    }else{
      m.textContent=t('使用内置提示音（私信默认响，群默认不响）');
    }
  }
}
async function saveNotifySettings(){
  const path=(document.getElementById('ringtonePath')||{}).value||'';
  const dm=!!(document.getElementById('notifyDm')||{}).checked;
  const group=!!(document.getElementById('notifyGroup')||{}).checked;
  const builtin=!!(document.getElementById('notifyBuiltin')||{}).checked;
  const preview=!!(document.getElementById('notifyPreview')||{}).checked;
  const mute_all=!!(document.getElementById('notifyMuteAll')||{}).checked;
  const r=await api('/dm/api/notify_settings',{method:'POST',body:JSON.stringify({ringtone_path:path,dm,group,builtin,preview,mute_all})});
  const m=document.getElementById('notifyMsg');
  if(m){m.style.color=r.ok?'var(--ok)':'var(--bad)';m.textContent=r.diagnosable||r.error||(r.ok?'已保存':'失败');}
  if(r.ok) loadNotifySettings();
}
async function clearRingtone(){
  const pathEl=document.getElementById('ringtonePath');if(pathEl)pathEl.value='';
  await saveNotifySettings();
}
async function pickRingtoneFile(){
  const T=window.__TAURI__;
  if(!(T&&T.core&&T.core.invoke)){
    alert('浏览选文件需要桌面壳。也可直接粘贴本机音频绝对路径。');
    return;
  }
  try{
    const p=await T.core.invoke('pick_file');
    if(!p)return;
    const pathEl=document.getElementById('ringtonePath');
    if(pathEl)pathEl.value=p;
    await saveNotifySettings();
  }catch(e){alert('选文件失败:'+(e&&e.message?e.message:e));}
}
function playIncoming(kind, preview, opts){
  // kind: 'dm' | 'group' | 'mention'；opts: {sessionKey, chatKind, room, contact_id}
  if(_notifyCfg.mute_all)return; // 全部静音：不响、不弹通知、不闪标题；未读角标仍由 bumpUnread 计入
  const o=opts||{};
  const tier=kind==='mention'?'mention':(kind==='dm'?'dm':'group');
  const now=Date.now();
  if(now-_notifyLastAt<1200 && !(tier==='mention' && _notifyLastTier!=='mention'))return; // 防刷屏连响，强提醒可打断弱提醒
  _notifyLastAt=now;_notifyLastTier=tier;
  // 窗口在后台/托盘:系统通知 + 任务栏闪烁(仅私信/@我；普通群默认不抢注意力)
  osNotifyIncoming(kind, preview, o);
  if(tier==='mention'){
    _titleFlashStart();
    if(_notifyCfg.builtin!==false){
      _playNotifyAudio(appPath('/dm/api/builtin_chime?tier=mention&token='+encodeURIComponent(TOKEN||'')));
    }
    return;
  }
  if(tier==='dm' && _notifyCfg.dm===false)return;
  if(tier==='group' && !_notifyCfg.group)return;
  if(_notifyCfg.configured){
    _playNotifyAudio(appPath('/dm/api/ringtone_audio?token='+encodeURIComponent(TOKEN||'')));
  }else if(_notifyCfg.builtin!==false){
    _playNotifyAudio(appPath('/dm/api/builtin_chime?tier=dm&token='+encodeURIComponent(TOKEN||'')));
  }
}
async function osNotifyIncoming(kind, preview, opts){
  const o=opts||{};
  const tier=kind==='mention'?'mention':(kind==='dm'?'dm':'group');
  const title=tier==='mention'?'密信 · 群内 @我':(tier==='group'?'密信 · 群消息':'密信 · 新私信');
  // 隐私红线：正文默认不进系统通知（锁屏/通知栏可见），用户主动开启才显示摘要
  const body=_notifyCfg.preview
    ? String(preview||'你有一条新消息').slice(0,80)
    : (tier==='mention'?'你在群聊中被 @ 了':(tier==='group'?'你有一条新群消息':'你有一条新私信'));
  if(tier!=='group'){
    try{
      if(window.__TAURI__&&window.__TAURI__.core&&window.__TAURI__.core.invoke){
        await window.__TAURI__.core.invoke('flash_for_attention',{});
      }
    }catch(e){}
  }
  try{
    if(!('Notification' in window)) return;
    if(Notification.permission==='default') await Notification.requestPermission();
    if(Notification.permission!=='granted') return;
    if(!(document.hidden || !document.hasFocus())) return;
    const key=String(o.sessionKey||'general').replace(/[^A-Za-z0-9_:-]/g,'').slice(0,64);
    const tag='mixin-'+tier+'-'+key;
    const n=new Notification(title,{body, silent:true, tag});
    n.onclick=()=>{
      try{window.focus();}catch(e){}
      try{
        if(o.chatKind==='group' && o.room) openGroupChat(o.room);
        else if(o.contact_id!=null) openChat({contact_id:o.contact_id});
      }catch(e){}
      try{n.close();}catch(e){}
    };
  }catch(e){}
}
function _fmtBurnLeft(sec){
  sec=Math.max(0,Math.floor(sec));
  if(typeof LANG!=='undefined' && LANG==='en'){
    if(sec<60) return sec+'s';
    if(sec<3600){ const m=Math.floor(sec/60),s=sec%60; return s? (m+'m '+s+'s'): (m+' min'); }
    if(sec<86400){ const h=Math.floor(sec/3600),m=Math.floor((sec%3600)/60); return m?(h+'h '+m+'m'):(h+'h'); }
    const d=Math.floor(sec/86400),h=Math.floor((sec%86400)/3600);
    return h?(d+'d '+h+'h'):(d+'d');
  }
  if(sec<60) return sec+'秒';
  if(sec<3600){ const m=Math.floor(sec/60),s=sec%60; return s? (m+'分'+s+'秒'): (m+'分钟'); }
  if(sec<86400){ const h=Math.floor(sec/3600),m=Math.floor((sec%3600)/60); return m?(h+'时'+m+'分'):(h+'小时'); }
  const d=Math.floor(sec/86400),h=Math.floor((sec%86400)/3600);
  return h?(d+'天'+h+'时'):(d+'天');
}
function persistTtlPref(){
  const el=document.getElementById('ttlSel');
  if(!el)return;
  try{ localStorage.setItem('ttl_pref', String(el.value||'0')); }catch(e){}
}
function restoreTtlPref(){
  const el=document.getElementById('ttlSel'); if(!el)return;
  let v='0';
  try{ v=localStorage.getItem('ttl_pref')||'0'; }catch(e){}
  // 旧档位(10/60)映射到最近新档
  if(v==='10'||v==='60') v='30';
  if(![...el.options].some(o=>o.value===v)) v='0';
  el.value=v;
}
function _ensureBurnBadge(el){
  el.classList.add('timed');
  let badge=el.querySelector('.burnbadge');
  if(!badge){
    badge=document.createElement('div');
    badge.className='burnbadge';
    badge.textContent=t('🔥 阅后即焚');
    const body=el.querySelector('.mbody');
    if(body&&body.parentNode===el) el.insertBefore(badge, body);
    else el.insertBefore(badge, el.firstChild);
  }
  return badge;
}
function _ensureBurnTip(el, pending){
  _ensureBurnBadge(el);
  let tip=el.querySelector('.burntip');
  if(!tip){
    tip=document.createElement('div');
    tip.className='burntip'+(pending?' pending':'');
    el.appendChild(tip);
  }else{
    tip.classList.toggle('pending', !!pending);
  }
  return tip;
}
function showTimedPending(el, ttlSec){
  // 接收方尚未「已读」:协议 deleteAt 为空 — 必须醒目标出,但不倒计时
  if(el.dataset.burn==='1') return;
  const tip=_ensureBurnTip(el, true);
  const span=_fmtBurnLeft(ttlSec);
  tip.textContent=t('打开本会话后开始计时 · ')+span+t(' 后消失');
  el.title=t('阅后即焚消息:打开会话即开始倒计时,到点双方删除。防不住截图。');
}
function scheduleBurnUntil(el, endMs, ttlSec){
  if(!el||!Number.isFinite(endMs)) return;
  if(el.dataset.burn==='1'){
    // 已在倒计时:若新 end 更晚可忽略;更早则更新
    const prev=parseFloat(el.dataset.burnEnd||'');
    if(Number.isFinite(prev) && endMs>=prev-500) return;
  }
  el.dataset.burn='1';
  el.dataset.burnEnd=String(endMs);
  const tip=_ensureBurnTip(el, false);
  el.title=t('阅后即焚消息:倒计时结束后将消失。防不住截图。');
  if(el._burnTimer){ try{clearTimeout(el._burnTimer);}catch(e){} }
  const tick=()=>{
    if(!el.parentNode)return;
    const left=Math.max(0, Math.ceil((endMs-Date.now())/1000));
    tip.textContent=left>0?(t('将在 ')+_fmtBurnLeft(left)+t(' 后消失')):t('正在消失…');
    if(left<=0){
      el.className='sys';
      el.textContent=t('（阅后即焚 · 已消失）');
      setTimeout(()=>{try{el.remove();}catch(e){}},900);
      return;
    }
    const wait=left>120?1000:(left>20?500:200);
    el._burnTimer=setTimeout(tick, wait);
  };
  tick();
}
function attachTimedUi(el, m){
  if(!el||!m) return;
  const ttl=parseInt(m.ttl||0,10)||0;
  const deleteAt=m.delete_at||null;
  // 只要带 ttl / delete_at,先挂角标,避免接收方看起来像普通消息
  if(ttl>0 || deleteAt) _ensureBurnBadge(el);
  if(deleteAt){
    const end=_parseMsgTs(deleteAt);
    if(Number.isFinite(end)){ scheduleBurnUntil(el, end, ttl); return; }
  }
  if(m.dir==='me' && ttl>0){
    // 发送方:从发出时刻起算(与 SimpleX 一致)
    const sent=_parseMsgTs(m.ts);
    const end=Number.isFinite(sent)?(sent+ttl*1000):(Date.now()+ttl*1000);
    scheduleBurnUntil(el, end, ttl);
    return;
  }
  if(ttl>0){
    // 接收方未读:醒目标识 +「打开会话后才开始」,不开倒计时
    showTimedPending(el, ttl);
  }
}
function scheduleBurn(el, ttlSec, deleteAt){
  // 兼容旧调用
  attachTimedUi(el,{dir:'me',ttl:ttlSec,delete_at:deleteAt,ts:null});
}
function testRingtone(){
  const p=(document.getElementById('ringtonePath')||{}).value||'';
  if(p){
    _notifyCfg.configured=true;_notifyCfg.ringtone_path=p;
    playIncoming('dm');
  }else{
    _playNotifyAudio(appPath('/dm/api/builtin_chime?tier=dm&token='+encodeURIComponent(TOKEN||'')));
  }
}
async function loadOpenApiSettings(){
  const m=document.getElementById('openApiMsg');
  const r=await api('/dm/api/open_api_settings');
  if(!r.ok){if(m){m.style.color='var(--bad)';m.textContent=r.diagnosable||r.error||'读取失败';}return;}
  const o=r.output||{};
  const en=document.getElementById('openApiEnabled');
  const port=document.getElementById('openApiPort');
  const cp=document.getElementById('openApiChatPort');
  if(en)en.checked=!!o.enabled;
  if(port)port.value=o.preferred_port||o.listening_port||18801;
  if(cp)cp.value=o.chatroom_port||18811;
  if(m){
    m.style.color='var(--dim)';
    const en=(typeof LANG!=='undefined' && LANG==='en');
    m.textContent=(o.enabled?t('已开启'):t('已关闭'))
      +(en
        ?(' · listening '+(o.listening_port||'?')+' · next-start port '+(o.preferred_port||'?')+' · group '+(o.group_ws||''))
        :(' · 当前监听 '+(o.listening_port||'?')+' · 下次启动端口 '+(o.preferred_port||'?')+' · 群 '+(o.group_ws||'')));
  }
}
async function saveOpenApiSettings(){
  const m=document.getElementById('openApiMsg');
  const enabled=!!(document.getElementById('openApiEnabled')||{}).checked;
  const preferred_port=parseInt((document.getElementById('openApiPort')||{}).value,10);
  const chatroom_port=parseInt((document.getElementById('openApiChatPort')||{}).value,10);
  const body={enabled};
  if(!isNaN(preferred_port)) body.preferred_port=preferred_port;
  if(!isNaN(chatroom_port)) body.chatroom_port=chatroom_port;
  const r=await api('/dm/api/open_api_settings',{method:'POST',body:JSON.stringify(body)});
  if(m){
    m.style.color=r.ok?'var(--ok)':'var(--bad)';
    m.textContent=r.diagnosable||r.error||(r.ok?'已保存':'失败');
  }
  if(r.ok) loadOpenApiSettings();
}
async function showOpenApi(){
  const m=document.getElementById('openApiMsg');
  const r=await api('/dm/open-api');
  if(!r.ok){m.style.color='var(--bad)';m.textContent=r.diagnosable||r.error||'失败(若提示已关闭,请先打开上方开关)';return;}
  const o=r.output||{};
  m.style.color='var(--dim)';
  const methods=(o.rpc_methods||[]).length;
  m.textContent=(o.base||'')+' · RPC 方法 '+methods+' 个 · '+(o.privacy||'');
}
async function wipeLocalDb(){
  const conf=(document.getElementById('wipeConfirm').value||'').trim();
  const purge=!!document.getElementById('wipePurge').checked;
  const m=document.getElementById('wipeMsg');
  if(conf!=='清空'){m.style.color='var(--bad)';m.textContent='请输入「清空」确认';return;}
  if(!confirm(purge?'将永久删除本地密信数据,不可恢复。继续?':'将归档并重建空库。继续?'))return;
  m.style.color='var(--dim)';m.textContent='处理中…';
  const r=await api('/dm/api/wipe_local_db',{method:'POST',body:JSON.stringify({confirm:'清空',purge})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.diagnosable||r.error||JSON.stringify(r);
  if(r.ok) setTimeout(()=>{closeSettings();location.reload();},1200);
}
async function saveIdentity(){
  const name=_clipStr(document.getElementById('idName').value.trim(), GROUP_LIMITS.name);
  document.getElementById('idName').value=name;
  const m=document.getElementById('idMsg');
  if(!name){m.textContent='填一个显示名';return;}
  // 本浏览器称呼:LAN/平板与 Win 同开一个 hub 时必须隔离,否则改一端两端档案一起变
  try{ localStorage.setItem('dm_browser_name', name); }catch(e){}
  try{ window._activeUser=name; }catch(e){}
  try{ if(typeof gState!=='undefined'&&gState) gState.displayName=name; }catch(e){}
  const host=(location.hostname||'');
  const isLoopback=/^(127\.0\.0\.1|localhost|\[::1\])$/i.test(host);
  if(!isLoopback){
    m.style.color='var(--ok)';
    m.textContent='已设本浏览器称呼「'+name+'」(不改共用密信档案;群聊/语音用此名)';
    _paintSignalStatus();
    return;
  }
  const r=await api('/dm/api/set_identity',{method:'POST',body:JSON.stringify({name})});
  if(r.ok){
    const sx=r.output&&r.output.simplex;
    m.style.color='var(--ok)';
    m.textContent=sx===false
      ?('已改为「'+name+'」(群聊可用；私信 runtime 未启动)')
      :('已改为「'+name+'」(档案+本浏览器;对方刷新后可见)');
    try{ _paintSignalStatus(); }catch(e){}
    try{ refresh(); }catch(e){}
  }else{
    // 本机称呼已写入 localStorage / gState，群聊仍可用
    m.style.color='var(--ok)';
    m.textContent='已设本机称呼「'+name+'」(群聊用此名)。'+(r.diagnosable||r.error||'');
  }
}
async function setDbPassword(){
  const pwd=document.getElementById('dbPwd').value;
  const pwd2=document.getElementById('dbPwd2').value;
  const m=document.getElementById('dbMsg');
  if(pwd.length<4){m.style.color='var(--bad)';m.textContent='口令至少 4 位';return;}
  if(pwd!==pwd2){m.style.color='var(--bad)';m.textContent='两次输入不一致,请重输(防首次打错锁死)';return;}
  const r=await api('/dm/api/db_set_password',{method:'POST',body:JSON.stringify({password:pwd})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?(r.diagnosable||'已设置'):('失败:'+(r.error||'')+(r.diagnosable||''));
  if(r.ok){document.getElementById('dbState').textContent='(已设口令)';document.getElementById('dbSetRow').style.display='none';}
}
async function unlockDb(){
  const pwd=document.getElementById('dbPwdUnlock').value;
  const m=document.getElementById('dbMsg');
  const r=await api('/dm/api/db_unlock',{method:'POST',body:JSON.stringify({password:pwd})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?'✓ 口令正确,已解锁':'✗ '+(r.error||'口令错误');
}
// 变更口令:先验证旧口令,再把新口令派生的密钥写回密钥文件。
// 注意:这改的是「派生密钥」,真正的 SQLCipher 库 rekey 需底层 sqlcipher_export
// 迁移(后续);当前对新派生密钥生效,与「首次设口令」同一条路径。
async function changeDbPassword(){
  const oldp=document.getElementById('dbPwdOld').value;
  const np=document.getElementById('dbPwdNew').value;
  const np2=document.getElementById('dbPwdNew2').value;
  const m=document.getElementById('dbMsg');
  if(np.length<4){m.style.color='var(--bad)';m.textContent='新口令至少 4 位';return;}
  if(np!==np2){m.style.color='var(--bad)';m.textContent='两次新口令不一致,请重输';return;}
  const r=await api('/dm/api/db_change_password',{method:'POST',body:JSON.stringify({old_password:oldp,new_password:np})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?(r.diagnosable||'口令已变更'):('失败:'+(r.error||'')+(r.diagnosable||''));
  if(r.ok){document.getElementById('dbPwdOld').value='';document.getElementById('dbPwdNew').value='';document.getElementById('dbPwdNew2').value='';}
}
// 忘记口令 → 新建用户ID:旧加密库打不开(记录看不了),以新身份从头开始
async function forgotPassword(){
  if(!confirm('新建用户ID将放弃当前加密的聊天记录(无法查看),并以全新身份重新开始。\n\n确定继续?'))return;
  if(!confirm('再次确认:原聊天记录将无法恢复。仍要新建用户ID?'))return;
  const m=document.getElementById('dbMsg');
  const r=await api('/dm/api/new_user_id',{method:'POST',body:'{}'});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?('已新建用户ID,正在重启…'):('失败:'+(r.error||'')+(r.diagnosable||''));
  if(r.ok)setTimeout(()=>{closeSettings();refresh();},1500);
}

async function genInvite(){
  const kind=(document.querySelector('input[name=invKind]:checked')||{}).value||'once';
  const ep={'once':'/dm/api/create_invite','anon':'/dm/api/create_invite_incognito','long':'/dm/api/create_address'}[kind];
  const title={'once':'一次性邀请链接','anon':'匿名一次性邀请','long':'长期有效地址(公共二维码)'}[kind];
  let desc={'once':'发给对方,在 SecureDM「添加联系人」粘贴(每次点生成都会换新链接)','anon':'对方看到随机临时档案;一次性;请粘贴到 SecureDM','long':'长期地址可反复使用(同一条属正常);适合公共场合。一次性请选左侧另外两项'}[kind];
  document.getElementById('inviteTitle').textContent=title;
  document.getElementById('inviteDesc').textContent=desc;
  const ta=document.getElementById('inviteLink');ta.value='生成中…';
  try{ renderInviteQr(''); }catch(e){}
  const r=await api(ep,{method:'POST',body:'{}'});
  if(r.ok&&(r.output||r.link)){
    const out=r.output;
    let link='', full='', short='';
    if(typeof out==='string'){ link=out; }
    else if(out&&typeof out==='object'){
      link=out.link||out.full_link||out.short_link||'';
      full=out.full_link||''; short=out.short_link||'';
    }
    if(!link) link=r.link||'';
    // 二维码/复制优先 simplex full,避免相机扫 https://smp…/i# 打开网页 404
    const qrLink=(full&&full.indexOf('simplex:')===0)?full:link;
    ta.value=qrLink;
    const fp=(qrLink||'').slice(-12);
    document.getElementById('inviteDesc').textContent=desc+' · 本条尾缀 …'+fp+(short&&short!==qrLink?' · 短链仅供兼容勿用相机扫':'');
    renderInviteQr(qrLink);
  }else{ta.value='';alert('生成邀请失败:'+(r.diagnosable||r.error||'未知错误'));}
}
// 粘贴对方给的邀请链接 → 建立联系(对应对方的 + 邀请)
function acceptInvite(){document.getElementById('acceptLink').value='';document.getElementById('acceptModal').style.display='flex';}
function closeAccept(){document.getElementById('acceptModal').style.display='none';}
async function doAccept(){
  const link=document.getElementById('acceptLink').value.trim();
  if(!link){alert('先粘贴邀请链接');return;}
  const btn=document.getElementById('acceptGoBtn');btn.disabled=true;btn.textContent='连接中…';
  try{
    const r=await api('/dm/api/accept_invite',{method:'POST',body:JSON.stringify({link})});
    if(r.ok){closeAccept();alert('已建立联系');loadContacts();}
    else{alert('添加失败:'+(r.diagnosable||r.error||'未知错误'));}
  }finally{btn.disabled=false;btn.textContent='连接';}
}
// 删除当前选中的联系人(二次确认,防止误删)
async function delContact(){
  if(!cur||cur.kind==='group'){alert('先在左侧选中一个私信联系人');return;}
  if(!confirm('确定删除联系人「'+cur.display_name+'」?\n仅删除,不加入拒收名单。'))return;
  const r=await api('/dm/api/delete_contact',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id)})});
  if(r.ok){cur=null;loadContacts();document.getElementById('msgs').innerHTML='<div id="empty"><div>联系人已删除</div></div>';}
  else{alert('删除失败:'+(r.diagnosable||r.error||'未知错误'));}
}
async function ignoreContact(){
  if(!cur||cur.kind==='group'){alert('先在左侧选中一个私信联系人');return;}
  if(!confirm('忽略并删除「'+cur.display_name+'」?\n将加入本机拒收名单,对方再连会被拒绝。'))return;
  const r=await api('/dm/api/ignore_contact',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id),delete:true})});
  if(r.ok){cur=null;loadContacts();document.getElementById('msgs').innerHTML='<div id="empty"><div>已忽略并删除</div></div>';}
  else{alert('失败:'+(r.diagnosable||r.error||'未知错误'));}
}
async function refreshIgnoreList(){
  const box=document.getElementById('ignoreListBox');
  if(!box)return;
  const r=await api('/dm/api/ignore_list');
  if(!r.ok){box.textContent=r.diagnosable||r.error||'失败';return;}
  const ents=(r.output&&r.output.entries)||[];
  if(!ents.length){box.textContent='(空)';return;}
  box.innerHTML=ents.map(e=>'<div style="padding:4px 0;border-bottom:1px solid var(--line)">'+esc(e.display_name||e.peer_profile_name||'?')+' <span style="color:var(--dim)">'+esc(e.ignored_at||'')+'</span></div>').join('');
}
async function unignoreContact(){
  const name=(document.getElementById('unignoreName').value||'').trim();
  const m=document.getElementById('ignoreMsg');
  if(!name){m.textContent='先输入名称';return;}
  const r=await api('/dm/api/unignore',{method:'POST',body:JSON.stringify({name})});
  m.textContent=r.diagnosable||r.error||'';
  if(r.ok){document.getElementById('unignoreName').value='';refreshIgnoreList();}
}
// A2H 审批卡:轮询待裁决请求,渲染确认/取消按钮(L4 唯一交互=确认/追问,架构 §7.4)
async function pollA2H(){
  try{
    const r=await api('/dm/api/a2h_status');
    if(!r.ok)return;
    renderA2H(r.output.pending||[]);
  }catch(e){}
}
function renderA2H(pending){
  // 移除旧审批卡
  document.querySelectorAll('.a2hcard').forEach(e=>e.remove());
  const box=document.getElementById('msgs');
  pending.forEach(p=>{
    const d=document.createElement('div');d.className='fmsg a2hcard';d.style.borderColor='var(--warn)';
    d.innerHTML='<div class="fname" style="color:var(--warn)">⚠ agent 请求审批</div><div style="font-size:13px;margin:5px 0">'+esc(p.action||'')+'</div><div style="font-size:12px;color:var(--dim)">'+esc(p.reason||'')+'</div>';
    const row=document.createElement('div');row.style.marginTop='8px';
    const yes=document.createElement('button');yes.textContent='批准';yes.style.cssText='background:var(--ok);border:none;color:#fff;padding:6px 14px;border-radius:7px;cursor:pointer;margin-right:8px';
    const no=document.createElement('button');no.textContent='拒绝';no.style.cssText='background:var(--bad);border:none;color:#fff;padding:6px 14px;border-radius:7px;cursor:pointer';
    yes.onclick=()=>{sendText('yes '+p.request_id);d.remove();};
    no.onclick=()=>{sendText('no '+p.request_id);d.remove();};
    row.appendChild(yes);row.appendChild(no);d.appendChild(row);
    box.appendChild(d);
  });
  box.scrollTop=box.scrollHeight;
}
async function sendText(t){
  if(!cur)return;
  const ttl=parseInt((document.getElementById('ttlSel')||{}).value||'0',10)||0;
  await api('/dm/api/send',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id),text:t,ttl})});
}

// ═══════════════ 2 人 E2E 通话(P2P WebRTC,信令经 E2E 加密通道)═══════════════
let pc=null, localStream=null, callState='idle', callTimer=null, screenTrack=null, isCaller=false, callStartTs=0;
let _makingOffer=false;  // 完美协商:本端正在产 reoffer 时置位,供 glare 回退判定
const ICE_SERVERS=__ICE_SERVERS_VALUE__;  // 见 securedm_network.json / SECUREDM_ICE_SERVERS;默认 STUN
const PAGE_LOAD_TS = new Date().toISOString();  // 只响应页面加载后的信令,忽略历史遗留
const STALE_CALL_MS = 45000;  // 通话握手 45s 未完成自动复位 idle(防卡在 answering 收 busy 死循环)

function setCallStatus(msg){
  const el=document.getElementById('callStatus');
  if(!el) return;
  const raw=String(msg==null?'':msg);
  el.dataset.i18nStatus=raw;
  el.textContent=(typeof t==='function')?t(raw):raw;
}
// 中继鉴权失败统一处理。原来 error 分支只认 voice_quota_exhausted,unauthorized 被整个吞掉,
// onclose 又无条件自动重连 → 表现为「点了没反应」和群里刷 unauthorized。
// 令牌不会自己变好:失败后停掉心跳与重连,给出可执行的修复指引;刷新页面后重试。
let _relayAuthFailedOnce=false;
function _relayAuthFailed(kind, msg){
  window._relayAuthFailed=true;
  try{ if(window._wsPing){clearInterval(window._wsPing);window._wsPing=null;} }catch(e){}
  const detail=(msg && msg.diagnosable)?String(msg.diagnosable):'';
  const en=(typeof LANG!=='undefined' && LANG==='en');
  const text=kind+(detail?('\n'+detail):'')+'\n'+(en
    ? 'Text DM still works. Re-import the relay token (or fix ?token=), then reload the page.'
    : '文字私信仍可用。请重新导入中继令牌(或修正 ?token=)后刷新页面再试。');
  try{ setCallStatus(kind); }catch(e){}
  if(!_relayAuthFailedOnce){
    _relayAuthFailedOnce=true;
    alert(text);
  }
}
// 屏幕共享诊断只打 console,不污染通话状态条
function _dbg(tag,obj){try{console.log('[屏诊] '+tag+(obj!==undefined?(' '+JSON.stringify(obj)):''));}catch(e){}}
function showCallPanel(show){document.getElementById('callPanel').style.display=show?'block':'none';}
let _callRingAudio=null;
function startCallRing(){
  stopCallRing();
  try{
    if(window.__TAURI__&&window.__TAURI__.core) window.__TAURI__.core.invoke('flash_for_attention',{});
  }catch(e){}
  try{
    if('Notification' in window && Notification.permission==='granted' && (document.hidden||!document.hasFocus())){
      const n=new Notification('密信 · 来电',{body:'有人正在呼叫你',silent:true,tag:'mixin-call'});
      n.onclick=()=>{try{window.focus();}catch(e){} try{n.close();}catch(e){}};
    }
  }catch(e){}
  if(!_notifyCfg.configured&&!_notifyCfg.ringtone_path)return;
  try{
    const url=appPath('/dm/api/ringtone_audio?token='+encodeURIComponent(TOKEN||''));
    _callRingAudio=new Audio(url);
    _callRingAudio.loop=true;
    const p=_callRingAudio.play();
    if(p&&p.catch)p.catch(()=>{});
  }catch(e){}
}
function stopCallRing(){
  try{
    if(_callRingAudio){ _callRingAudio.pause(); _callRingAudio.src=''; _callRingAudio=null; }
  }catch(e){}
}

// 卡死看门狗:非 idle 但长时间未 connected,强制复位
setInterval(()=>{
  if(callState!=='idle' && callState!=='connected' && (Date.now()-callStartTs)>STALE_CALL_MS){
    endCall(true);  // 静默复位
  }
},5000);

// ═══ WebSocket 信令(方案 A):实时推送,不轮询聊天记录 ═══
// 两端浏览器各连 VPS 上的 WS 信令服务器(wss://signal.dreamproject.qzz.io/ws,LE 证书),
// SDP/ICE 经服务器**实时转发**给对端。群 = 双方身份排序拼接(两端算出同一 room)。
let wsSig=null, wsReady=false, myPeerId=null, currentRoom=null, _wsManualClose=false, _callId='', _callPeer='';

// 信令优先用服务端注入;完整 wss:// 原样使用。未注入且本机页则回环,避免误连公网挂尸。
const WS_SIGNAL_URL = (function(){
  if(__WS_HOST__ && __WS_HOST__ !== '__WS_HOST_VALUE__'){
    return _absWsUrl(__WS_HOST__, 'ws://127.0.0.1:18810');
  }
  var h=(location.hostname||'');
  if(h==='127.0.0.1'||h==='localhost'||h==='[::1]'){
    return 'ws://127.0.0.1:18810';
  }
  return 'wss://signal.dreamproject.qzz.io/ws';
})();
function _wsUrl(){ return WS_SIGNAL_URL; }
// 群模型:每人一个"个人收件群"(以**对方**视角命名)。主叫向对方的收件群发 offer。
// 计算规则:room = 'inbox-' + 目标身份的**服务端 userId 等价名**。两端都用 display_name 小写,保证一致。
function _inboxRoom(identity){ return 'inbox-'+(identity||'me').toLowerCase(); }
function _callRoom(a, b){ return 'call-'+[a.toLowerCase(), b.toLowerCase()].sort().join('__'); }

function ensureWs(onready){
  if(wsSig && wsReady){ if(onready)onready(); return; }
  if(wsSig && wsSig.readyState===WebSocket.CONNECTING){ if(onready)wsSig.addEventListener('open',()=>onready(),{once:true}); return; }
  wsSig = new WebSocket(_wsUrl());
  wsSig.onopen = ()=>{
    wsReady=true;
    // 稳定 peer:优先 user_id,避免显示名切换 / 随机串造成语音挂尸
    myPeerId = (typeof _gvStablePeerId==='function') ? _gvStablePeerId() : _clipStr(
      (window._activeUser||(gState&&gState.displayName)||'').trim()
      || ('u-'+(gState&&gState.id&&gState.id.user_id?String(gState.id.user_id).slice(0,10):'anon')),
      (typeof GROUP_LIMITS!=='undefined'?GROUP_LIMITS.name:24)
    );
    // 心跳保活(防 Chrome 空闲/网络设备掐断空闲 WS)
    if(window._wsPing)clearInterval(window._wsPing);
    window._wsPing=setInterval(()=>{ if(wsSig&&wsReady)wsSig.send(JSON.stringify({type:'ping'})); },25000);
    try{ _paintSignalStatus(); }catch(e){}
    if(onready)onready();
  };
  wsSig.onmessage = (ev)=>{
    let msg; try{ msg=JSON.parse(ev.data); }catch(e){ return; }
    if(msg.type==='signal' && msg.data){
      const d=msg.data;
      const gvType=d && (d.gv || (d.type&&String(d.type).indexOf('video-')===0));
      if(gvType) handleGroupVoiceSignal(msg.from, d);
      else handleSignal(Object.assign({}, d, {_srvFrom: msg.from||''}));
    }else if(msg.type==='joined'){
      if(gvState.active && msg.room===gvState.room){
        if(msg.plan) _gvApplyPlan(msg.plan);
        onGvJoined(msg.peers||[]);
      }
    }else if(msg.type==='voice_plan'){
      if(msg.plan) _gvApplyPlan(msg.plan);
      if(msg.diagnosable && gvState.listenOnly===false && msg.plan && msg.plan.ok){
        _gvSetStatus(msg.diagnosable);
      }
    }else if(msg.type==='voice_quota_grace'){
      if(msg.plan) _gvApplyPlan(msg.plan);
      _gvEnterListenOnly(msg);
    }else if(msg.type==='error'){
      if(msg.error==='voice_quota_exhausted'){
        _gvApplyPlan(msg.plan||{remaining_sec:0, enabled:true});
        if(gvState.active) leaveGroupVoice();
        alert((msg.diagnosable||'语音频道额度不足。私信与文字群仍可用。')+'\n请在上方「加密语音通信时长剩余」旁填兑换码，兑换后再点「语音频道」。');
        _gvFocusRedeem();
      }else if(msg.error==='unauthorized'){
        _relayAuthFailed('中继令牌不匹配(401),语音/视频/共享屏幕不可用', msg);
      }else if(msg.error){
        try{ setCallStatus('中继错误:'+(msg.diagnosable||msg.error)); }catch(e){}
      }
    }else if(msg.type==='peer-joined'){
      // 语音频道按群隔离:无 room 字段时仅当前活跃频道消费;有 room 必须匹配
      if(gvState.active && (!msg.room || msg.room===gvState.room)) onGvPeerJoined(msg.peer);
      else if(!gvState.active) setCallStatus('对方已上线');
    }else if(msg.type==='peer-left'){
      if(gvState.active && (!msg.room || msg.room===gvState.room)) onGvPeerLeft(msg.peer);
      else if(!gvState.active && callState==='connected') endCall(true);
    }
  };
  wsSig.onclose = ()=>{
    wsReady=false; wsSig=null;
    try{ _paintSignalStatus(); }catch(e){}
    // 鉴权失败(401)时令牌不会自己变好:停止自动重连,否则每次重连都复现 unauthorized
    if(window._relayAuthFailed){
      try{ if(window._wsPing){clearInterval(window._wsPing);window._wsPing=null;} }catch(e){}
      return;
    }
    // 自动重连(手机 Chrome 后台/网络抖动会断 WS,不重连就收不到来电)
    if(!_wsManualClose){ setTimeout(()=>{ ensureWs(()=>{
      wsJoin(_inboxRoom(window._activeUser||'me'), myPeerId, false);
      if(gvState.active && gvState.room) wsJoin(gvState.room, myPeerId, false);
      else if(currentRoom) wsJoin(currentRoom, myPeerId, true);
    }); }, 2000); }
  };
  wsSig.onerror = ()=>{ wsReady=false; try{ _paintSignalStatus(); }catch(e){} };
}

// isCallRoom:仅当加入的是"通话群"时才更新 currentRoom。
// "个人收件群"(_inboxRoom)只是收 offer 的邮箱,不是通话群,join 它绝不能污染 currentRoom
// (否则断线重连后 sendSig 的 answer/ice/end 会默认发到收件群,对方收不到,通话静默坏死)。
function _gvAccountId(){
  try{
    if(gState&&gState.id&&gState.id.user_id) return String(gState.id.user_id);
  }catch(e){}
  return String(window._activeUser||myPeerId||'anon');
}
function _gvStablePeerId(){
  // 语音名单用稳定 id,避免显示名/随机串切换造成同人多席挂尸
  try{
    if(gState&&gState.id&&gState.id.user_id){
      // 去掉前导非字母数字,避免 soft-id 以 '-' 开头变成 u--xxx
      const raw=String(gState.id.user_id).replace(/[^a-zA-Z0-9_-]/g,'').replace(/^[^a-zA-Z0-9]+/,'');
      return _clipStr('u-'+(raw||'anon').slice(0,20), (typeof GROUP_LIMITS!=='undefined'?GROUP_LIMITS.name:24));
    }
  }catch(e){}
  const nm=(gState&&gState.displayName)||window._activeUser||'';
  if(String(nm).trim()) return _clipStr(String(nm).trim(), (typeof GROUP_LIMITS!=='undefined'?GROUP_LIMITS.name:24));
  return myPeerId||'anon';
}
function _gvStripPeerVideo(peerId){
  const info=gvState.peers.get(peerId);
  if(!info) return;
  try{
    if(info.videoEl){
      const s=info.videoEl.srcObject;
      if(s&&s.getTracks) s.getTracks().forEach(t=>{ try{t.stop();}catch(e){} });
      info.videoEl.srcObject=null;
      try{info.videoEl.remove();}catch(e){}
      info.videoEl=null;
    }
  }catch(e){}
  try{
    const pc=info.pc;
    if(pc){
      pc.getReceivers().forEach(r=>{
        if(r.track&&r.track.kind==='video'){ try{r.track.enabled=false; r.track.stop();}catch(e){} }
      });
    }
  }catch(e){}
}
async function wsJoin(room, peer, isCallRoom){
  if(wsSig && wsReady){
    if(isCallRoom===true) currentRoom = room;
    const payload={type:'join', room, peer, token: TOKEN};
    // 群语音频道带上 account,供服务端套餐门禁;私信群不扣费
    if(String(room||'').indexOf('voice-')===0){
      payload.account=_gvAccountId();
      // 语音房成员凭证：群内身份 user_id + 身份公钥 + 对 {type:'voice-join',room,user_id,peer,ts} 的 Ed25519 签名
      try{
        if(gState && gState.id && gState.id.user_id && gState.id.pubRaw && gState.id.priv){
          payload.user_id=gState.id.user_id;
          payload.pubkey=_gb64(gState.id.pubRaw);
          payload.ts=Math.floor(Date.now()/1000);
          payload.sig=await groupSign({type:'voice-join',room:room,user_id:gState.id.user_id,peer:peer,ts:payload.ts});
        }
      }catch(e){ console.warn('voice join sig', e); }
      if(!(wsSig && wsReady)) return;
    }
    wsSig.send(JSON.stringify(payload));
  }
}

function _newCallId(){
  try{
    const b=crypto.getRandomValues(new Uint8Array(16));
    return btoa(String.fromCharCode(...b)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }catch(e){ return 'c'+Date.now().toString(36)+Math.random().toString(36).slice(2); }
}
function _callMeName(){ return window._activeUser || 'me'; }
function sendSig(sig, room){
  // 经 WS 实时发送(替代旧的 simplex_send_message 轮询通道)。
  // 默认发当前通话群;offer 由主叫发到对方的收件群。
  const r = room || currentRoom;
  if(wsSig && wsReady && r){
    let out = sig;
    if(sig && !sig.gv){   // 1:1 通话信令自动附带随机会话 id + 本端名(防跨会话抢答/伪造)
      const patch = {};
      if(!out.from) patch.from = _callMeName();
      if(!out.call && _callId) patch.call = _callId;
      if(Object.keys(patch).length) out = Object.assign({}, out, patch);
    }
    wsSig.send(JSON.stringify({type:'signal', room: r, data: out}));
  }
}

// ═══════════════ 语音频道(进频即聊 · 网状 WebRTC;大频道以后上 SFU)═══════════════
// 默认进频静音(可改);Ctrl+M 切麦 / 可选按住空格说话。群主可开麦序。
const GV_SOFT_MAX = 12; // 网状质量建议;硬上限=群人数上限
const gvState={
  active:false, room:'', chatRoom:'', muted:true, localStream:null,
  peers:new Map(), // peerId -> {pc, audio, videoEl}
  allowedPeers:new Set(), // 服务端已认证公告的语音 peer(仅这些可对我 offer/answer/ice)
  micQueueMode:false, floor:'', queue:[], // 麦序:floor=持麦人 peerId
  camOn:false, screenOn:false, videoStream:null, screenStream:null,
  videoPubs:new Map(), // peerId -> 'cam'|'screen'  (全频道同时仅一路)
  pendingVideoClaim:null, // {kind, resolve, timer}
  plan:null, // {remaining_sec, period, enabled}
  pttHeld:false,
  listenOnly:false, // 额度耗尽宽限:可听不可说
  _lowWarned:false,
};
function _gvLoadMicPrefs(){
  let joinMuted=true, ptt=false;
  try{
    const j=localStorage.getItem('gv_join_muted');
    if(j==='0') joinMuted=false; else if(j==='1') joinMuted=true;
    ptt=localStorage.getItem('gv_ptt')==='1';
  }catch(e){}
  return {joinMuted, ptt};
}
function gvSaveMicPrefs(){
  const jm=document.getElementById('gvJoinMuted');
  const pt=document.getElementById('gvPtt');
  try{
    if(jm) localStorage.setItem('gv_join_muted', jm.checked?'1':'0');
    if(pt) localStorage.setItem('gv_ptt', pt.checked?'1':'0');
  }catch(e){}
  if(gvState.active && pt){
    // 切到按住说话:松开态强制静音
    if(pt.checked && !gvState.pttHeld){ gvState.muted=true; _gvApplyMicPolicy(); _gvRenderPeers(); }
  }
}
function _gvSyncMicPrefUi(){
  const p=_gvLoadMicPrefs();
  const jm=document.getElementById('gvJoinMuted');
  const pt=document.getElementById('gvPtt');
  if(jm) jm.checked=!!p.joinMuted;
  if(pt) pt.checked=!!p.ptt;
}
function _gvAmOwner(){
  return !!(gState&&gState.id&&gState.owner&&gState.id.user_id===gState.owner
    && cur&&cur.kind==='group'&&cur.room===gvState.chatRoom);
}
function _gvMyPeer(){ return myPeerId||window._activeUser||''; }
function _gvHasFloor(){ return !gvState.micQueueMode || gvState.floor===_gvMyPeer(); }
function _gvVoiceRoom(chatRoom){ return 'voice-'+String(chatRoom||'').toLowerCase(); }
function _gvSetStatus(msg){
  const el=document.getElementById('gvStatus');
  if(!el) return;
  const raw=String(msg==null?'':msg);
  el.dataset.i18nStatus=raw;
  el.textContent=(typeof t==='function')?t(raw):raw;
}
function _gvFmtMin(sec){
  const s=Math.max(0, Math.floor(Number(sec)||0));
  const m=Math.floor(s/60), r=s%60;
  const en=(typeof LANG!=='undefined' && LANG==='en');
  if(m>=120) return (Math.round(m/6)/10)+(en?' h':' 小时');
  if(m>=1) return m+(en?' min':' 分')+(r?(r+(en?' s':' 秒')):'');
  return s+(en?' s':' 秒');
}
function _gvShowHeadPlan(on){
  const bar=document.getElementById('gvHeadPlan');
  if(bar) bar.classList.toggle('on', !!on);
}
function _gvFocusRedeem(){
  _gvShowHeadPlan(true);
  const bar=document.getElementById('gvHeadPlan');
  if(bar){
    bar.classList.add('empty');
    try{ bar.scrollIntoView({block:'nearest', behavior:'smooth'}); }catch(e){}
  }
  const inp=document.getElementById('gvRedeemCode');
  // alert 关掉后焦点才稳得住;下一帧再抢一次
  const focus=()=>{ if(inp){ try{ inp.focus(); inp.select(); }catch(e){} } };
  focus();
  setTimeout(focus, 50);
}
function _gvApplyPlan(plan){
  gvState.plan=plan||null;
  const el=document.getElementById('gvHeadPlanText');
  const bar=document.getElementById('gvHeadPlan');
  if(!el) return;
  const en=(typeof LANG!=='undefined' && LANG==='en');
  if(!plan){ el.textContent=t('您的加密语音通信时长剩余：…'); if(bar){ bar.classList.remove('low','empty'); } return; }
  if(plan.enabled===false){ el.textContent=t('您的加密语音通信时长剩余：门禁关闭(免费试用)'); if(bar){ bar.classList.remove('low','empty'); } return; }
  const rem=plan.remaining_sec!=null?plan.remaining_sec:(plan.remaining_minutes!=null?plan.remaining_minutes*60:null);
  if(rem==null){ el.textContent=t('您的加密语音通信时长剩余：…'); return; }
  const gift=plan.gift_minutes_per_month!=null?plan.gift_minutes_per_month:120;
  const end=plan.campaign_end||'2026-12-31';
  const warnSec=plan.warn_sec!=null?Number(plan.warn_sec):600;
  // 早期活动口径:不强调「本月清零」,突出可累积 + 充值截止日
  let line=en
    ?('Encrypted voice minutes remaining '+_gvFmtMin(rem)+' (monthly gift '+gift+' min stacks · topped-up until '+end+')')
    :('您的加密语音通信时长剩余 '+_gvFmtMin(rem)+'（月赠 '+gift+' 分可累积 · 充值可用至 '+end+'）');
  if(rem>0 && rem<=warnSec) line+=(en?' · Running low — redeem soon':(' · '+t('即将用尽，请提前兑换')));
  el.textContent=line;
  if(bar){
    bar.classList.toggle('empty', rem<=0);
    bar.classList.toggle('low', rem>0 && rem<=warnSec);
  }
  // 频道内低余额只提示一次,不打断说话
  if(gvState.active && rem>0 && rem<=warnSec && !gvState._lowWarned){
    gvState._lowWarned=true;
    _gvSetStatus('时长不足 '+_gvFmtMin(rem)+'，请尽快兑换/充值（用尽后约 5 分钟仅可收听）');
  }
  if(rem>warnSec) gvState._lowWarned=false;
  // 宽限期内兑换恢复
  if(gvState.listenOnly && rem>0){
    gvState.listenOnly=false;
    _gvSetStatus('额度已恢复，可开麦继续');
    _gvApplyMicPolicy();
    _gvRenderPeers();
  }
}
function _gvEnterListenOnly(msg){
  if(!gvState.active) return;
  gvState.listenOnly=true;
  gvState.muted=true;
  // 宽限内强制关出镜/投屏,避免占视频槽
  try{
    if(gvState.camOn && typeof toggleGroupVoiceCam==='function'){
      // 同步关本地轨;claim 清理由 leave/video-state
      if(gvState.videoStream){ gvState.videoStream.getTracks().forEach(t=>{ try{t.stop();}catch(e){} }); gvState.videoStream=null; }
      gvState.camOn=false;
    }
    if(gvState.screenOn){
      if(gvState.screenStream){ gvState.screenStream.getTracks().forEach(t=>{ try{t.stop();}catch(e){} }); gvState.screenStream=null; }
      gvState.screenOn=false;
    }
    _gvSend({type:'video-state', kind:null});
  }catch(e){}
  _gvApplyMicPolicy();
  _gvRenderPeers();
  const left=msg&&msg.grace_sec!=null?Number(msg.grace_sec):300;
  const leftLab=left>=60? (Math.round(left/60)+' 分钟') : (left+' 秒');
  _gvSetStatus((msg&&msg.diagnosable)||('时长已用尽 · 约 '+leftLab+'仅可收听，请兑换'));
  _gvShowHeadPlan(true);
  _gvFocusRedeem();
}
async function gvRefreshPlan(){
  try{
    const acc=_gvAccountId();
    const r=await api('/dm/api/voice_plan?account='+encodeURIComponent(acc));
    if(r.ok&&r.output) _gvApplyPlan(r.output);
  }catch(e){}
}
async function gvRedeemCode(){
  const inp=document.getElementById('gvRedeemCode');
  const code=(inp&&inp.value||'').trim();
  if(!code){ _gvFocusRedeem(); alert('请输入兑换码'); return; }
  const r=await api('/dm/api/voice_redeem',{method:'POST',body:JSON.stringify({account:_gvAccountId(), code})});
  if(r.ok&&r.output){
    _gvApplyPlan(r.output);
    if(inp) inp.value='';
    alert(r.diagnosable||('已兑换，剩余约 '+_gvFmtMin(r.output.remaining_sec)));
  }else{
    alert((r.error||'兑换失败')+(r.diagnosable?(' — '+r.diagnosable):''));
  }
}
function _gvApplyMicPolicy(){
  if(!gvState.localStream) return;
  // 额度宽限 listenOnly:强制静音
  const canSpeak=!gvState.listenOnly && _gvHasFloor() && !gvState.muted;
  gvState.localStream.getAudioTracks().forEach(t=>{ t.enabled=canSpeak; });
}
function _gvBroadcastPolicy(to){
  if(!_gvAmOwner()) return;
  const msg={type:'policy', micQueueMode:!!gvState.micQueueMode, floor:gvState.floor||'', queue:gvState.queue.slice()};
  if(to) msg.to=to;
  _gvSend(msg);
}
function _gvOnOwnerChanged(){
  if(!gvState.active) return;
  // 转让群主不强制关画面(成员也可出镜);仅刷新控麦 UI
  _gvSyncOwnerUi();
  _gvApplyMicPolicy();
}
function _gvSyncOwnerUi(){
  const am=_gvAmOwner();
  const bar=document.getElementById('gvOwnerBar');
  if(bar) bar.style.display=am?'flex':'none';
  const mq=document.getElementById('gvMicQueue');
  if(mq){ mq.checked=!!gvState.micQueueMode; mq.disabled=!am; }
  const nextBtn=document.getElementById('gvNextFloorBtn');
  const clrBtn=document.getElementById('gvClearFloorBtn');
  if(nextBtn) nextBtn.style.display=(am&&gvState.micQueueMode)?'':'none';
  if(clrBtn) clrBtn.style.display=(am&&gvState.micQueueMode)?'':'none';
  const hand=document.getElementById('gvHandBtn');
  if(hand){
    const show=gvState.active && gvState.micQueueMode && !am;
    hand.style.display=show?'':'none';
    const inQ=gvState.queue.indexOf(_gvMyPeer())>=0;
    hand.textContent=inQ?'✋ 已举手':'✋ 举手';
    hand.disabled=inQ || _gvHasFloor();
  }
  const clrVid=document.getElementById('gvClearVideoBtn');
  if(clrVid) clrVid.style.display=(am&&(gvState.videoPubs.size||gvState.camOn||gvState.screenOn))?'':'none';
  const camBtn=document.getElementById('gvCamBtn');
  const scrBtn=document.getElementById('gvScreenBtn');
  if(camBtn){
    camBtn.style.display=gvState.active?'':'none';
    camBtn.textContent=gvState.camOn?'📷 出镜中':'📷 出镜';
  }
  if(scrBtn){
    scrBtn.style.display=gvState.active?'':'none';
    scrBtn.textContent=gvState.screenOn?'🖥️ 投屏中':'🖥️ 投屏';
  }
  const hint=document.getElementById('gvQueueHint');
  if(hint){
    if(!gvState.micQueueMode){ hint.style.display='none'; hint.textContent=''; }
    else{
      hint.style.display='block';
      const who=gvState.floor?(gvState.floor===_gvMyPeer()?'你':gvState.floor):'无人';
      const q=gvState.queue.length?(' · 排队 '+gvState.queue.map((p,i)=>(i+1)+'.'+p).join(' ')):'';
      hint.textContent='麦序中 · 持麦：'+who+(am?'（点成员芯片可给麦）':'')+q;
    }
  }
  const muteBtn=document.getElementById('gvMuteBtn');
  if(muteBtn){
    const prefs=_gvLoadMicPrefs();
    if(gvState.micQueueMode && !_gvHasFloor()){
      muteBtn.textContent='🔇 麦序未到';
      muteBtn.disabled=true;
    }else if(prefs.ptt){
      muteBtn.disabled=false;
      muteBtn.textContent=gvState.muted?'🎙️ 按住空格':'🎙️ 说话中';
      muteBtn.title='按住空格说话 · Ctrl+M 也可切';
    }else{
      muteBtn.disabled=false;
      muteBtn.textContent=gvState.muted?'🎤 已静音':'🎤 开麦中';
      muteBtn.title='Ctrl+M 切麦';
    }
  }
}
function _gvRenderStage(){
  const stage=document.getElementById('gvStage'); if(!stage) return;
  const tiles=[];
  if(gvState.videoStream){
    tiles.push('<div class="gv-tile me"><video id="gvLocalVid" autoplay playsinline muted style="width:min(96vw,920px);max-height:min(70vh,560px);border-radius:8px;background:#111;object-fit:contain"></video><div style="font-size:11px;color:var(--dim);margin-top:2px">我 · '+(gvState.screenOn?'投屏':'出镜')+'</div></div>');
  }
  gvState.peers.forEach((info, pid)=>{
    if(!info.videoEl) return;
    tiles.push('<div class="gv-tile" data-pid="'+esc(pid)+'"></div>');
  });
  stage.style.display=tiles.length?'flex':'none';
  stage.innerHTML=tiles.join('');
  const lv=document.getElementById('gvLocalVid');
  if(lv && gvState.videoStream){ lv.srcObject=gvState.videoStream; }
  gvState.peers.forEach((info, pid)=>{
    if(!info.videoEl) return;
    const wrap=stage.querySelector('.gv-tile[data-pid="'+String(pid).replace(/"/g,'')+'"]');
    if(wrap && !wrap.contains(info.videoEl)){
      wrap.appendChild(info.videoEl);
      const lab=document.createElement('div');
      lab.style.cssText='font-size:11px;color:var(--dim);margin-top:2px';
      lab.textContent=pid+(gvState.videoPubs.get(pid)==='screen'?' · 投屏':' · 出镜');
      wrap.appendChild(lab);
    }
  });
}
function _gvPeerLabel(pid){
  // 语音频道 peer = 稳定 u-<group user_id>;用群成员表还原显示名(避免只看见匿名串)
  try{
    if(gvState.peers&&gvState.peers.get(pid)&&gvState.peers.get(pid).label){
      return gvState.peers.get(pid).label;
    }
  }catch(e){}
  try{
    if(gState&&gState.members){
      for(const uid of Object.keys(gState.members)){
        const raw=String(uid).replace(/[^a-zA-Z0-9_-]/g,'').replace(/^[^a-zA-Z0-9]+/,'');
        const cand=_clipStr('u-'+(raw||'anon').slice(0,20), (typeof GROUP_LIMITS!=='undefined'?GROUP_LIMITS.name:24));
        if(cand===pid){
          const nm=(gState.members[uid]&&gState.members[uid].display_name)||uid;
          try{ const info=gvState.peers.get(pid); if(info) info.label=nm; }catch(e){}
          return nm;
        }
      }
    }
  }catch(e){}
  return pid;
}
function _gvRenderPeers(){
  const box=document.getElementById('gvPeers'); if(!box) return;
  const am=_gvAmOwner();
  const chips=[];
  const meFloor=gvState.micQueueMode && gvState.floor===_gvMyPeer();
  const meMark=(gvState.micQueueMode&&!_gvHasFloor()?'🔇 ': (gvState.muted?'🔇 ':'🎤 '))+(meFloor?'🎙️':'')+(gvState.camOn?'📷':'')+(gvState.screenOn?'🖥️':'');
  const meName=window._activeUser||'我';
  chips.push('<span class="gv-chip me'+(meFloor?' floor':'')+'">'+meMark+esc(meName)+'</span>');
  gvState.peers.forEach((info, pid)=>{
    const live=info.pc && info.pc.connectionState==='connected';
    const pub=gvState.videoPubs.get(pid);
    const isFloor=gvState.micQueueMode && gvState.floor===pid;
    const qIdx=gvState.queue.indexOf(pid);
    const give=am&&gvState.micQueueMode?' give':'';
    const tip=am&&gvState.micQueueMode?' title="点此给麦"':'';
    const label=_gvPeerLabel(pid);
    chips.push('<span class="gv-chip'+(live?' live':'')+(isFloor?' floor':'')+give+'" data-pid="'+esc(pid)+'"'+tip+'>'+(isFloor?'🎙️':(live?'🔊 ':'… '))+(qIdx>=0?('#'+(qIdx+1)+' '):'')+(pub==='cam'?'📷':pub==='screen'?'🖥️':'')+esc(label)+'</span>');
  });
  box.innerHTML=chips.join('');
  if(am&&gvState.micQueueMode){
    box.querySelectorAll('.gv-chip.give[data-pid]').forEach(el=>{
      el.onclick=()=>gvOwnerGiveFloor(el.getAttribute('data-pid')||'');
    });
  }
  const n=gvState.peers.size+1;
  const cap=(typeof GROUP_MAX_MEMBERS==='number'&&GROUP_MAX_MEMBERS>0)?GROUP_MAX_MEMBERS:30;
  const en=(typeof LANG!=='undefined' && LANG==='en');
  const mode=gvState.micQueueMode?(en?' · floor queue':' · 麦序'):(en?' · open mic':' · 自由说');
  const warn=n>GV_SOFT_MAX
    ?(n>=cap
      ?(en?(' (near group cap '+cap+', mesh may stutter)'):('（已近群上限 '+cap+'，网状易卡）'))
      :(en?(' (>'+GV_SOFT_MAX+' peers — mesh may stutter; SFU recommended)'):('（>'+GV_SOFT_MAX+' 人网状易卡,建议上 SFU）')))
    :'';
  _gvSetStatus(gvState.active
    ?(en?('In channel · '+n+'/'+cap+mode+warn):('在频道 · '+n+'/'+cap+' 人'+mode+warn))
    :t('未连接'));
  const btn=document.getElementById('groupVoiceBtn');
  if(btn) btn.classList.toggle('on', !!gvState.active);
  _gvApplyMicPolicy();
  _gvSyncOwnerUi();
  _gvRenderStage();
}
function _gvSend(sig){
  if(!gvState.room) return;
  sendSig(Object.assign({gv:1}, sig), gvState.room);
}
function gvOwnerSetMicQueue(){
  if(!_gvAmOwner()) return;
  const el=document.getElementById('gvMicQueue');
  gvState.micQueueMode=!!(el&&el.checked);
  if(!gvState.micQueueMode){ gvState.floor=''; gvState.queue=[]; }
  else if(!gvState.floor){ gvState.floor=_gvMyPeer(); }
  _gvBroadcastPolicy();
  _gvRenderPeers();
}
function gvOwnerGiveFloor(peerId){
  if(!_gvAmOwner()||!gvState.micQueueMode) return;
  peerId=String(peerId||'');
  gvState.floor=peerId;
  if(peerId) gvState.queue=gvState.queue.filter(p=>p!==peerId);
  _gvBroadcastPolicy();
  _gvRenderPeers();
}
function gvOwnerNextFloor(){
  if(!_gvAmOwner()||!gvState.micQueueMode) return;
  if(gvState.queue.length){
    const next=gvState.queue.shift();
    gvState.floor=next||'';
  }else{
    gvState.floor='';
  }
  _gvBroadcastPolicy();
  _gvRenderPeers();
}
function gvRequestFloor(){
  if(!gvState.micQueueMode) return;
  const me=_gvMyPeer();
  if(!me || me===gvState.floor) return;
  if(gvState.queue.indexOf(me)>=0) return;
  _gvSend({type:'floor-request'});
  // 乐观显示;群主确认后会广播 queue
  if(gvState.queue.indexOf(me)<0) gvState.queue.push(me);
  _gvSyncOwnerUi();
}
async function _gvEnsureLocal(){
  if(gvState.localStream) return gvState.localStream;
  const s=await navigator.mediaDevices.getUserMedia({audio:_audioConstraints(), video:false});
  gvState.localStream=s;
  _gvApplyMicPolicy();
  return s;
}
function _gvAllLocalTracks(){
  const tracks=[];
  if(gvState.localStream) tracks.push(...gvState.localStream.getTracks());
  if(gvState.videoStream) tracks.push(...gvState.videoStream.getVideoTracks());
  return tracks;
}
async function _gvRenegotiate(peerId){
  const info=gvState.peers.get(peerId); if(!info) return;
  const pc=info.pc;
  if(pc.signalingState!=='stable') return;
  try{
    const offer=await pc.createOffer();
    await pc.setLocalDescription(offer);
    _gvSend({type:'offer', to:peerId, sdp:pc.localDescription.sdp});
  }catch(e){ console.warn('gv reneg', peerId, e); }
}
async function _gvAddVideoToPeers(track, stream){
  const jobs=[];
  gvState.peers.forEach((info, pid)=>{
    const pc=info.pc;
    const sender=pc.getSenders().find(s=>s.track && s.track.kind==='video');
    if(sender) jobs.push(sender.replaceTrack(track).then(()=>_gvRenegotiate(pid)));
    else { pc.addTrack(track, stream); jobs.push(_gvRenegotiate(pid)); }
  });
  await Promise.allSettled(jobs);
}
async function _gvClearVideoFromPeers(){
  const jobs=[];
  gvState.peers.forEach((info, pid)=>{
    const sender=info.pc.getSenders().find(s=>s.track && s.track.kind==='video');
    if(sender) jobs.push(sender.replaceTrack(null).then(()=>_gvRenegotiate(pid)));
  });
  await Promise.allSettled(jobs);
}
function _gvMakePc(peerId){
  if(gvState.peers.has(peerId)) return gvState.peers.get(peerId);
  const pc=new RTCPeerConnection({iceServers:ICE_SERVERS});
  const audio=document.createElement('audio');
  audio.autoplay=true; audio.playsInline=true;
  audio.setAttribute('data-gv-peer', peerId);
  document.body.appendChild(audio);
  const info={pc, audio, videoEl:null};
  gvState.peers.set(peerId, info);
  _gvAllLocalTracks().forEach(t=>{
    const stream=t.kind==='video'?(gvState.videoStream||gvState.localStream):gvState.localStream;
    if(stream) pc.addTrack(t, stream);
  });
  pc.ontrack=(ev)=>{
    if(ev.track.kind==='audio'){
      let s=audio.srcObject instanceof MediaStream ? audio.srcObject : new MediaStream();
      if(!s.getAudioTracks().includes(ev.track)) s.addTrack(ev.track);
      audio.srcObject=s; audio.muted=false;
      audio.play().catch(()=>{});
    }else if(ev.track.kind==='video'){
      // 网状媒体不经服务器:非持槽人推来的视频轨忽略(防绕过 video-claim)
      const otherHolders=[...gvState.videoPubs.keys()].filter(h=>h!==peerId);
      if(otherHolders.length || ((gvState.camOn||gvState.screenOn) && peerId!==_gvMyPeer() && !gvState.videoPubs.has(peerId))){
        try{ ev.track.enabled=false; }catch(e){}
        return;
      }
      if(!info.videoEl){
        const v=document.createElement('video');
        v.autoplay=true; v.playsInline=true; v.muted=true;
        // 投屏要看清内容:大窗 + contain(非 cover 裁切)
        v.style.cssText='width:min(96vw,920px);max-height:min(70vh,560px);border-radius:8px;background:#111;object-fit:contain';
        info.videoEl=v;
      }
      let s=info.videoEl.srcObject instanceof MediaStream ? info.videoEl.srcObject : new MediaStream();
      s.getVideoTracks().forEach(t=>{ try{s.removeTrack(t);}catch(e){} });
      s.addTrack(ev.track);
      info.videoEl.srcObject=s;
      info.videoEl.play().catch(()=>{});
      ev.track.onended=()=>{ gvState.videoPubs.delete(peerId); if(info.videoEl){ try{info.videoEl.remove();}catch(e){} info.videoEl=null; } _gvRenderPeers(); };
      if(!gvState.videoPubs.has(peerId)) gvState.videoPubs.set(peerId, 'cam');
    }
    _gvRenderPeers();
  };
  pc.onicecandidate=(ev)=>{
    if(ev.candidate) _gvSend({type:'ice', to:peerId, candidate:ev.candidate.toJSON()});
  };
  pc.onconnectionstatechange=()=>{
    const st=pc.connectionState;
    if(st==='failed'||st==='closed'){
      // 对端关窗后信令可能稍晚才到;本地先摘掉失败连接,避免「… peer-xxx」挂尸
      setTimeout(()=>{
        const cur=gvState.peers.get(peerId);
        if(cur && cur.pc===pc && (pc.connectionState==='failed'||pc.connectionState==='closed')){
          onGvPeerLeft(peerId);
        }
      }, 12000);
    }
    _gvRenderPeers();
  };
  pc.onnegotiationneeded=()=>{
    if(pc.signalingState==='stable') _gvRenegotiate(peerId);
  };
  return info;
}
async function _gvOfferTo(peerId){
  if(!peerId || peerId===myPeerId) return;
  const info=_gvMakePc(peerId);
  const pc=info.pc;
  try{
    const offer=await pc.createOffer();
    await pc.setLocalDescription(offer);
    _gvSend({type:'offer', to:peerId, sdp:pc.localDescription.sdp});
  }catch(e){ console.warn('gv offer', peerId, e); }
}
async function onGvJoined(peers){
  await _gvEnsureLocal();
  // 以服务端名单为准:清掉不在列表里的本地 peer(防旧会话残留芯片)
  const want=new Set((peers||[]).map(String).filter(p=>p&&p!==myPeerId));
  gvState.allowedPeers=new Set(want);
  [...gvState.peers.keys()].forEach(pid=>{ if(!want.has(pid)) onGvPeerLeft(pid); });
  want.forEach(pid=>_gvOfferTo(pid));
  if(_gvAmOwner()) _gvBroadcastPolicy();
  else _gvSend({type:'policy-request'});
  _gvRenderPeers();
}
function onGvPeerJoined(peerId){
  if(!peerId || peerId===myPeerId) return;
  if(gvState.allowedPeers) gvState.allowedPeers.add(peerId);
  _gvOfferTo(peerId);
  if(_gvAmOwner()) _gvBroadcastPolicy(peerId);
  _gvRenderPeers();
}
function onGvPeerLeft(peerId){
  if(gvState.allowedPeers) gvState.allowedPeers.delete(peerId);
  const info=gvState.peers.get(peerId);
  if(!info) return;
  try{ info.pc.close(); }catch(e){}
  try{ if(info.audio) info.audio.remove(); }catch(e){}
  try{ if(info.videoEl) info.videoEl.remove(); }catch(e){}
  gvState.peers.delete(peerId);
  gvState.videoPubs.delete(peerId);
  gvState.queue=gvState.queue.filter(p=>p!==peerId);
  if(gvState.floor===peerId){
    gvState.floor='';
    if(_gvAmOwner() && gvState.micQueueMode){
      if(gvState.queue.length) gvState.floor=gvState.queue.shift();
      _gvBroadcastPolicy();
    }
  }
  _gvRenderPeers();
}
async function handleGroupVoiceSignal(from, sig){
  if(!gvState.active || !sig || !from) return;
  // 只接受服务端(server)或本房间已认证公告 peer 的信令(防未加入/已被踢 peer 注入并触发 addTrack 推流)
  if(from!=='server' && !(gvState.allowedPeers && gvState.allowedPeers.has(from))) return;
  if(sig.to && sig.to!==myPeerId) return;
  // 服务端视频槽回执(from=server)须先于 from===me 过滤
  if(sig.type==='video-claim-ok' || sig.type==='video-claim-denied'){
    const pending=gvState.pendingVideoClaim;
    if(pending){
      try{ clearTimeout(pending.timer); }catch(e){}
      gvState.pendingVideoClaim=null;
      pending.resolve({ok:sig.type==='video-claim-ok', holder:sig.holder||'', kind:sig.kind||pending.kind});
    }
    return;
  }
  if(from===myPeerId) return;
  if(sig.type==='policy'){
    gvState.micQueueMode=!!sig.micQueueMode;
    gvState.floor=String(sig.floor||'');
    gvState.queue=Array.isArray(sig.queue)?sig.queue.map(String):[];
    _gvApplyMicPolicy();
    _gvRenderPeers();
    return;
  }
  if(sig.type==='policy-request'){
    if(_gvAmOwner()) _gvBroadcastPolicy(from);
    return;
  }
  if(sig.type==='floor-request'){
    if(!_gvAmOwner()||!gvState.micQueueMode) return;
    if(from===gvState.floor) return;
    if(gvState.queue.indexOf(from)<0) gvState.queue.push(from);
    _gvBroadcastPolicy();
    _gvRenderPeers();
    return;
  }
  if(sig.type==='video-state'){
    if(sig.kind){
      // 全频道仅一路:以服务端广播为准,清掉其他人占位
      [...gvState.videoPubs.keys()].forEach(pid=>{ if(pid!==from) _gvStripPeerVideo(pid); });
      gvState.videoPubs.clear();
      gvState.videoPubs.set(from, sig.kind);
      if((gvState.camOn||gvState.screenOn) && from!==_gvMyPeer()){
        // 他人已占槽而本端还在出镜 → 停本地(竞态败者)
        try{ stopGroupVoiceCam(); }catch(e){}
        try{ stopGroupVoiceScreen(); }catch(e){}
      }
    }else{
      gvState.videoPubs.delete(from);
      _gvStripPeerVideo(from);
    }
    _gvRenderPeers();
    return;
  }
  if(sig.type==='video-clear'){
    if(gvState.camOn) stopGroupVoiceCam();
    if(gvState.screenOn) stopGroupVoiceScreen();
    [...gvState.videoPubs.keys()].forEach(pid=>_gvStripPeerVideo(pid));
    gvState.peers.forEach((_info, pid)=>_gvStripPeerVideo(pid));
    gvState.videoPubs.clear();
    _gvRenderPeers();
    return;
  }
  if(sig.type==='offer'){
    if(!sig.sdp) return;
    const info=_gvMakePc(from);
    const pc=info.pc;
    if(pc.signalingState!=='stable'){
      if(String(myPeerId)<String(from)) return;
      try{ await pc.setLocalDescription({type:'rollback'}); }catch(e){}
    }
    try{
      await pc.setRemoteDescription({type:'offer', sdp:sig.sdp});
      const senders=pc.getSenders();
      _gvAllLocalTracks().forEach(t=>{
        if(!senders.some(s=>s.track===t)){
          const stream=t.kind==='video'?(gvState.videoStream||gvState.localStream):gvState.localStream;
          if(stream) pc.addTrack(t, stream);
        }
      });
      const ans=await pc.createAnswer();
      await pc.setLocalDescription(ans);
      _gvSend({type:'answer', to:from, sdp:pc.localDescription.sdp});
    }catch(e){ console.warn('gv answer', e); }
  }else if(sig.type==='answer'){
    const info=gvState.peers.get(from); if(!info||!sig.sdp) return;
    try{ await info.pc.setRemoteDescription({type:'answer', sdp:sig.sdp}); }catch(e){}
  }else if(sig.type==='ice'){
    const info=gvState.peers.get(from); if(!info||!sig.candidate) return;
    try{ await info.pc.addIceCandidate(sig.candidate); }catch(e){}
  }
  _gvRenderPeers();
}
function _gvVideoSlotTaken(){
  if(gvState.camOn||gvState.screenOn) return false; // 自己已占
  return gvState.videoPubs.size>0;
}
function _gvClaimVideoSlot(kind){
  return new Promise((resolve)=>{
    if(gvState.pendingVideoClaim){
      try{ clearTimeout(gvState.pendingVideoClaim.timer); }catch(e){}
      try{ gvState.pendingVideoClaim.resolve({ok:false, reason:'superseded'}); }catch(e){}
      gvState.pendingVideoClaim=null;
    }
    const timer=setTimeout(()=>{
      if(gvState.pendingVideoClaim && gvState.pendingVideoClaim.timer===timer){
        gvState.pendingVideoClaim=null;
        resolve({ok:false, reason:'timeout'});
      }
    }, 4000);
    gvState.pendingVideoClaim={kind, resolve, timer};
    _gvSend({type:'video-claim', kind});
  });
}
async function toggleGroupVoiceCam(){
  if(gvState.camOn){ stopGroupVoiceCam(); return; }
  if(_gvVideoSlotTaken()){ alert('频道已有一路画面，请等对方结束或请群主收回画面'); return; }
  if(gvState.screenOn) await stopGroupVoiceScreen();
  const claim=await _gvClaimVideoSlot('cam');
  if(!claim.ok){
    alert(claim.holder ? ('画面占用中：'+claim.holder) : '未能占用画面槽，请重试');
    return;
  }
  try{
    const vs=await navigator.mediaDevices.getUserMedia({video:{width:{ideal:640},frameRate:{ideal:20}}, audio:false});
    gvState.videoStream=vs;
    gvState.camOn=true;
    gvState.videoPubs.clear();
    gvState.videoPubs.set(_gvMyPeer(), 'cam');
    const track=vs.getVideoTracks()[0];
    await _gvAddVideoToPeers(track, vs);
    _gvSend({type:'video-state', kind:'cam'});
    _gvRenderPeers();
  }catch(e){
    alert('打开摄像头失败: '+e);
    _gvSend({type:'video-state', kind:null});
    gvState.videoPubs.delete(_gvMyPeer());
    stopGroupVoiceCam();
  }
}
async function stopGroupVoiceCam(){
  const was=gvState.camOn;
  gvState.camOn=false;
  if(gvState.videoStream){
    try{ gvState.videoStream.getTracks().forEach(t=>t.stop()); }catch(e){}
    gvState.videoStream=null;
  }
  await _gvClearVideoFromPeers();
  gvState.videoPubs.delete(_gvMyPeer());
  if(was) _gvSend({type:'video-state', kind:null});
  _gvRenderPeers();
}
async function toggleGroupVoiceScreen(){
  if(gvState.screenOn){ stopGroupVoiceScreen(); return; }
  if(_gvVideoSlotTaken()){ alert('频道已有一路画面，请等对方结束或请群主收回画面'); return; }
  if(gvState.camOn) await stopGroupVoiceCam();
  const claim=await _gvClaimVideoSlot('screen');
  if(!claim.ok){
    alert(claim.holder ? ('画面占用中：'+claim.holder) : '未能占用画面槽，请重试');
    return;
  }
  try{
    const ss=await navigator.mediaDevices.getDisplayMedia({video:true, audio:false});
    gvState.screenStream=ss;
    gvState.videoStream=ss;
    gvState.screenOn=true;
    gvState.videoPubs.clear();
    gvState.videoPubs.set(_gvMyPeer(), 'screen');
    const track=ss.getVideoTracks()[0];
    track.onended=()=>{ stopGroupVoiceScreen(); };
    await _gvAddVideoToPeers(track, ss);
    _gvSend({type:'video-state', kind:'screen'});
    _gvRenderPeers();
  }catch(e){
    // 用户取消或失败:释服务端槽
    _gvSend({type:'video-state', kind:null});
    gvState.videoPubs.delete(_gvMyPeer());
    if(String(e).indexOf('NotAllowed')<0) alert('投屏失败: '+e);
    stopGroupVoiceScreen();
  }
}
async function stopGroupVoiceScreen(){
  const was=gvState.screenOn;
  gvState.screenOn=false;
  if(gvState.screenStream){
    try{ gvState.screenStream.getTracks().forEach(t=>t.stop()); }catch(e){}
    gvState.screenStream=null;
  }
  if(gvState.videoStream && !gvState.camOn){
    try{ gvState.videoStream.getTracks().forEach(t=>t.stop()); }catch(e){}
    gvState.videoStream=null;
  }
  await _gvClearVideoFromPeers();
  gvState.videoPubs.delete(_gvMyPeer());
  if(was) _gvSend({type:'video-state', kind:null});
  _gvRenderPeers();
}
async function toggleGroupVoice(){
  if(gvState.active){ leaveGroupVoice(); return; }
  await joinGroupVoice();
}
async function joinGroupVoice(){
  if(!cur||cur.kind!=='group'||!cur.room){ alert('先打开一个群聊'); return; }
  if(!_sessionLeader || gState.replaced){ alert('本窗已被其他窗口挤掉，请先点「在此窗口接管」'); return; }
  if(callState!=='idle'){ alert('请先结束私信通话，再进语音频道'); return; }
  // 同窗口同时只允许一个语音频道:进新频道前先离开旧的(群聊可多开后台,语音互斥)
  if(gvState.active){
    if(gvState.chatRoom===cur.room) return;
    leaveGroupVoice();
  }
  // 进频前先刷新额度:不足则停在标题栏兑换口,避免进频再被踢后找不到入口
  try{ await gvRefreshPlan(); }catch(e){}
  const plan=gvState.plan;
  if(plan && plan.enabled!==false){
    const rem=plan.remaining_sec!=null?Number(plan.remaining_sec):(plan.remaining_minutes!=null?Number(plan.remaining_minutes)*60:null);
    if(rem!=null && rem<=0){
      alert('语音频道额度不足。私信与文字群仍可用。\n请在上方「加密语音通信时长剩余」旁填兑换码，兑换后再点「语音频道」。');
      _gvFocusRedeem();
      return;
    }
  }
  const cap=(typeof GROUP_MAX_MEMBERS==='number'&&GROUP_MAX_MEMBERS>0)?GROUP_MAX_MEMBERS:30;
  try{
    await ensureGroupIdentity();
    const prefs=_gvLoadMicPrefs();
    // 按住说话:进频必静音;否则跟「进频静音」偏好
    gvState.muted=prefs.ptt?true:!!prefs.joinMuted;
    gvState.pttHeld=false;
    await _gvEnsureLocal();
    gvState.active=true;
    gvState.chatRoom=cur.room;
    gvState.room=_gvVoiceRoom(cur.room);
    gvState.peers.clear();
    gvState.videoPubs.clear();
    gvState.micQueueMode=false; gvState.floor=''; gvState.queue=[];
    gvState.camOn=false; gvState.screenOn=false;
    document.getElementById('gvPanel').style.display='block';
    _gvRefreshCapHint(cap);
    _gvSyncMicPrefUi();
    _gvSetStatus(t('连接信令…'));
    _gvApplyMicPolicy();
    _gvRenderPeers();
    await new Promise(res=>ensureWs(res));
    myPeerId=_gvStablePeerId();
    // 进频前清空本地名单,避免上一频道芯片残留
    gvState.peers.forEach((info)=>{ try{info.pc.close();}catch(e){} try{if(info.audio)info.audio.remove();}catch(e){} });
    gvState.peers.clear();
    gvState.allowedPeers=new Set();
    wsJoin(gvState.room, myPeerId, false);
    _gvSetStatus(t(gvState.muted?'已进频道(已静音) · Ctrl+M 开麦':'已进频道,等待其他人…'));
  }catch(e){
    leaveGroupVoice();
    alert(t('进入语音频道失败: ')+e);
  }
}
function _gvRefreshCapHint(cap){
  const el=document.getElementById('gvCapHint');
  if(!el) return;
  if(!gvState.active){
    el.textContent=t('进频默认可静音；Ctrl+M 切麦。网状语音建议 ≤12 人（更稳）；硬上限与群相同（最多 30 人）。关窗约 10–20 秒内从名单消失。');
    return;
  }
  const hard=(typeof cap==='number'&&cap>0)?cap:((typeof GROUP_MAX_MEMBERS==='number'&&GROUP_MAX_MEMBERS>0)?GROUP_MAX_MEMBERS:30);
  const en=(typeof LANG!=='undefined' && LANG==='en');
  el.textContent=en
    ?('Only one voice channel per window. Mesh works best ≤'+GV_SOFT_MAX+' peers; hard cap = group cap '+hard+'. Closing the window removes you from the roster in ~10–20s. DMs are free; group voice uses monthly/prepaid minutes.')
    :('同窗口同时仅一个语音频道。网状建议 ≤'+GV_SOFT_MAX+' 人；硬上限=群上限 '+hard+' 人。关窗约 10–20 秒内从名单消失。私信免费；群语音消耗月度/预付额度。');
}
function toggleGroupVoiceMute(){
  if(!gvState.active) return;
  if(gvState.listenOnly){
    _gvSetStatus('时长已用尽，仅可收听；请先兑换再开麦');
    _gvFocusRedeem();
    return;
  }
  if(gvState.micQueueMode && !_gvHasFloor()) return;
  const prefs=_gvLoadMicPrefs();
  if(prefs.ptt){
    // 按住说话模式下按钮=瞬时开麦提示,仍允许点按切换(等同按住/松开)
    gvState.pttHeld=!gvState.muted;
    gvState.muted=!gvState.muted;
  }else{
    gvState.muted=!gvState.muted;
  }
  _gvApplyMicPolicy();
  _gvRenderPeers();
}
function _gvIsTypingTarget(el){
  if(!el) return false;
  const tag=(el.tagName||'').toLowerCase();
  if(tag==='input'||tag==='textarea'||tag==='select') return true;
  if(el.isContentEditable) return true;
  return false;
}
function _gvOnKeyDown(e){
  if(!gvState.active) return;
  if(_gvIsTypingTarget(e.target)) return;
  if((e.ctrlKey||e.metaKey) && (e.key==='m'||e.key==='M')){
    e.preventDefault();
    toggleGroupVoiceMute();
    return;
  }
  const prefs=_gvLoadMicPrefs();
  if(prefs.ptt && (e.code==='Space'||e.key===' ') && !e.repeat){
    if(gvState.micQueueMode && !_gvHasFloor()) return;
    e.preventDefault();
    gvState.pttHeld=true;
    gvState.muted=false;
    _gvApplyMicPolicy();
    _gvRenderPeers();
  }
}
function _gvOnKeyUp(e){
  if(!gvState.active) return;
  const prefs=_gvLoadMicPrefs();
  if(!prefs.ptt) return;
  if(e.code==='Space'||e.key===' '){
    gvState.pttHeld=false;
    gvState.muted=true;
    _gvApplyMicPolicy();
    _gvRenderPeers();
  }
}
document.addEventListener('keydown', _gvOnKeyDown, true);
document.addEventListener('keyup', _gvOnKeyUp, true);
window.addEventListener('blur', ()=>{
  if(!gvState.active) return;
  if(_gvLoadMicPrefs().ptt && gvState.pttHeld){
    gvState.pttHeld=false; gvState.muted=true; _gvApplyMicPolicy(); _gvRenderPeers();
  }
});
function leaveGroupVoice(){
  try{ stopGroupVoiceCam(); }catch(e){}
  try{ stopGroupVoiceScreen(); }catch(e){}
  gvState.peers.forEach((info)=>{
    try{ info.pc.close(); }catch(e){}
    try{ if(info.audio) info.audio.remove(); }catch(e){}
    try{ if(info.videoEl) info.videoEl.remove(); }catch(e){}
  });
  gvState.peers.clear();
  gvState.allowedPeers=new Set();
  gvState.videoPubs.clear();
  if(gvState.localStream){
    try{ gvState.localStream.getTracks().forEach(t=>t.stop()); }catch(e){}
    gvState.localStream=null;
  }
  const was=gvState.room;
  gvState.active=false; gvState.room=''; gvState.chatRoom=''; gvState.muted=true; gvState.pttHeld=false;
  gvState.listenOnly=false; gvState._lowWarned=false;
  gvState.micQueueMode=false; gvState.floor=''; gvState.queue=[];
  gvState.camOn=false; gvState.screenOn=false; gvState.videoStream=null; gvState.screenStream=null;
  const panel=document.getElementById('gvPanel'); if(panel) panel.style.display='none';
  const stage=document.getElementById('gvStage'); if(stage){ stage.style.display='none'; stage.innerHTML=''; }
  const hint=document.getElementById('gvQueueHint'); if(hint){ hint.style.display='none'; hint.textContent=''; }
  const b=document.getElementById('gvMuteBtn'); if(b){ b.textContent='🎤 静音'; b.disabled=false; }
  _gvRenderPeers();
  try{
    if(wsSig&&wsReady) wsJoin(_inboxRoom(window._activeUser||'me'), myPeerId, false);
  }catch(e){}
  if(was){ /* 换回 inbox;旧 voice 频道靠超时清理 */ }
}
function gvOwnerClearVideo(){
  if(!_gvAmOwner()) return;
  _gvSend({type:'video-clear'});
  if(gvState.camOn) stopGroupVoiceCam();
  if(gvState.screenOn) stopGroupVoiceScreen();
}

async function getMedia(video){
  // 显式开 AEC/降噪/AGC(复用 _audioConstraints):手机外放场景的声学回声自激,
  // 裸 audio:true 在安卓 Chrome 常不打 AEC,导致环路增益>1 啸叫。
  const audioC = _audioConstraints();
  const constraints = video
    ? {audio: audioC, video:{width:{ideal:640},frameRate:{ideal:24},facingMode:{ideal:_facingMode}}}
    : {audio: audioC};
  return await navigator.mediaDevices.getUserMedia(constraints);
}

// 当前摄像头朝向:environment=后置(默认,性能更好),user=前置。手机端切换摄像头用。
let _facingMode = 'environment';

// 通话中无缝切换前后摄像头:重新采集对应朝向的视频轨,用 replaceTrack 替换
// (不重建 PeerConnection,对端无感知、不断连),并更新本地预览。
async function switchCamera(){
  if(!localStream || !localStream.getVideoTracks().length){ setCallStatus('当前无视频轨可切换'); return; }
  _facingMode = (_facingMode==='environment') ? 'user' : 'environment';
  // 手机摄像头是独占资源:必须先停掉旧轨释放摄像头,再采新轨,否则新采集 NotReadableError。
  const old = localStream.getVideoTracks()[0];
  try{
    if(old){ old.stop(); localStream.removeTrack(old); }   // 先释放旧摄像头
    const ns = await navigator.mediaDevices.getUserMedia({
      video:{width:{ideal:640},frameRate:{ideal:24},facingMode:{ideal:_facingMode}},
      audio:false,
    });
    const newTrack = ns.getVideoTracks()[0];
    if(!newTrack){ setCallStatus('未拿到新摄像头轨'); return; }
    // 替换发送给对端的轨(所有 video sender)
    if(pc){
      const senders = pc.getSenders().filter(s=>s.track && s.track.kind==='video');
      for(const s of senders){ try{ await s.replaceTrack(newTrack); }catch(e){} }
    }
    // 挂新轨并更新预览
    localStream.addTrack(newTrack);
    document.getElementById('localVideo').srcObject = localStream;
    setCallStatus('已切换到'+(_facingMode==='environment'?'后置':'前置')+'摄像头');
  }catch(e){
    // 失败时尝试恢复原朝向,避免视频轨彻底丢失
    setCallStatus('切换摄像头失败:'+e);
    try{
      _facingMode = (_facingMode==='environment') ? 'user' : 'environment';  // 回退朝向
      const rs = await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:_facingMode}},audio:false});
      const rt = rs.getVideoTracks()[0];
      if(rt && pc){ for(const s of pc.getSenders().filter(s=>s.track&&s.track.kind==='video')){ try{ await s.replaceTrack(rt); }catch(e){} } localStream.addTrack(rt); document.getElementById('localVideo').srcObject=localStream; }
    }catch(e2){}
  }
}

async function startCall(video){
  if(!cur){alert('先选中联系人');return;}
  if(gvState.active){alert('请先离开语音频道，再打私信电话');return;}
  if(callState!=='idle'){alert('已在通话中');return;}
  isCaller=true;callState='calling';callStartTs=Date.now();
  showCallPanel(true);setCallStatus(video?'视频呼叫中…':'语音呼叫中…');
  try{
    localStream=await getMediaSafe(video);
    document.getElementById('localVideo').srcObject=localStream;
    setupPeer();
    applyLocalTracks();   // 挂本地轨 + 显式 sendrecv(替代旧 addTrack forEach)
    // 加入 WS:先 join 我的收件群(听来电),再在通话群发 offer
    const me = window._activeUser || 'me';
    // 信令群身份源 = 对方跨端稳定的 profile 显示名(被叫监听群 = 它自己的 profile 名,
    // 两端自动同源)。本地备注名(display_name)仅用于 UI 显示,不作群路由。
    const peerName = cur.peer_profile_name || cur.display_name;
    _callId = _newCallId();
    _callPeer = peerName || '';
    await new Promise(res=>ensureWs(res));
    currentRoom = 'call-' + _callId;           // 本轮通话随机房间(不可猜/不可预加入)
    wsJoin(currentRoom, myPeerId, true);       // 加入通话群(收发 answer/ice/end)
    const offer=await pc.createOffer();
    await pc.setLocalDescription(offer);
    // 等 ICE gathering 基本完成后一次性发 offer(含 candidates)
    await waitIce();
    // offer 发到**对方的收件群**(对方在那里监听来电)；随带 call/room 供被叫绑定本轮会话
    sendSig({type:'offer', sdp:pc.localDescription.sdp, video, from: me, call:_callId, room:currentRoom}, _inboxRoom(peerName));
    setCallStatus('等待对方接听…');
  }catch(e){
    const en=(typeof LANG!=='undefined' && LANG==='en');
    setCallStatus(en?('Call failed: '+e):('呼叫失败:'+e));
    callState='idle'; _callId=''; _callPeer=''; _rejoinCallInbox();
  }
}

// ── 接收端屏幕共享大屏:可拖动标题栏 + 右下角缩放手柄 + 轨道结束自动清理 ──
function _removeScreenView(){
  const w=document.getElementById('screenViewWrap');
  if(w)w.remove();
}
function _showScreenView(ev){
  let wrap=document.getElementById('screenViewWrap');
  if(!wrap){
    wrap=document.createElement('div');wrap.id='screenViewWrap';
    wrap.style.cssText='position:fixed;top:6%;left:50%;transform:translateX(-50%);width:64vw;height:70vh;background:var(--soft);border:2px solid var(--acc);border-radius:10px;z-index:1000;overflow:hidden;box-shadow:0 8px 40px rgba(0,0,0,.6)';
    // 标题栏(可拖动)
    const bar=document.createElement('div');
    bar.style.cssText='height:32px;line-height:32px;background:rgba(255,255,255,.08);color:#fff;font-size:13px;padding:0 10px;cursor:move;display:flex;justify-content:space-between;align-items:center;user-select:none';
    bar.innerHTML='<span>🖥️ 对方屏幕共享(拖动此栏移动,右下角缩放)</span>';
    const closeB=document.createElement('button');closeB.textContent='✕ 关闭';
    closeB.style.cssText='background:var(--bad);border:none;color:#fff;padding:3px 12px;border-radius:6px;cursor:pointer;font-size:12px';
    closeB.onclick=()=>_removeScreenView();
    bar.appendChild(closeB);
    wrap.appendChild(bar);
    // 视频
    const sv=document.createElement('video');sv.id='screenVideo';sv.autoplay=true;sv.playsInline=true;sv.muted=true;
    sv.style.cssText='width:100%;height:calc(100% - 32px);object-fit:contain;background:var(--soft)';
    wrap.appendChild(sv);
    // 右下角缩放手柄
    const grip=document.createElement('div');
    grip.style.cssText='position:absolute;right:0;bottom:0;width:20px;height:20px;cursor:nwse-resize;background:linear-gradient(135deg,transparent 50%,var(--acc) 50%);border-bottom-right-radius:8px';
    wrap.appendChild(grip);
    document.body.appendChild(wrap);
    // 拖动逻辑
    bar.addEventListener('mousedown',e=>{
      if(e.target===closeB)return;
      const r=wrap.getBoundingClientRect(),ox=e.clientX-r.left,oy=e.clientY-r.top;
      wrap.style.transform='none';wrap.style.left=r.left+'px';wrap.style.top=r.top+'px';
      const mv=ev2=>{wrap.style.left=(ev2.clientX-ox)+'px';wrap.style.top=(ev2.clientY-oy)+'px';};
      const up=()=>{document.removeEventListener('mousemove',mv);document.removeEventListener('mouseup',up);};
      document.addEventListener('mousemove',mv);document.addEventListener('mouseup',up);
    });
    // 缩放逻辑
    grip.addEventListener('mousedown',e=>{
      e.preventDefault();
      const r=wrap.getBoundingClientRect(),sw=r.width,sh=r.height,sx=e.clientX,sy=e.clientY;
      const mv=ev2=>{wrap.style.width=Math.max(280,sw+ev2.clientX-sx)+'px';wrap.style.height=Math.max(200,sh+ev2.clientY-sy)+'px';};
      const up=()=>{document.removeEventListener('mousemove',mv);document.removeEventListener('mouseup',up);};
      document.addEventListener('mousemove',mv);document.addEventListener('mouseup',up);
    });
  }
  const sv=wrap.querySelector('#screenVideo');
  if(ev.streams&&ev.streams[0])sv.srcObject=ev.streams[0];
  else{let s=new MediaStream();s.addTrack(ev.track);sv.srcObject=s;}
  // 兜底:对方停止共享(轨道 ended)时自动清大屏(双保险,主路径是 screenstop 信令)
  ev.track.onended=()=>_removeScreenView();
  sv.play().catch(()=>{});
}

function setupPeer(){
  pc=new RTCPeerConnection({iceServers:ICE_SERVERS});
  // 不预建 transceiver 再用 addTrack 填(易错:addTrack 复用 recvonly transceiver 不会提升方向,
  // 导致应答方 answer 被压成 recvonly 只收不发——probe 实测 audio=recvonly 证实)。
  // 改为:addTrack 让浏览器自然建 sendrecv transceiver;仅当本地确实缺某媒体时,才补一个 recvonly
  // 占位,保证仍能收到对方该媒体。方向提升统一在 applyLocalTracks 里做。
  pc.ontrack=(ev)=>{
    // 远端媒体:音频轨进专用 audio 元素;视频轨区分"摄像头"与"屏幕共享"(第二条视频轨)。
    let ra=document.getElementById('remoteAudio');
    if(!ra){ ra=document.createElement('audio');ra.id='remoteAudio';ra.autoplay=true;document.body.appendChild(ra); }
    if(ev.track.kind==='audio'){
      let s = ra.srcObject instanceof MediaStream ? ra.srcObject : new MediaStream();
      if(!s.getAudioTracks().includes(ev.track))s.addTrack(ev.track);
      ra.srcObject=s;ra.muted=false;ra.play().catch(()=>{});
      return;
    }
    // 视频轨:判断是摄像头还是屏幕共享。
    // 屏幕共享两条路径:① 对方 addTrack 新增第二条视频轨(contentHint=detail 或 alreadyHasCam);
    // ② 纯语音通话对方 replaceTrack 复用空闲 video transceiver(contentHint 不传,但本地没摄像头在发)。
    const rv=document.getElementById('remoteVideo');
    const alreadyHasCam = rv.srcObject && rv.srcObject.getVideoTracks().length>0;
    // 本地是否有正在发送的摄像头视频轨(有 → 这条新来的更可能是对方摄像头;没有 → 基本是对方屏幕)
    const localHasVideoSend = pc.getSenders().some(s=>s.track && s.track.kind==='video' && s.track!==screenTrack);
    const isScreen = ev.track.contentHint==='detail' || ev.track.contentHint==='text' || alreadyHasCam || !localHasVideoSend;
    _dbg('ontrack-video',{hint:ev.track.contentHint||'', alreadyCam:!!alreadyHasCam, localVidSend:localHasVideoSend, isScreen:isScreen});
    if(isScreen){
      // 屏幕共享:挂到可拖动/可缩放的大屏,并监听轨道结束自动清理
      _showScreenView(ev);
    }else{
      // 摄像头:挂到 remoteVideo(静音防回声,声音走 remoteAudio)
      if(ev.streams&&ev.streams[0])rv.srcObject=ev.streams[0];
      else{let s=new MediaStream();s.addTrack(ev.track);rv.srcObject=s;}
      rv.muted=true;
      rv.play().catch(()=>{});
    }
  };
  pc.onicecandidate=(ev)=>{ if(ev.candidate) sendSig({type:'ice', candidate:ev.candidate.toJSON()}); };
  // ── 重协商(完美协商 perfect negotiation)────────────────────────────
  // 为什么需要:通话建立后 shareScreen() addTrack 屏幕轨,浏览器只触发
  // negotiationneeded,不会自动重发 offer——没有这里,新轨永远不进 SDP,
  // 远端 ontrack 收不到屏幕轨,接收端大屏永不出现(2026-08-03 实测失败的根因)。
  // 完美协商防 glare(两端同时点共享→同时 offer 冲突):
  //   polite  = 被叫(!isCaller),收到对方 reoffer 时回退自己的 offer 接受对方;
  //   impolite= 主叫( isCaller),无视对方 reoffer,等对方接受自己的。
  pc.onnegotiationneeded=async()=>{
    _dbg('nego-need',{senders:pc.getSenders().length, ice:pc.iceGatheringState});
    try{
      _makingOffer=true;
      await pc.setLocalDescription(await pc.createOffer());
      await waitIce();
      sendSig({type:'reoffer', sdp:pc.localDescription.sdp});
      _dbg('reoffer-sent',{videoM:(pc.localDescription.sdp.match(/m=video/g)||[]).length});
    }catch(e){try{console.log('[屏诊] reoffer-fail(建联期 glare,常可忽略)',e);}catch(_){}}
    finally{_makingOffer=false;}
  };
  pc.onconnectionstatechange=()=>{
    setCallStatus('连接状态:'+pc.connectionState);
    if(pc.connectionState==='connected'){callState='connected';setCallStatus('已接通(E2E 加密通话)');}
    if(['disconnected','failed','closed'].includes(pc.connectionState))endCall(true);
  };
}

// 挂本地轨并把方向显式提升为 sendrecv,本地缺的媒体补 recvonly。
// 关键:addTrack 后必须把该 transceiver.direction 设为 sendrecv——
// 否则若 transceiver 已是 recvonly(如先 setRemoteDescription 建好的),addTrack 不会自动提升,
// 应答方 answer 会被压成 recvonly 只收不发(probe 实测证实)。双向都要调用本函数。
function applyLocalTracks(){
  if(!pc||!localStream)return;
  // 跳过借用的语音触发轨(_voiceTrigger):它只为强制通信音频模式而采集,不发送给对方。
  const sendTracks = localStream.getTracks().filter(t=>!t._voiceTrigger);
  sendTracks.forEach(t=>{
    pc.addTrack(t, localStream);
  });
  const hasAudio = sendTracks.some(t=>t.kind==='audio');
  const hasVideo = sendTracks.some(t=>t.kind==='video');
  // 显式提升已挂轨的 transceiver 方向为 sendrecv
  pc.getTransceivers().forEach(tc=>{
    if(tc.sender.track){  // 有本地轨 → 要能发也要能收
      tc.direction='sendrecv';
    }
  });
  // 本地缺的媒体补 recvonly(只收对方,不发),保证仍能收到对方该媒体
  const kinds = pc.getTransceivers().map(tc=>tc.receiver.track?tc.receiver.track.kind:(tc.sender.track?tc.sender.track.kind:null));
  try{
    if(!hasAudio && !kinds.includes('audio')) pc.addTransceiver('audio',{direction:'recvonly'});
    if(!hasVideo && !kinds.includes('video')) pc.addTransceiver('video',{direction:'recvonly'});
  }catch(e){}
}



function waitIce(){
  return new Promise(res=>{
    if(pc.iceGatheringState==='complete')return res();
    let n=0;
    const iv=setInterval(()=>{
      n++;
      if(pc.iceGatheringState==='complete'||n>20){clearInterval(iv);res();}
    },150);
  });
}

// 信令经 WS 实时推送(ws.onmessage → handleSignal),无需轮询 loop。
async function handleSignal(sig){
  if(!sig||!sig.type)return;
  try{
    if(sig.type==='offer'){
      // 防御:SDP 必须以 v= 开头(过滤历史里的测试/伪造 offer)；必须带随机会话 id(防伪造/抢答/MITM)
      if(!sig.sdp||!String(sig.sdp).startsWith('v='))return;
      if(!sig.call||typeof sig.call!=='string'||sig.call.length<16)return;
      // 被叫:只有"真的在通话中"(pc 存在且未关闭/未 failed)才回 busy。
      const inRealCall = pc && !['closed','failed','disconnected'].includes(pc.connectionState) && pc.connectionState!=='new';
      if(callState!=='idle' && inRealCall){await sendSig({type:'busy',call:sig.call,from:_callMeName()});return;}
      if(callState!=='idle'){endCall(true);}
      // 不自动接听 —— 弹出来电提示,由用户选择"接听/拒绝"(对齐主流 IM 习惯)
      _callId=sig.call;
      _callPeer=sig.from||'';
      showIncomingCall(sig);
      return;
    }
    // 以下信令必须绑定当前通话的随机会话 id（旧/伪造/跨会话消息丢弃）
    if(!_callId || sig.call!==_callId) return;
    if(sig.type==='answer'){
      // 主叫收 answer:必须有活跃 pc + 合法 SDP + 对端名匹配才处理
      if(sig.from && _callPeer && sig.from!==_callPeer) return;
      if(pc&&callState==='calling'&&sig.sdp&&String(sig.sdp).startsWith('v=')){await pc.setRemoteDescription({type:'answer',sdp:sig.sdp});}
    }else if(sig.type==='reoffer'){
      // 通话中收到对方的重协商 offer(对方加了屏幕轨等)。与来电 offer 完全分离,不弹来电框。
      if(!pc||!sig.sdp||!String(sig.sdp).startsWith('v='))return;
      _dbg('reoffer-recv',{videoM:(sig.sdp.match(/m=video/g)||[]).length, polite:!isCaller, making:_makingOffer});
      // glare:自己也在产 reoffer 且同时收到对方的 → polite(被叫)回退让对方赢;impolite(主叫)无视。
      const polite=!isCaller;
      const collision=_makingOffer;
      if(collision && !polite)return;          // 主叫且自己也在 offer:忽略对方,等其接受我的
      try{
        await pc.setRemoteDescription({type:'offer',sdp:sig.sdp});
        await pc.setLocalDescription(await pc.createAnswer());
        sendSig({type:'reanswer', sdp:pc.localDescription.sdp});
        _dbg('reanswer-sent',{});
      }catch(e){setCallStatus('处理重协商失败:'+e);}
    }else if(sig.type==='reanswer'){
      // 收重协商应答:无状态限制(可能在 connected),只要有活跃 pc + 合法 SDP
      _dbg('reanswer-recv',{hasPc:!!pc});
      if(pc&&sig.sdp&&String(sig.sdp).startsWith('v=')){try{await pc.setRemoteDescription({type:'answer',sdp:sig.sdp});_dbg('reanswer-applied',{});}catch(e){setCallStatus('reanswer失败:'+e);}}
    }else if(sig.type==='screenstop'){
      // 对方停止了屏幕共享 → 撤掉大屏(主路径;onended 是兜底)
      _removeScreenView();
    }else if(sig.type==='ice'){
      if(pc&&sig.candidate){try{await pc.addIceCandidate(sig.candidate);}catch(e){}}
    }else if(sig.type==='end'){
      setCallStatus('对方已挂断');endCall(true);
    }else if(sig.type==='busy'){
      setCallStatus('对方忙线中');endCall(true);
    }else if(sig.type==='reject'){
      setCallStatus('对方拒绝了来电');endCall(true);
    }else if(sig.type==='noanswer'){
      setCallStatus('对方未接听');endCall(true);
    }
  }catch(e){setCallStatus('信令处理异常:'+e);}
}

// ─── 来电提示(接听/拒绝)— 显式模态,不被联系人列表/空会话遮挡 ───────────
let _pendingOffer=null, _ringTimer=null;
function showIncomingCall(sig){
  _pendingOffer=sig;
  // 移除旧的来电模态
  document.querySelectorAll('.incomingCallModal').forEach(e=>e.remove());
  const callerName = sig.from || (cur?cur.display_name:'对方');
  const modal=document.createElement('div');modal.className='incomingCallModal';
  modal.style.cssText='position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.75);display:flex;align-items:center;justify-content:center;z-index:2000';
  modal.innerHTML=`<div style="background:var(--panel);padding:28px 32px;border-radius:16px;text-align:center;max-width:340px;border:2px solid var(--ok)">
    <div style="font-size:40px;margin-bottom:8px">📞</div>
    <div style="font-size:18px;font-weight:600;margin-bottom:4px">${esc(callerName)}</div>
    <div style="font-size:14px;color:var(--dim);margin-bottom:18px">${sig.video?'视频通话':'语音通话'} · 等待你接听</div>
    <div style="display:flex;gap:14px;justify-content:center">
      <button id="incAcc" style="background:var(--ok);border:none;color:#fff;padding:11px 26px;border-radius:10px;cursor:pointer;font-size:16px;font-weight:600">接听</button>
      <button id="incRej" style="background:var(--bad);border:none;color:#fff;padding:11px 26px;border-radius:10px;cursor:pointer;font-size:16px;font-weight:600">拒绝</button>
    </div></div>`;
  document.body.appendChild(modal);
  modal.querySelector('#incAcc').onclick=()=>{stopCallRing();modal.remove();acceptCall(sig);};
  modal.querySelector('#incRej').onclick=()=>{stopCallRing();modal.remove();rejectCall();};
  // 30s 未接自动按"未接"处理(通知主叫)
  _ringTimer=setTimeout(()=>{stopCallRing();modal.remove();rejectCall(true);},30000);
  startCallRing();
  setCallStatus('来电:'+callerName+'('+(sig.video?'视频':'语音')+'),等待你接听');
}

async function acceptCall(sig){
  stopCallRing();
  if(_ringTimer){clearTimeout(_ringTimer);_ringTimer=null;}
  _pendingOffer=null;
  isCaller=false;callState='answering';callStartTs=Date.now();
  showCallPanel(true);setCallStatus('接听中…');
  try{
    const me = window._activeUser||'me';
    const callerName = sig.from || (cur?cur.display_name:'');
    _callId = sig.call || _callId;
    _callPeer = callerName || '';
    currentRoom = (sig.room && String(sig.room).startsWith('call-')) ? sig.room : _callRoom(me, callerName);
    wsJoin(currentRoom, myPeerId, true);
    if(!cur && callerName){ cur = {contact_id: 0, display_name: callerName}; }
    // 关键修复 NotReadableError:先尝试 getUserMedia;若视频源不可用,降级为仅音频,不让整个接听失败
    localStream=await getMediaSafe(sig.video);
    document.getElementById('localVideo').srcObject=localStream;
    setupPeer();
    await pc.setRemoteDescription({type:'offer',sdp:sig.sdp});
    applyLocalTracks();   // setRemoteDescription 之后挂本地轨并把方向提升为 sendrecv
    const ans=await pc.createAnswer();
    await pc.setLocalDescription(ans);
    await waitIce();
    sendSig({type:'answer', sdp:pc.localDescription.sdp});
    setCallStatus('已接听,建立连接中…');
  }catch(e){setCallStatus('接听失败:'+e);callState='idle'; _callId=''; _callPeer=''; _rejoinCallInbox();}
}

function rejectCall(timeout){
  stopCallRing();
  if(_ringTimer){clearTimeout(_ringTimer);_ringTimer=null;}
  const offer=_pendingOffer;
  _pendingOffer=null;
  // 拒接回执须发到通话群(主叫在那里等);当前连接可能仍停在 inbox
  try{
    const me=window._activeUser||'me';
    const caller=(offer&&offer.from)||'';
    const room=(offer&&offer.room)||(caller?_callRoom(me, caller):(currentRoom||null));
    if(room) sendSig({type: timeout?'noanswer':'reject', from:_callMeName(), call:(offer&&offer.call)||_callId}, room);
  }catch(e){}
  _callId=''; _callPeer='';
  setCallStatus(timeout?'未接听':'已拒绝来电');
  _rejoinCallInbox();
}

// getUserMedia 安全降级:视频源不可用时退化为仅音频,而不是整个失败(NotReadableError)
async function getMediaSafe(video){
  if(video){
    try{ return await getMedia(true); }
    catch(e){
      setCallStatus('视频源不可用,已切换为语音通话');
      try{ return await _getVoiceStream(); }catch(e2){ throw e2; }
    }
  }
  return await _getVoiceStream();
}

// 纯语音通话:采集 {audio, video} 但把视频轨 disable 且不发送。
// 为什么带视频轨:只请求 audio 时,安卓 Chrome 走普通媒体录音路径,系统级 AEC 不生效
// (这就是"视频通话防啸好、纯语音啸叫严重"的根因)。带一条视频轨会强制浏览器进入
// 通信音频模式(AUDIO_MODE_IN_COMMUNICATION),系统 AEC/降噪才启用。视频轨仅借用采集,
// 不 addTrack 发给对方(见 applyLocalTracks 的 voiceOnly 分支)。
async function _getVoiceStream(){
  try{
    const s = await navigator.mediaDevices.getUserMedia({
      audio: _audioConstraints(),
      video: {width:{ideal:160},frameRate:{ideal:5},facingMode:{ideal:'user'}},  // 极小分辨率,只借通信模式
    });
    // 视频轨标记为"借用的语音触发轨",不发送、不预览
    s.getVideoTracks().forEach(t=>{ t.enabled=false; t._voiceTrigger=true; });
    return s;
  }catch(e){
    // 某些设备拿不到视频(无摄像头),退回纯音频(AEC 弱但能用)
    return await navigator.mediaDevices.getUserMedia({audio: _audioConstraints()});
  }
}

// 抽出音频约束,供 getMedia / _getVoiceStream 复用
function _audioConstraints(){
  return {
    echoCancellation: {ideal: true},
    echoCancellationType: {ideal: 'system'},
    noiseSuppression: {ideal: true},
    autoGainControl: {ideal: true},
    channelCount: {ideal: 1},
    googEchoCancellation: {ideal: true},
    googAutoGainControl: {ideal: true},
    googNoiseSuppression: {ideal: true},
    googHighpassFilter: {ideal: true},
    googTypingNoiseDetection: {ideal: true},
  };
}

function toggleMic(){
  if(!localStream)return;
  const t=localStream.getAudioTracks()[0];if(!t)return;
  t.enabled=!t.enabled;
  document.getElementById('micBtn').textContent=t.enabled?'🎤 静音':'🎤 已静音';
}
function toggleCam(){
  if(!localStream)return;
  const t=localStream.getVideoTracks()[0];if(!t)return;
  t.enabled=!t.enabled;
  document.getElementById('camBtn').textContent=t.enabled?'📷 关视频':'📷 已关';
}
async function shareScreen(){
  if(!pc){alert('先建立通话');return;}
  try{
    if(screenTrack){ // 停止共享
      // 显式通知对方撤掉大屏(无论新增 m-line 还是复用 transceiver,统一靠信令,接收端不猜)
      try{ sendSig({type:'screenstop'}); }catch(e){}
      const sender=pc.getSenders().find(s=>s.track===screenTrack);
      if(sender){
        // 复用场景:replaceTrack(null) 清空而非 removeTrack(避免动 m-line 结构);
        // 新增场景(摄像头开着时的第二条视频轨):removeTrack 移除整条。
        const tc=pc.getTransceivers().find(t=>t.sender===sender);
        if(tc && tc.receiver.track && tc.receiver.track.kind==='video' && !document.getElementById('localVideo').srcObject){
          try{ await sender.replaceTrack(null); tc.direction='recvonly'; }catch(e){ try{pc.removeTrack(sender);}catch(e2){} }
        } else {
          try{ pc.removeTrack(sender); }catch(e){}
        }
      }
      screenTrack.stop();screenTrack=null;
      document.getElementById('screenBtn').textContent='🖥️ 共享屏幕';
      return;
    }
    // getDisplayMedia 在某些环境(老浏览器/非安全上下文/部分安卓 WebView)不可用 —— 明确提示而不是报 TypeError
    if(!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia!=='function'){
      setCallStatus('此浏览器不支持屏幕共享(需较新 Chrome + 安全上下文)');
      return;
    }
    const disp=await navigator.mediaDevices.getDisplayMedia({video:{frameRate:{ideal:10},displaySurface:'monitor'},audio:false});
    screenTrack=disp.getVideoTracks()[0];
    screenTrack.contentHint='detail';
    // ── 复用空闲 video transceiver,避免新增 m-line 改变顺序 ──────────────
    // 纯语音/摄像头关的通话,video m-line 已被一个 sender.track=null 的 recvonly transceiver 占位。
    // 若直接 addTrack 屏幕轨会新建 m-line、重排顺序 → InvalidAccessError "order of m-lines doesn't match"。
    // 改为:找那个空闲 video transceiver,replaceTrack 塞屏幕轨 + direction 提为 sendrecv,m-line 数与顺序不变。
    const idleVideoTc = pc.getTransceivers().find(tc=>tc.receiver.track && tc.receiver.track.kind==='video' && !tc.sender.track);
    if(idleVideoTc){
      await idleVideoTc.sender.replaceTrack(screenTrack);
      idleVideoTc.direction='sendrecv';
      _dbg('share-reuseTc',{dir:idleVideoTc.direction});
    }else{
      // 摄像头正开着(已有活跃 video sender) → 屏幕是第二条视频轨,只能新建 m-line
      pc.addTrack(screenTrack,disp);
      _dbg('share-addTrack',{senders:pc.getSenders().length, pcState:pc.connectionState});
    }
    screenTrack.onended=()=>{document.getElementById('screenBtn').textContent='🖥️ 共享屏幕';screenTrack=null;};
    document.getElementById('screenBtn').textContent='🖥️ 停止共享';
  }catch(e){setCallStatus('屏幕共享失败:'+e);}
}

function _rejoinCallInbox(){
  // 私信信令:一条 WS 同时只能在一个群。进通话群会离开 inbox;
  // 挂断/拒接后必须回到 inbox-<自己显示名>,否则再也收不到来电。
  try{
    currentRoom=null;
    if(wsSig&&wsReady){
      myPeerId=(typeof _gvStablePeerId==='function')?_gvStablePeerId():myPeerId;
      wsJoin(_inboxRoom(window._activeUser||'me'), myPeerId, false);
    }
  }catch(e){}
}
async function endCall(remote){
  stopCallRing();
  if(_ringTimer){clearTimeout(_ringTimer);_ringTimer=null;}
  _pendingOffer=null;
  document.querySelectorAll('.incomingCallModal').forEach(e=>e.remove());
  if(!remote)sendSig({type:'end'});
  if(screenTrack){screenTrack.stop();screenTrack=null;}
  _removeScreenView();  // 挂断时清掉大屏(无论是自己在看还是对方在看)
  if(pc){try{pc.close();}catch(e){}pc=null;}
  if(localStream){localStream.getTracks().forEach(t=>t.stop());localStream=null;}
  document.getElementById('localVideo').srcObject=null;
  document.getElementById('remoteVideo').srcObject=null;
  callState='idle'; _callId=''; _callPeer='';
  _rejoinCallInbox();
  setTimeout(()=>showCallPanel(false),1500);
}

function renderInviteQr(text){
  const cv=document.getElementById('inviteQr');
  const msg=document.getElementById('inviteQrMsg');
  try{
    const qr=qrcode(0,'M');  // 0=自动版本号,M=纠错级
    qr.addData(text);
    qr.make();
    const n=qr.getModuleCount();
    const qz=2;  // quiet zone(格)
    const cell=240/(n+2*qz);
    const ctx=cv.getContext('2d');
    ctx.fillStyle='#ffffff';ctx.fillRect(0,0,240,240);
    ctx.fillStyle='#12395b';
    for(let r=0;r<n;r++){
      for(let c=0;c<n;c++){
        if(qr.isDark(r,c)){
          ctx.fillRect(Math.round((c+qz)*cell),Math.round((r+qz)*cell),Math.ceil(cell),Math.ceil(cell));
        }
      }
    }
    cv.style.display='block';msg.style.display='none';
  }catch(e){
    // 兜底:文本过长/编码失败 -> 隐藏 canvas,只留文本链接
    cv.style.display='none';msg.style.display='block';
  }
}
async function copyInvite(){
  const t=document.getElementById('inviteLink');
  const text=t.value;
  let ok=false;
  try{
    if(navigator.clipboard&&navigator.clipboard.writeText){
      await navigator.clipboard.writeText(text);ok=true;
    }
  }catch(e){ok=false;}
  if(!ok){
    // 兜底:已弃用的 execCommand(http 上下文/权限拒绝时)
    try{t.select();ok=document.execCommand('copy');}catch(e){ok=false;}
  }
  const btn=document.querySelector('#inviteModal button[onclick="copyInvite()"]');
  if(btn&&ok){const o=btn.textContent;btn.textContent='已复制';setTimeout(()=>{btn.textContent=o;},1500);}
}
async function trustFlow(){
  if(!cur){alert('先选中一个联系人');return;}
  const r=await api('/dm/api/trust_establish',{method:'POST',body:JSON.stringify({contact:String(cur.contact_id)})});
  alert(r.ok?('已与 '+cur.display_name+' 建立文件签名信任根,可互发签名文件。'):('失败:'+(r.error||r.diagnosable||'')));
}
function closeInvite(){document.getElementById('inviteModal').style.display='none';}
// 来电监听经 WS(方案 A):页面加载即连 WS 并加入"自己身份的等待群",
// 来电 offer 经服务器实时推送触发 handleSignal,不轮询、无残留状态。
// 注意:startSignal 已在 ws.onmessage 里统一调 handleSignal,这里只需确保 WS 常连 + 加入等待群。
function startWsListener(){
  ensureWs(()=>{
    // 加入"我的收件群"(以我的身份命名),主叫方向这里发 offer。收件群不是通话群,不写 currentRoom。
    wsJoin(_inboxRoom(window._activeUser||'me'), myPeerId, false);
  });
}
document.getElementById('in').addEventListener('keydown',e=>{
  if(_atNavKey(e)) return;
  if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();hideAtSuggest();sendMsg();}
});
document.getElementById('in').addEventListener('input',()=>{persistDraft();updateAtSuggest();});
document.getElementById('in').addEventListener('blur',()=>{persistDraft();setTimeout(hideAtSuggest,180);});
let _atItems=[]; let _atIdx=-1;
function hideAtSuggest(){ const b=document.getElementById('atSuggest'); if(b){b.style.display='none';b.innerHTML='';} _atItems=[]; _atIdx=-1; }
function _atCandidateList(){
  const out=[]; const seen={};
  const push=(item)=>{
    const t=String(item.insert||'').trim(); if(!t||seen[t.toLowerCase()]) return;
    seen[t.toLowerCase()]=1; out.push(item);
  };
  // 群聊：@all / @成员显示名 / @user_id
  if(cur&&cur.kind==='group'){
    push({insert:'all', label:'all', slot:'', kind:'all', can_dispatch:false, is_closer:false, wake_events:false});
    push({insert:'所有人', label:'所有人', slot:'', kind:'all', can_dispatch:false, is_closer:false, wake_events:false});
    Object.values((gState&&gState.members)||{}).forEach(m=>{
      const uid=String(m.user_id||'').trim();
      const dn=String(m.display_name||'').trim();
      const isMe=gState.id&&uid===gState.id.user_id;
      if(dn) push({insert:dn, label:dn+(isMe?' ·我':''), slot:'member', kind:'member', user_id:uid, can_dispatch:false, is_closer:false, wake_events:false});
      if(uid&&uid!==dn) push({insert:uid, label:uid+(dn?(' ·'+dn):''), slot:'member', kind:'member', user_id:uid, can_dispatch:false, is_closer:false, wake_events:false});
    });
  }
  (_collabCache.seats||[]).forEach(s=>{
    const wake=s.wake||{};
    const labels=[s.seat_id,s.display_name,s.slot].concat(s.aliases||[]);
    labels.forEach(lab=>{
      const t=String(lab||'').trim(); if(!t) return;
      push({
        insert:t, label:t, slot:s.slot||'', kind:s.kind||'agent',
        can_dispatch:!!s.can_receive_dispatch,
        is_closer:!!s.is_room_closer || String(s.slot||'')==='lead',
        wake_events:!!wake.events,
      });
    });
  });
  (_collabCache.pack_slot_aliases||[]).forEach(ps=>{
    (ps.aliases||[]).forEach(lab=>{
      const t=String(lab||'').trim(); if(!t) return;
      push({
        insert:t, label:t, slot:ps.slot||'', kind:'slot',
        can_dispatch:!!ps.can_receive_dispatch,
        is_closer:String(ps.slot||'')==='lead',
        wake_events:false,
      });
    });
  });
  // @all / 成员靠前，再可派专家
  out.sort((a,b)=>{
    const rank=k=>({all:0,member:1,agent:2,human:2,slot:3}[k]??4);
    return rank(a.kind)-rank(b.kind) || (b.can_dispatch?1:0)-(a.can_dispatch?1:0) || String(a.slot).localeCompare(String(b.slot));
  });
  return out;
}
async function updateAtSuggest(){
  const inp=document.getElementById('in'); const box=document.getElementById('atSuggest');
  if(!inp||!box||!cur){ hideAtSuggest(); return; }
  const v=inp.value; const pos=inp.selectionStart||v.length;
  const left=v.slice(0,pos); const m=left.match(/@([\w\u4e00-\u9fff\-]*)$/);
  if(!m){ hideAtSuggest(); return; }
  if(!_collabCache||(!_collabCache.seats&&!_collabCache.pack_slot_aliases)){
    try{ await loadCollabSettings(); }catch(e){}
  }
  const q=(m[1]||'').toLowerCase();
  const items=_atCandidateList().filter(it=>!q||it.insert.toLowerCase().includes(q)||(it.slot||'').toLowerCase().includes(q)).slice(0,8);
  if(!items.length){ hideAtSuggest(); return; }
  _atItems=items; _atIdx=0;
  const hint=esc(_collabCache.at_dispatch_hint||'可派=worker/advisor/reviewer；领队/closer 在 lead_only 下可派活');
  box.innerHTML='<div class="at-hint">'+hint+'</div>'+items.map((it,i)=>{
    let tags='';
    if(it.kind==='all') tags+='<span class="at-tag closer">全体</span>';
    if(it.kind==='member') tags+='<span class="at-tag">成员</span>';
    if(it.can_dispatch) tags+='<span class="at-tag dispatch">可派</span>';
    if(it.is_closer) tags+='<span class="at-tag closer">收口</span>';
    if(it.wake_events) tags+='<span class="at-tag wake">events</span>';
    return '<button type="button" class="'+(i===0?'on':'')+'" data-i="'+i+'">@'+esc(it.label)
      +(it.slot&&it.slot!=='member'?('<span class="at-slot">'+esc(it.slot)+'</span>'):'')+tags+'</button>';
  }).join('');
  box.style.display='block';
  Array.from(box.querySelectorAll('button')).forEach(btn=>{
    btn.onmousedown=ev=>{ev.preventDefault(); pickAtSuggest(parseInt(btn.dataset.i,10)||0);};
  });
}
function pickAtSuggest(i){
  const inp=document.getElementById('in'); if(!inp||!_atItems[i]) return;
  const it=_atItems[i]; const v=inp.value; const pos=inp.selectionStart||v.length;
  const left=v.slice(0,pos); const right=v.slice(pos);
  const m=left.match(/@([\w\u4e00-\u9fff\-]*)$/);
  if(!m){ hideAtSuggest(); return; }
  const nl=left.slice(0, m.index)+'@'+it.insert+' ';
  inp.value=nl+right; const np=nl.length; inp.setSelectionRange(np,np);
  hideAtSuggest(); persistDraft(); inp.focus();
}
function _atNavKey(e){
  const box=document.getElementById('atSuggest');
  if(!box||box.style.display==='none'||!_atItems.length) return false;
  if(e.key==='ArrowDown'){ e.preventDefault(); _atIdx=(_atIdx+1)%_atItems.length; _paintAtIdx(); return true; }
  if(e.key==='ArrowUp'){ e.preventDefault(); _atIdx=(_atIdx-1+_atItems.length)%_atItems.length; _paintAtIdx(); return true; }
  if(e.key==='Enter'||e.key==='Tab'){ e.preventDefault(); pickAtSuggest(_atIdx>=0?_atIdx:0); return true; }
  if(e.key==='Escape'){ hideAtSuggest(); return true; }
  return false;
}
function _paintAtIdx(){
  const box=document.getElementById('atSuggest'); if(!box) return;
  Array.from(box.querySelectorAll('button')).forEach((btn,i)=>{ btn.classList.toggle('on', i===_atIdx); });
}
window.addEventListener('beforeunload',()=>{
  try{persistDraft();}catch(e){}
  try{ if(gvState && gvState.active) leaveGroupVoice(); }catch(e){}
});
(function(){
  const el=document.getElementById('groupMaxHint');
  if(el && typeof GROUP_MAX_MEMBERS==='number') el.textContent=String(GROUP_MAX_MEMBERS);
})();
try{ restoreTtlPref(); }catch(e){}
// 消息内链接:http(s)→系统浏览器; mixin://g/…→填入加群弹窗
const _msgsEl=document.getElementById('msgs');
if(_msgsEl) _msgsEl.addEventListener('click', onMsgLinkClick);
// 撤回按钮时效:每 15s 刷一次可见态
setInterval(()=>{
  document.querySelectorAll('#msgs .m[data-id]').forEach(el=>{
    _attachMsgActions(el,{dir:el.dataset.dir||(el.classList.contains('me')?'me':'them'),id:el.dataset.id,text:el.dataset.text||'',ts:el.dataset.ts,kind:'text'});
  });
},15000);
// ── 启动密码门(批次A2)────────────────────────────────────────────
// 页面加载先查 db_lock_status:
//   needs_unlock(设了口令但本进程没内存密钥)→ 全屏口令门,验过才进对话页。
//   first_run(库文件不存在 + 未设口令)→ 首启设口令页(可跳过,跳过=明文落盘)。
// 门挡在前面:不解锁就不跑 refresh()/startWsListener(),联系人/消息根本不加载体。
async function bootGate(){
  const r=await api('/dm/api/db_lock_status',{method:'POST',body:'{}'});
  const o=(r.ok&&r.output)||{};
  window._dbGateState=o;
  if(o.needs_unlock){
    document.getElementById('gateTotp').style.display=o.totp_enabled?'block':'none';
    document.getElementById('lockGate').style.display='flex';
    try{ translateTree(document.getElementById('lockGate')); }catch(e){}
    setTimeout(()=>document.getElementById('gatePwd').focus(),50);
    return false;
  }
  if(o.first_run&&!o.has_password){
    document.getElementById('firstRunGate').style.display='flex';
    try{ translateTree(document.getElementById('firstRunGate')); }catch(e){}
    setTimeout(()=>document.getElementById('frPwd').focus(),50);
    return false;
  }
  return true;
}
async function gateUnlock(){
  const pwd=document.getElementById('gatePwd').value;
  const totp=document.getElementById('gateTotp').value.trim();
  const m=document.getElementById('gateMsg');
  const r=await api('/dm/api/db_unlock',{method:'POST',body:JSON.stringify({password:pwd,totp_code:totp})});
  if(r.ok){document.getElementById('lockGate').style.display='none';enterApp();}
  else{m.textContent='✗ '+(r.error||'解锁失败')+(r.diagnosable?(' — '+r.diagnosable):'');}
}
async function gateForgot(){
  if(!confirm('新建用户ID将放弃当前加密的聊天记录(无法查看),并以全新身份重新开始。\n\n确定继续?'))return;
  if(!confirm('再次确认:原聊天记录将无法恢复。仍要新建用户ID?'))return;
  const r=await api('/dm/api/new_user_id',{method:'POST',body:'{}'});
  const m=document.getElementById('gateMsg');
  if(r.ok){document.getElementById('lockGate').style.display='none';enterApp();}
  else{m.textContent='失败:'+(r.error||'')+(r.diagnosable||'');}
}
async function frSetPassword(){
  const p1=document.getElementById('frPwd').value,p2=document.getElementById('frPwd2').value;
  const m=document.getElementById('frMsg');
  if(p1.length<4){m.textContent='口令至少 4 位';return;}
  if(p1!==p2){m.textContent='两次输入不一致,请重输';return;}
  const r=await api('/dm/api/db_set_password',{method:'POST',body:JSON.stringify({password:p1})});
  if(r.ok){document.getElementById('firstRunGate').style.display='none';enterApp();}
  else{m.textContent='失败:'+(r.error||'')+(r.diagnosable||'');}
}
function frSkip(){
  if(!confirm('跳过设口令 = 聊天记录以明文存盘(任何能读到本机文件的人都能看)。\n\n确定跳过?'))return;
  window._dbGateState={has_password:false};
  document.getElementById('firstRunGate').style.display='none';enterApp();
}
function _maybePlainDbBanner(){
  // A6: 聊天记录库未加密(明文 SQLite)时常驻可见提示（可点“知道了”临时关闭当次显示）
  const o=window._dbGateState||{};
  if(o.has_password===true) return;
  if(document.getElementById('plainDbBanner')) return;
  const b=document.createElement('div');
  b.id='plainDbBanner';
  b.style.cssText='position:fixed;left:0;right:0;bottom:0;z-index:1800;background:#fff7ed;border-top:1px solid #fed7aa;color:#9a3412;font-size:12px;padding:6px 12px;text-align:center;line-height:1.5';
  b.textContent='⚠ 本机聊天记录库未加密（明文 SQLite 存盘）。能读本机文件/浏览器数据的程序可看私信、群聊房间钥与令牌；建议到「设置→数据库」设口令并开启整盘加密。';
  const x=document.createElement('button');
  x.textContent='知道了';
  x.style.cssText='margin-left:10px;font-size:11px;padding:2px 8px;border:1px solid #fdba74;background:#fff;color:#9a3412;border-radius:6px;cursor:pointer';
  x.onclick=()=>{ try{b.remove();}catch(e){} };
  b.appendChild(x);
  document.body.appendChild(b);
}
let _appEntered=false;
function enterApp(){
  if(_appEntered)return;_appEntered=true;
  try{ initSessionSingleton(); }catch(e){}
  try{ _maybePlainDbBanner(); }catch(e){}
  try{loadNotifySettings();}catch(e){}
  try{ translateTree(document.body); _i18nWatch(); }catch(e){}
  // 先起群身份(soft id 不依赖 subtle),再连信令,避免 peer 退化成共用档案名
  Promise.resolve()
    .then(()=>ensureGroupIdentity())
    .catch(e=>console.warn('ensureGroupIdentity',e))
    .finally(()=>{
      refresh();
      startWsListener();
      try{ translateTree(document.body); }catch(e){}
      try{ setTimeout(()=>{ applyCollabDeepLink(); }, 500); }catch(e){}
      try{ setTimeout(()=>{ maybeOfferCollabGuide(); }, 800); }catch(e){}
    });
  setInterval(()=>{
    if(!_sessionLeader) return; // 被挤掉的窗口停止后台刷新
    loadContacts(); // 私信未读:无论当前在私信还是群,都按 last_ts 增量计入并渲染角标
    if(cur&&cur.kind==='group'){renderSessionList();return;}
    if(cur)openChat(cur,true);
    pollA2H();
    try{ _syncGroupPool(); }catch(e){}
  },5000);
  // 群 WS 心跳：保活前台+所有后台常连，并刷新「已加入·后台」时间戳（对齐服务端 90s 宽限）
  setInterval(()=>{
    if(!_sessionLeader || gState.replaced) return;
    try{
      if(gState.ws && gState.ws.readyState===1){
        gState.ws.send(JSON.stringify({type:'ping'}));
        if(gState.room) markJoinedRoom(gState.room);
      }
      Object.keys(gPool).forEach(r=>{
        const C=gPool[r];
        if(C && C.ws && C.ws.readyState===1){
          C.ws.send(JSON.stringify({type:'ping'}));
          markJoinedRoom(r);
        }
      });
    }catch(e){}
  },25000);
}
// ── 2FA 设置(设置面板内)──────────────────────────────────────────
async function tfaStatusRefresh(){
  const r=await api('/dm/api/2fa_status',{method:'POST',body:'{}'});
  const en=r.ok&&r.output&&r.output.totp_enabled;
  document.getElementById('tfaState').textContent=en?'(已启用)':'(未启用)';
  document.getElementById('tfaOffRow').style.display=en?'none':'flex';
  document.getElementById('tfaOnRow').style.display=en?'flex':'none';
  if(en)document.getElementById('tfaQrWrap').style.display='none';
}
async function tfaSetup(){
  const m=document.getElementById('tfaMsg');
  const r=await api('/dm/api/2fa_setup',{method:'POST',body:'{}'});
  if(!r.ok){m.style.color='var(--bad)';m.textContent='失败:'+(r.error||'')+(r.diagnosable||'');return;}
  m.style.color='var(--dim)';m.textContent=r.diagnosable||'';
  document.getElementById('tfaSecret').textContent=r.output.secret;
  document.getElementById('tfaQrWrap').style.display='flex';
  renderTotpQr(r.output.otpauth_uri);
}
// 独立的 TOTP 二维码渲染(复用 qrcode lib,画布为 tfaQr;renderInviteQr 写死了 invite 画布不能复用)
function renderTotpQr(text){
  const cv=document.getElementById('tfaQr');
  try{
    const qr=qrcode(0,'M');qr.addData(text);qr.make();
    const n=qr.getModuleCount(),qz=2,cell=200/(n+2*qz),ctx=cv.getContext('2d');
    ctx.fillStyle='#ffffff';ctx.fillRect(0,0,200,200);ctx.fillStyle='#12395b';
    for(let r=0;r<n;r++)for(let c=0;c<n;c++)if(qr.isDark(r,c))ctx.fillRect(Math.round((c+qz)*cell),Math.round((r+qz)*cell),Math.ceil(cell),Math.ceil(cell));
  }catch(e){/* 二维码失败不阻断,手输密钥仍可用 */}
}
async function tfaEnable(){
  const code=document.getElementById('tfaCodeEnable').value.trim();
  const m=document.getElementById('tfaMsg');
  const r=await api('/dm/api/2fa_enable',{method:'POST',body:JSON.stringify({code})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?(r.diagnosable||'已启用'):('失败:'+(r.error||'')+(r.diagnosable||''));
  if(r.ok)tfaStatusRefresh();
}
async function tfaDisable(){
  const code=document.getElementById('tfaCodeDisable').value.trim();
  const m=document.getElementById('tfaMsg');
  const r=await api('/dm/api/2fa_disable',{method:'POST',body:JSON.stringify({code})});
  m.style.color=r.ok?'var(--ok)':'var(--bad)';
  m.textContent=r.ok?(r.diagnosable||'已关闭'):('失败:'+(r.error||'')+(r.diagnosable||''));
  if(r.ok)tfaStatusRefresh();
}
try{ translateTree(document.body); }catch(e){}
// 2026-12-19 隐私优先：群聊 E2E 与身份签名依赖 WebCrypto（仅安全上下文 localhost/HTTPS + Ed25519）。
// 非安全上下文(如局域网 HTTP)或浏览器缺 Ed25519 → fail-closed 停用，不降级到无签名/明文。
(async()=>{
  if(!_hasSubtle()){
    document.body.innerHTML='<div style="max-width:560px;margin:12vh auto;padding:28px;font:15px/1.7 system-ui,sans-serif">'
      +'<h2 style="margin:0 0 10px">需要安全上下文（HTTPS 或 localhost）</h2>'
      +'<p>当前页面通过非安全地址打开（例如局域网 HTTP），浏览器不会提供 WebCrypto 加密能力，密信的端到端加密与身份签名无法工作。</p>'
      +'<p>请改用：<b>桌面客户端</b>，或 <code>https://…</code> 反向代理 / <code>http://127.0.0.1</code>。已停止加载，未降级明文。</p></div>';
    return;
  }
  if(!(await _ed25519Supported())){
    document.body.innerHTML='<div style="max-width:560px;margin:12vh auto;padding:28px;font:15px/1.7 system-ui,sans-serif">'
      +'<h2 style="margin:0 0 10px">浏览器不支持 Ed25519 签名</h2>'
      +'<p>密信需要 WebCrypto 的 Ed25519 验证群成员身份；当前浏览器缺失该能力，已停止加载（不降级到无签名身份）。请升级浏览器或使用桌面客户端。</p></div>';
    return;
  }
  if(await bootGate()) enterApp();
})();

// ─── 媒体权限预热(Bug 2):把"系统授权弹窗"从"接听瞬间"提前到"来电之前" ───
// 浏览器策略:getUserMedia 必须由用户手势触发,页面加载即调会被静默拒绝并可能污染权限状态。
// 因此挂一个 once 的 pointerdown/keydown:首次交互后静默采一次流,只为了让系统记住授权,
// 立即 release 所有轨,不占用摄像头/麦克风。拒绝则静默放弃,不影响后续 acceptCall 正常再申请。
// 复用 getMediaSafe(false)(内部 _getVoiceStream 会尽量连视频权限一起申请,覆盖语音/视频两种来电)。
(function(){
  let _preheated=false;
  async function _preheatMedia(){
    if(_preheated)return;_preheated=true;
    try{
      const s=await getMediaSafe(false);
      if(s)s.getTracks().forEach(t=>t.stop());
    }catch(e){/* 用户拒绝/无设备:静默,接听时再正常申请 */}
  }
  const once={once:true};
  window.addEventListener('pointerdown',_preheatMedia,once);
  window.addEventListener('keydown',_preheatMedia,once);
})();
</script>
</body></html>
"""


_AUTH_RECOVER_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>密信 · 恢复会话</title>
<style>body{font:15px/1.5 Georgia,"Noto Serif SC",serif;background:#f4efe6;color:#0f1a24;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px;box-sizing:border-box}
main{max-width:420px;width:100%;padding:24px;border:1px solid #d5cbb8;border-radius:12px;background:#fbf8f1}
code{font-size:12px;word-break:break-all}input,button{font:inherit}input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #d5cbb8;border-radius:8px;margin:8px 0}
button{background:#2f6f4e;color:#fff;border:0;border-radius:8px;padding:10px 14px;cursor:pointer;width:100%}
.lang{display:flex;gap:6px;margin:0 0 12px;justify-content:flex-end}
.lang button{width:auto;padding:4px 10px;background:#e8e0d2;color:#0f1a24}
.lang button.on{background:#2f6f4e;color:#fff}</style></head>
<body><main id="m"><div class="lang"><button type="button" id="langZhBtn" onclick="setLang('zh')">中文</button><button type="button" id="langEnBtn" onclick="setLang('en')">EN</button></div><b id="brand">密信</b><p id="recoverMsg">正在恢复本机登录…</p></main>
<script>
__I18N_BOOTSTRAP__
var APP_BASE='__APP_BASE_VALUE__';
(function(){
  function paintWaiting(){
    document.title=t('密信 · 恢复会话');
    document.documentElement.lang=LANG==='en'?'en':'zh-CN';
    var b=document.getElementById('brand'); if(b) b.textContent=t('密信');
    var p=document.getElementById('recoverMsg'); if(p) p.textContent=t('正在恢复本机登录…');
    var zh=document.getElementById('langZhBtn'), en=document.getElementById('langEnBtn');
    if(zh) zh.classList.toggle('on', LANG==='zh');
    if(en) en.classList.toggle('on', LANG==='en');
  }
  function paintNeedToken(){
    var pack=(SECUREDM_I18N_BLOCKS&&SECUREDM_I18N_BLOCKS.auth_recover_help)||{};
    var help=(LANG==='en'?pack.en:pack.zh)||'';
    var m=document.getElementById('m');
    m.innerHTML='<div class="lang"><button type="button" id="langZhBtn" onclick="setLang(\\'zh\\')">中文</button><button type="button" id="langEnBtn" onclick="setLang(\\'en\\')">EN</button></div>'
      +'<b id="brand">'+t('密信')+'</b><p id="recoverHelp">'+help+'</p>'
      +'<input id="tok" placeholder="'+t('粘贴 token，例如 8x_…')+'" autocomplete="off" autocapitalize="off" spellcheck="false"/>'
      +'<button type="button" id="go">'+t('进入密信')+'</button>'
      +'<p style="font-size:12px;color:#6b5a45;margin-top:10px">Win：<code>https://signal.dreamproject.qzz.io/ui/win/?token=…</code><br>'+(LANG==='en'?'Pad':'平板')+'：<code>https://signal.dreamproject.qzz.io/ui/pad/?token=…</code></p>';
    document.title=t('密信 · 恢复会话');
    document.documentElement.lang=LANG==='en'?'en':'zh-CN';
    var zh=document.getElementById('langZhBtn'), en=document.getElementById('langEnBtn');
    if(zh) zh.classList.toggle('on', LANG==='zh');
    if(en) en.classList.toggle('on', LANG==='en');
    document.getElementById('go').onclick=function(){ go(document.getElementById('tok').value); };
    document.getElementById('tok').addEventListener('keydown',function(e){ if(e.key==='Enter') go(this.value); });
  }
  var _needToken=false;
  var _origSetLang=setLang;
  setLang=function(l){
    _origSetLang(l);
    if(_needToken) paintNeedToken(); else paintWaiting();
  };
  function go(t){
    t=(t||'').trim();
    if(!t) return false;
    try{localStorage.setItem('dm_token',t);}catch(e){}
    try{sessionStorage.setItem('dm_token',t);}catch(e){}
    var base=(typeof APP_BASE==='string'?APP_BASE:'')||'';
    location.replace((base||'')+'/?token='+encodeURIComponent(t));
    return true;
  }
  var t='';
  try{t=localStorage.getItem('dm_token')||sessionStorage.getItem('dm_token')||'';}catch(e){}
  if(t){
    // 自动重试只做一次：否则令牌被轮换/失效后会无限 302 回本页。
    var tried='';
    try{tried=sessionStorage.getItem('dm_recover_tried')||'';}catch(e){}
    if(tried==='1'){
      try{localStorage.removeItem('dm_token');sessionStorage.removeItem('dm_token');}catch(e){}
      try{sessionStorage.removeItem('dm_recover_tried');}catch(e){}
      t='';
    }else{
      try{sessionStorage.setItem('dm_recover_tried','1');}catch(e){}
    }
  }
  if(!t){
    try{
      var h=(location.hash||'').replace(/^#/,'');
      var hp=new URLSearchParams(h.indexOf('=')>=0?h:'');
      t=hp.get('token')||hp.get('t')||'';
    }catch(e){}
  }
  paintWaiting();
  if(t){ go(t); return; }
  _needToken=true;
  paintNeedToken();
})();
</script></body></html>
"""


def _render_auth_recover(app_base: str = "") -> str:
    base = (app_base or "").strip().rstrip("/")
    return (
        _AUTH_RECOVER_HTML
        .replace("__I18N_BOOTSTRAP__", _i18n.js_bootstrap())
        .replace("__APP_BASE_VALUE__", base)
    )


def _render_page(app_base: str = "") -> str:
    """把内联 QR 库作为独立 <script> 块注入到 TOKEN 定义之前。

    纯字符串内联,无任何外部 script/img/fetch,符合 SecureDM 离线约束。
    WS 地址:环境变量 WS_SIGNAL_PUBLIC_HOST(如 127.0.0.1:18810 或 100.x.x.x:18810);
    未设置则保留页面占位符,前端回退到原 VPS wss。
    app_base: 公网反代前缀(如 /ui/win),本地直连传空。
    """
    block = "<script>\n" + _QRCODE_LIB + "\n</script>\n<script>"
    page = _PAGE.replace("<script>", block, 1)
    # 注入中英词表 + t()/setLang/translateTree(须在业务脚本最前)
    page = page.replace(
        "const APP_BASE = '__APP_BASE_VALUE__';",
        _i18n.js_bootstrap() + "\nconst APP_BASE = '__APP_BASE_VALUE__';",
        1,
    )
    base = (app_base or "").strip().rstrip("/")
    page = page.replace("__APP_BASE_VALUE__", base)
    page = page.replace(
        "window.__SECUREDM_HOSTED__ = __HOSTED_VALUE__;",
        f"window.__SECUREDM_HOSTED__ = {'true' if SECUREDM_HOSTED else 'false'};",
        1,
    )
    if base:
        page = page.replace("url('/dm/assets/", f"url('{base}/dm/assets/")
        page = page.replace('url("/dm/assets/', f'url("{base}/dm/assets/')
    # 只替换 const 赋值行,禁止整页 replace 占位符(会污染 _absWsUrl 哨兵判断)
    # 跨地默认公网中继；本机-only 测试可设 CHATROOM_PUBLIC_HOST=127.0.0.1:18811
    _PUBLIC_WS = "wss://signal.dreamproject.qzz.io/ws"
    _PUBLIC_CHAT = "wss://signal.dreamproject.qzz.io/chat"
    ws_host = os.environ.get("WS_SIGNAL_PUBLIC_HOST", "").strip()
    if not ws_host:
        try:
            ws_host = str((load_network_cfg() or {}).get("ws_signal_public_host") or "").strip()
        except Exception:  # noqa: BLE001
            ws_host = ""
    if not ws_host:
        ws_host = _PUBLIC_WS
    chat_host = os.environ.get("CHATROOM_PUBLIC_HOST", "").strip()
    if not chat_host:
        try:
            chat_host = str((load_network_cfg() or {}).get("chatroom_public_host") or "").strip()
        except Exception:  # noqa: BLE001
            chat_host = ""
    if not chat_host:
        chat_host = _PUBLIC_CHAT
    page = page.replace(
        "const __WS_HOST__ = '__WS_HOST_VALUE__';",
        f"const __WS_HOST__ = {json.dumps(ws_host)};",
        1,
    )
    page = page.replace(
        "const __CHATROOM_HOST__ = '__CHATROOM_HOST_VALUE__';",
        f"const __CHATROOM_HOST__ = {json.dumps(chat_host)};",
        1,
    )
    # ICE/TURN:配置优先,空则保持原默认 STUN 行为(完全向后兼容)
    ice_servers = []
    try:
        ice_servers = (load_network_cfg() or {}).get("ice_servers") or []
    except Exception:  # noqa: BLE001
        ice_servers = []
    if not isinstance(ice_servers, list) or not ice_servers:
        # 默认自建 STUN（与信令同主机的 :3478），不再默认用第三方 Google STUN（会泄露通话方 IP）
        _ice_host = ""
        try:
            _ice_host = str(ws_host or "").split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip()
        except Exception:  # noqa: BLE001
            _ice_host = ""
        if _ice_host and _ice_host not in ("127.0.0.1", "localhost", "::1"):
            ice_servers = [{"urls": f"stun:{_ice_host}:3478"}]
        else:
            ice_servers = []
    page = page.replace("__ICE_SERVERS_VALUE__", json.dumps(ice_servers, ensure_ascii=False), 1)
    page = page.replace("__ALLOW_FILES_VALUE__", "true" if SECUREDM_ALLOW_FILES else "false")
    try:
        max_mem = int(os.environ.get("CHATROOM_MAX_MEMBERS", "30"))
    except Exception:  # noqa: BLE001
        max_mem = 30
    page = page.replace("__GROUP_MAX_MEMBERS_VALUE__", str(max_mem))
    return page


# ────────────────────────────────────────────────────────────────────── #
# HTTP 处理
# ────────────────────────────────────────────────────────────────────── #

class DMHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _locked_gate_active(self) -> bool:
        """密码门是否激活(设了口令但本进程尚未解锁)。单独成方法便于测试 hook。"""
        try:
            return bool(api_db_lock_status()["output"].get("needs_unlock"))
        except Exception:  # noqa: BLE001
            return False

    def _auth(self) -> bool:
        if not _ACCESS_TOKEN:
            return True
        if self.headers.get("X-L4-Token", "") == _ACCESS_TOKEN:
            return True
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        return (q.get("token") or [""])[0] == _ACCESS_TOKEN

    def _app_base(self) -> str:
        """公网反代前缀:优先 X-Forwarded-Prefix,否则环境变量。"""
        hdr = (self.headers.get("X-Forwarded-Prefix") or "").strip()
        env = (os.environ.get("SECUREDM_PUBLIC_BASE") or "").strip()
        base = hdr or env
        if not base:
            return ""
        if not base.startswith("/"):
            base = "/" + base
        return base.rstrip("/")

    def _json(self, o, code=200):
        b = json.dumps(o, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self._cors()
        self.end_headers()
        self.wfile.write(b)

    def _html(self, s):
        b = s.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        # 令牌可能来自 ?token=：禁止把带 query 的 URL 经 Referer 带给第三方
        self.send_header("Referrer-Policy", "no-referrer")
        # 设置页/协作表单常改：禁止 WebView 缓存旧 HTML
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.end_headers()
        self.wfile.write(b)

    def _asset(self, name):
        # 静态主题资源(国画背景等),公开可读(不含敏感数据),免密码门
        safe = os.path.basename(name)
        p = Path(__file__).resolve().parent / "assets" / safe
        if not p.is_file():
            return self._json({"ok": False, "error": "not found"}, 404)
        mime = ("image/png" if safe.endswith(".png") else
                "image/x-icon" if safe.endswith(".ico") else
                "font/ttf" if safe.endswith(".ttf") else
                "text/css" if safe.endswith(".css") else "application/octet-stream")
        data = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "max-age=3600")
        self.end_headers()
        self.wfile.write(data)

    def _cors(self):
        # 本机 agent / 扩展跨端口调用;服务仍应只绑 127.0.0.1。
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-L4-Token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def _wants_html(self) -> bool:
        accept = (self.headers.get("Accept") or "").lower()
        if "text/html" in accept:
            return True
        if "application/json" in accept and "text/html" not in accept:
            return False
        # 浏览器/WebView 导航常带 */* 或空 Accept
        return True

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path, q = u.path, urllib.parse.parse_qs(u.query)
        if path.startswith("/dm/assets/"):
            return self._asset(path[len("/dm/assets/"):])
        # Path A / seat-endpoints / Electron probe: health must stay token-exempt (R1/R2).
        # Auth gate below would otherwise 401 and make hub look "down" while UI is up.
        if path == "/dm/api/health":
            return self._json(api_health(minimal=not self._auth()))
        if path in ("/", "/dm"):
            base = self._app_base()
            if not self._auth():
                # 刷新会丢掉 ?token=,若回 JSON 会卡死在白屏错误;改回 HTML 用 localStorage 自救
                if self._wants_html():
                    return self._html(_render_auth_recover(app_base=base))
                return self._json({"ok": False, "error": "unauthorized"}, 401)
            return self._html(_render_page(app_base=base))
        if not self._auth():
            return self._json({"ok": False, "error": "unauthorized"}, 401)
        ok_rl, rl_body = _api_rate_limit_ok(self, method="GET", path=path)
        if not ok_rl:
            return self._json(rl_body, 429)
        # 设置开关本身始终可读(否则关了就打不开)
        if path in ("/dm/api/open_api_settings", "/dm/api/open-api-settings"):
            return self._json(api_open_api_settings_get())
        if path in ("/dm/api/notify_settings", "/dm/api/ringtone_settings"):
            return self._json(api_notify_settings_get())
        if path in ("/dm/api/network_settings", "/dm/api/network"):
            return self._json(api_network_settings_get())
        if path in ("/dm/api/prefs", "/dm/api/preferences"):
            return self._json(api_prefs_get())
        if path in ("/dm/api/collab", "/dm/api/collab_bus"):
            room = (q.get("room") or [""])[0]
            return self._json(api_collab_get(room))
        if path == "/dm/api/builtin_chime":
            tier = (q.get("tier") or ["dm"])[0]
            data = _builtin_chime_wav("mention" if tier == "mention" else "dm")
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/dm/api/ringtone_audio":
            cfg = load_notify_cfg()
            rp = cfg.get("ringtone_path") or ""
            p = Path(rp) if rp else None
            if not p or not p.is_file():
                return self._json(_err("no_ringtone", "未设置铃声或文件不存在"), 404)
            data = p.read_bytes()
            mime = {
                ".wav": "audio/wav", ".mp3": "audio/mpeg", ".ogg": "audio/ogg",
                ".m4a": "audio/mp4", ".aac": "audio/aac", ".webm": "audio/webm",
            }.get(p.suffix.lower(), "application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        # 发现层:关闭时明确返回 disabled(仍需 token)
        if path in ("/dm/open-api", "/dm/api/open-api"):
            if not open_api_enabled():
                return self._json(_err(
                    "open_api_disabled",
                    "开放 API 已关闭。在设置中打开开关后再供 agent 使用。",
                ), 403)
            return self._json(api_open_api_catalog())
        if path == "/dm/api/health":
            return self._json(api_health())
        if path == "/dm/api/voice_plan":
            return self._json(api_voice_plan((q.get("account") or [""])[0]))
        if path == "/dm/api/ignore_list":
            return self._json(api_ignore_list())
        # 密码门同样挡 GET:status/contacts/history 都是读消息数据的接口
        if self._locked_gate_active():
            return self._json({"ok": False, "error": "locked",
                               "diagnosable": "聊天记录已加密,请先在密码门解锁。"}, 423)
        if path == "/dm/api/status":
            return self._json(api_status())
        if path == "/dm/api/contacts":
            return self._json(api_contacts())
        if path == "/dm/api/history":
            return self._json(api_history((q.get("contact") or [""])[0], int((q.get("limit") or [60])[0])))
        if path == "/dm/api/verify_file":
            return self._json(api_verify_file(
                (q.get("contact") or [""])[0],
                (q.get("file_name") or [""])[0],
                (q.get("path") or [""])[0],
            ))
        if path == "/dm/api/a2h_status":
            return self._json(api_a2h_status())
        if path == "/dm/api/file_info":
            return self._json(api_file_info((q.get("path") or [""])[0]))
        if path == "/dm/api/call_poll":
            try:
                sid = int((q.get("since_id") or ["0"])[0])
            except ValueError:
                sid = 0
            return self._json(api_call_poll((q.get("contact") or [""])[0], sid))
        if path in ("/dm/api/events", "/dm/api/subscribe"):
            if not open_api_enabled():
                return self._json(_err(
                    "open_api_disabled",
                    "开放 API 已关闭。在设置中打开开关后再供 agent 使用。",
                ), 403)
            try:
                since = int((q.get("since_seq") or q.get("since") or ["0"])[0])
            except ValueError:
                since = 0
            try:
                timeout = float((q.get("timeout") or ["25"])[0])
            except ValueError:
                timeout = 25.0
            for_seat = (q.get("for_seat") or q.get("seat_id") or [""])[0]
            for_slot = (q.get("for_slot") or q.get("slot") or [""])[0]
            return self._json(api_events_poll(since, timeout, for_seat, for_slot))
        return self._json({"ok": False, "error": "unknown path"}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if not self._auth():
            return self._json({"ok": False, "error": "unauthorized"}, 401)
        ok_rl, rl_body = _api_rate_limit_ok(self, method="POST", path=path)
        if not ok_rl:
            return self._json(rl_body, 429)
        try:
            length = int(self.headers.get("Content-Length", 0))
            # JSON API 本就很小;额外挡住异常大 body(托管站磁盘/内存保护)。
            _post_cap = max(65536, min(SECUREDM_MAX_UPLOAD_BYTES, 2 * 1024 * 1024))
            if length > _post_cap:
                return self._json({
                    "ok": False,
                    "error": "payload_too_large",
                    "diagnosable": f"请求体超过 {_post_cap} 字节上限。",
                }, 413)
            req = json.loads(self.rfile.read(length).decode()) if length else {}
        except Exception:  # noqa: BLE001
            return self._json({"ok": False, "error": "invalid json"}, 400)
        if path in ("/dm/api/open_api_settings", "/dm/api/open-api-settings"):
            return self._json(api_open_api_settings_set(
                enabled=req["enabled"] if "enabled" in req else None,
                preferred_port=req.get("preferred_port"),
                chatroom_port=req.get("chatroom_port"),
            ))
        if path in ("/dm/api/notify_settings", "/dm/api/ringtone_settings", "/dm/api/set_ringtone"):
            return self._json(api_notify_settings_set(
                ringtone_path=req.get("ringtone_path", req.get("path")),
                dm=req["dm"] if "dm" in req else None,
                group=req["group"] if "group" in req else None,
                builtin=req["builtin"] if "builtin" in req else None,
                preview=req["preview"] if "preview" in req else None,
                mute_all=req["mute_all"] if "mute_all" in req else None,
            ))
        if path in ("/dm/api/network_settings", "/dm/api/network"):
            return self._json(api_network_settings_set(
                smp_server=req.get("smp_server"),
                xftp_server=req.get("xftp_server"),
                socks_proxy=req.get("socks_proxy"),
                chatroom_public_host=req.get("chatroom_public_host"),
                ws_signal_public_host=req.get("ws_signal_public_host"),
                reset=bool(req.get("reset", False)),
            ))
        if path in ("/dm/api/prefs", "/dm/api/preferences"):
            return self._json(api_prefs_set(
                auto_accept_contacts=req["auto_accept_contacts"] if "auto_accept_contacts" in req else None,
                auto_receive_files=req["auto_receive_files"] if "auto_receive_files" in req else None,
            ))
        if path in ("/dm/api/collab", "/dm/api/collab_bus"):
            return self._json(api_collab_set(req if isinstance(req, dict) else {}))
        # UI「联网搜」直接走这里（不受开放 API 总开关影响，但仍需 token）。
        if path in ("/dm/api/web_search", "/dm/api/search_web"):
            return self._json(_web_api("search", req))
        if path in ("/dm/api/web_answer", "/dm/api/answer_web"):
            return self._json(_web_api("answer", req))
        # UI「本地搜」与 agent RPC 共用（仍需 token；只查本机 AnyTXT 索引）。
        if path in ("/dm/api/local_search", "/dm/api/anytxt_search"):
            return self._json(_local_api("search", req))
        if path in ("/dm/api/local_status", "/dm/api/anytxt_status"):
            return self._json(_local_api("status", req))
        if path in ("/dm/api/local_roots", "/dm/api/anytxt_roots"):
            return self._json(_local_api("roots", req))
        if path in ("/dm/api/local_fragment", "/dm/api/anytxt_fragment"):
            return self._json(_local_api("fragment", req))
        if path in ("/dm/api/local_fragment_all", "/dm/api/anytxt_fragment_all"):
            return self._json(_local_api("fragment_all", req))
        if path in ("/dm/api/local_text", "/dm/api/anytxt_text"):
            return self._json(_local_api("text", req))
        if path in ("/dm/api/local_sync", "/dm/api/anytxt_sync"):
            return self._json(_local_api("sync", req))
        if path in ("/dm/rpc", "/dm/api/rpc"):
            return self._json(api_rpc(req if isinstance(req, dict) else {}))
        if path == "/dm/api/setup":
            # 缺省传 ""(不是 "prisiragent"):让 api_setup 的 "display_name or DM_IDENTITY" 生效,
            # 否则硬编码缺省值永远覆盖 DM_IDENTITY,bob 实例被错建成 prisiragent。
            return self._json(api_setup(req.get("display_name", "")))
        if path == "/dm/api/create_invite":
            return self._json(api_create_invite())
        if path == "/dm/api/create_invite_incognito":
            return self._json(api_create_invite_incognito())
        if path == "/dm/api/get_identity":
            return self._json(api_get_identity())
        if path == "/dm/api/set_identity":
            return self._json(api_set_identity(str(req.get("name", ""))))
        if path == "/dm/api/db_password_status":
            return self._json(api_db_password_status())
        if path == "/dm/api/about":
            return self._json(api_about())
        if path == "/dm/api/db_lock_status":
            return self._json(api_db_lock_status())
        if path == "/dm/api/db_set_password":
            return self._json(api_db_set_password(str(req.get("password", ""))))
        if path == "/dm/api/db_unlock":
            return self._json(api_db_unlock(str(req.get("password", "")), str(req.get("totp_code", ""))))
        if path == "/dm/api/db_change_password":
            return self._json(api_db_change_password(str(req.get("old_password", "")), str(req.get("new_password", ""))))
        if path == "/dm/api/new_user_id":
            return self._json(api_new_user_id())
        if path == "/dm/api/wipe_local_db":
            return self._json(api_wipe_local_db(
                str(req.get("confirm", "")),
                bool(req.get("purge", False)),
            ))
        if path == "/dm/api/ignore_list":
            return self._json(api_ignore_list())
        if path == "/dm/api/ignore_contact":
            return self._json(api_ignore_contact(
                str(req.get("contact", "")),
                bool(req.get("delete", True)),
            ))
        if path == "/dm/api/unignore":
            return self._json(api_unignore(str(req.get("name", ""))))
        if path == "/dm/api/2fa_status":
            return self._json(api_2fa_status())
        if path == "/dm/api/2fa_setup":
            return self._json(api_2fa_setup())
        if path == "/dm/api/2fa_enable":
            return self._json(api_2fa_enable(str(req.get("code", ""))))
        if path == "/dm/api/2fa_disable":
            return self._json(api_2fa_disable(str(req.get("code", ""))))
        if path == "/dm/api/voice_plan":
            return self._json(api_voice_plan(str(req.get("account", ""))))
        if path == "/dm/api/voice_redeem":
            return self._json(api_voice_redeem(str(req.get("account", "")), str(req.get("code", ""))))
        if path == "/dm/api/open_external":
            return self._json(api_open_external(str(req.get("url", ""))))
        # ── 启动密码门:设了口令但本进程尚未解锁时,只放行解锁/状态/逃生类 API ──
        # 白名单外的 API 一律拒绝,防止未解锁就读取联系人/消息。
        if self._locked_gate_active():
            return self._json({"ok": False, "error": "locked",
                               "diagnosable": "聊天记录已加密,请先在密码门解锁。"}, 423)
        if path == "/dm/api/create_address":
            return self._json(api_create_address())
        if path == "/dm/api/accept_invite":
            return self._json(api_accept_invite(req.get("link", "")))
        if path == "/dm/api/delete_contact":
            return self._json(api_delete_contact(str(req.get("contact", ""))))
        if path == "/dm/api/delete_message":
            return self._json(api_delete_message(
                str(req.get("contact", "")),
                int(req.get("item_id", 0) or 0),
                bool(req.get("edit_resend", True)),
            ))
        if path == "/dm/api/send":
            return self._json(api_send(
                str(req.get("contact", "")),
                req.get("text", ""),
                int(req.get("ttl", 0) or 0),
                int(req.get("reply_to", 0) or 0),
            ))
        if path == "/dm/api/receive_file":
            return self._json(api_receive_file(int(req.get("file_id", 0))))
        if path == "/dm/api/get_download_dir":
            return self._json(api_get_download_dir())
        if path == "/dm/api/set_download_dir":
            return self._json(api_set_download_dir(str(req.get("path", ""))))
        if path == "/dm/api/send_file_signed":
            return self._json(api_send_file_signed(str(req.get("contact", "")), req.get("path", "")))
        if path == "/dm/api/send_file":
            return self._json(api_send_file(str(req.get("contact", "")), req.get("path", ""), bool(req.get("signed", False))))
        if path == "/dm/api/file_info":
            return self._json(api_file_info(req.get("path", "")))
        if path == "/dm/api/a2h_status":
            return self._json(api_a2h_status())
        if path == "/dm/api/a2h_set_approver":
            return self._json(api_a2h_set_approver(str(req.get("contact", ""))))
        if path == "/dm/api/trust_establish":
            return self._json(api_trust_establish(str(req.get("contact", ""))))
        if path == "/dm/api/trust_import":
            return self._json(api_trust_import(str(req.get("contact", "")), req.get("key", "")))
        if path == "/dm/api/call_signal":
            return self._json(api_call_signal(str(req.get("contact", "")), req.get("signal", {})))
        return self._json({"ok": False, "error": "unknown path"}, 404)


def run(host: str = DM_HOST, port: int = DM_PORT) -> None:
    if str(host).strip() not in ("127.0.0.1", "localhost", "::1"):
        print("警告: 非回环监听(%s)。浏览器只在 HTTPS/localhost 视为安全上下文；"
              "经 HTTP 访问时页面会 fail-closed 停止加载。请置于 HTTPS 反代之后。" % host)
    srv = ThreadingHTTPServer((host, port), DMHandler)
    if _ACCESS_TOKEN:
        print(f"SecureDM 就绪: http://{host}:{port}/?token={_ACCESS_TOKEN}")
    else:
        print(f"SecureDM 就绪: http://{host}:{port}  (token 禁用)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    # 端口优先级:argv[1] > PORT env > 设置里保存的 preferred_port > DM_PORT
    #   python securedm_web.py <port> [identity] [db_prefix]
    _cfg_port = load_open_api_cfg().get("preferred_port")
    _port_env = os.environ.get("PORT")
    if len(sys.argv) > 1 and str(sys.argv[1]).strip().isdigit():
        p = int(sys.argv[1])
    elif _port_env and str(_port_env).strip().isdigit():
        p = int(_port_env)
    elif _cfg_port:
        p = int(_cfg_port)
    else:
        p = int(DM_PORT)
    DM_PORT = p
    if len(sys.argv) > 2 and sys.argv[2]:
        DM_IDENTITY = sys.argv[2]
    if len(sys.argv) > 3 and sys.argv[3]:
        DM_DB_PREFIX = sys.argv[3]
    run(port=p)
