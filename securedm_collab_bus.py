"""SecureDM 机密协作总线 — Seat / Mention / Pack（P0+P1）

与 securedm_web 解耦：本模块只管席位注册、@ 解析、编排卡加载与提及事件载荷。
投递仍走 /dm/rpc；质量来自 Pack 规则，不来自「能 @」本身。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

_MODULE_DIR = Path(__file__).resolve().parent
_PACKS_DIR = _MODULE_DIR / "packs"
_DEFAULT_PACK_ID = "three-host-v0"
def _state_path(env_name: str, *default_parts: str) -> Path:
    """状态文件/目录路径:优先环境变量,回退用户目录默认位置。

    同一台机器跑多个实例时,不设变量就会共写 ~/.local/share/aureon 下的同一份
    席位/房间策略/任务;给每个实例设自己的变量即可完全隔离。
    """
    _v = (os.environ.get(env_name) or "").strip()
    if _v:
        return Path(_v).expanduser()
    return Path.home() / ".local" / "share" / "aureon" / Path(*default_parts)


_SEATS_PATH = _state_path("SECUREDM_SEATS_FILE", "securedm_seats.json")
_SEAT_SECRETS_PATH = _state_path("SECUREDM_SEAT_SECRETS_FILE", "securedm_seat_secrets.json")
_ROOM_POLICY_PATH = _state_path("SECUREDM_ROOM_POLICY_FILE", "securedm_room_policy.json")
_TASKS_PATH = _state_path("SECUREDM_TASKS_FILE", "securedm_tasks.json")
_PACK_EXPORTS_DIR = _state_path("SECUREDM_PACK_EXPORTS_DIR", "pack_exports")

_TASK_STATUSES = (
    "open",
    "in_progress",
    "awaiting_human",  # 领队工具环：等人拍板（两次交互的第二次）
    "awaiting_review",
    "accepted",
    "blocked",
    "cancelled",
)
_BRIEF_LABELS: dict[str, tuple[str, ...]] = {
    "goal": ("goal", "目标", "目的"),
    "scope": ("scope", "范围", "边界"),
    "acceptance": ("acceptance", "验收", "验收标准"),
    "forbidden": ("forbidden", "禁止", "不做", "禁区"),
}

# @handle：字母数字下划线连字符，或常见中文别名（无空格）
_MENTION_RE = re.compile(r"(?<![\w])@([\w\u4e00-\u9fff\-]{1,32})")

_LOCK = threading.RLock()


def _ok(output: Any = None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": True, "output": output if output is not None else {}}
    out.update(extra)
    return out


def _err(error: str, diagnosable: str = "", **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "error": error, "diagnosable": diagnosable or error}
    out.update(extra)
    return out


def packs_dir() -> Path:
    return _PACKS_DIR


def default_pack_id() -> str:
    return _DEFAULT_PACK_ID


# ── Seats ─────────────────────────────────────────────────────────────


def _seats_defaults() -> dict[str, Any]:
    return {
        "version": 1,
        "active_pack_id": _DEFAULT_PACK_ID,
        "seats": {},
        "updated_at": 0.0,
    }


def load_seats_cfg() -> dict[str, Any]:
    cfg = _seats_defaults()
    try:
        if _SEATS_PATH.is_file():
            raw = json.loads(_SEATS_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if isinstance(raw.get("seats"), dict):
                    cfg["seats"] = {str(k): dict(v) for k, v in raw["seats"].items() if isinstance(v, dict)}
                if raw.get("active_pack_id"):
                    cfg["active_pack_id"] = str(raw["active_pack_id"])
                cfg["updated_at"] = float(raw.get("updated_at") or 0)
    except Exception:  # noqa: BLE001
        pass
    # 旧默认卡兹克 → 三宿主（若 three-host-v0 存在）
    ap = str(cfg.get("active_pack_id") or "")
    if ap in ("default-kazike-v0", "custom-kazike-copy"):
        if (_PACKS_DIR / _DEFAULT_PACK_ID / "pack.json").is_file():
            cfg["active_pack_id"] = _DEFAULT_PACK_ID
    # 补全简写 endpoint（deepseek/kimi → api_base + api_key_env）
    dirty = False
    for sid, s in list((cfg.get("seats") or {}).items()):
        if not isinstance(s, dict):
            continue
        ep = s.get("endpoint") if isinstance(s.get("endpoint"), dict) else {}
        enriched = enrich_endpoint_from_alias(dict(ep))
        if enriched != ep:
            s["endpoint"] = enriched
            cfg["seats"][sid] = s
            dirty = True
    if dirty:
        try:
            save_seats_cfg(cfg)
        except Exception:  # noqa: BLE001
            pass
    return cfg


def save_seats_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(cfg)
    cfg["updated_at"] = time.time()
    try:
        _SEATS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _SEATS_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")
    return _ok(cfg, diagnosable="席位配置已保存", config_path=str(_SEATS_PATH))


_DISPATCH_SLOTS = frozenset({"worker", "advisor", "reviewer"})


def seat_wake_defaults(*, kind: str = "agent", slot: str = "", seat_id: str = "") -> dict[str, Any]:
    """新席位默认唤醒约定：Agent 长轮询 events，并用 for_seat 只收对自己的 @。"""
    kind = str(kind or "agent").strip().lower()
    slot = str(slot or "").strip()
    sid = str(seat_id or "").strip()
    if kind != "agent":
        return {
            "events": False,
            "for_seat": False,
            "for_slot": False,
            "poll_hint": "",
            "note": "human 席位不轮询事件",
        }
    hint = "GET /dm/api/events?for_seat=" + (sid or "<seat_id>") + "&timeout=25"
    if slot:
        hint += f" 或 for_slot={slot}"
    return {
        "events": True,
        "for_seat": True,
        "for_slot": bool(slot),
        "poll_hint": hint,
        "note": "登记后默认用 events + for_seat 收 mention / task 唤醒",
    }


def can_receive_dispatch(slot: str = "", *, kind: str = "agent") -> bool:
    """worker/advisor/reviewer（或虚拟槽）可被 @ 派活开任务线程。"""
    if str(kind or "").lower() == "human":
        return False
    return str(slot or "").strip().lower() in _DISPATCH_SLOTS


def list_seats() -> dict[str, Any]:
    cfg = load_seats_cfg()
    seats = []
    for sid, s in cfg.get("seats", {}).items():
        row = dict(s)
        row["seat_id"] = sid
        if not isinstance(row.get("wake"), dict):
            row["wake"] = seat_wake_defaults(
                kind=str(row.get("kind") or "agent"),
                slot=str(row.get("slot") or ""),
                seat_id=sid,
            )
        row["can_receive_dispatch"] = can_receive_dispatch(
            str(row.get("slot") or ""), kind=str(row.get("kind") or "agent"),
        )
        ep = row.get("endpoint") if isinstance(row.get("endpoint"), dict) else {}
        row["has_api_key"] = seat_has_api_key(sid)
        row["api_key_env"] = str(ep.get("api_key_env") or "").strip()
        # endpoint_ready：有 model+base，且（本机密钥或声明了 env 名）。env 是否真有值由 web 层再标。
        row["endpoint_ready"] = bool(
            str(ep.get("model") or "").strip()
            and str(ep.get("api_base") or "").strip()
            and (row["has_api_key"] or row["api_key_env"])
        )
        seats.append(row)
    seats.sort(key=lambda x: (str(x.get("slot") or ""), str(x.get("seat_id") or "")))
    return _ok({
        "seats": seats,
        "active_pack_id": cfg.get("active_pack_id") or _DEFAULT_PACK_ID,
        "config_path": str(_SEATS_PATH),
    })


# 常见别名 → 上游 OpenAI 兼容根（席位只存 env 名，不存明文 key）
_ENDPOINT_ALIASES: dict[str, dict[str, str]] = {
    "deepseek": {
        "model": "deepseek-chat",
        "api_base": "https://api.deepseek.com/v1",
        "api_key_env": "DEEPSEEK_API_KEY2",
    },
    "deepseek-chat": {
        "model": "deepseek-chat",
        "api_base": "https://api.deepseek.com/v1",
        "api_key_env": "DEEPSEEK_API_KEY2",
    },
    "bailian": {
        "model": "qwen4-max",
        "api_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "api_key_env": "BAILIAN_API_KEY",
    },
    "qwen": {
        "model": "qwen4-max",
        "api_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "api_key_env": "BAILIAN_API_KEY",
    },
    "glm": {
        "model": "glm-4-flash",
        "api_base": "https://open.bigmodel.cn/api/paas/v4",
        "api_key_env": "GLM_API_KEY",
    },
    "glm-4-flash": {
        "model": "glm-4-flash",
        "api_base": "https://open.bigmodel.cn/api/paas/v4",
        "api_key_env": "GLM_API_KEY",
    },
    "glm-5.3": {
        "model": "glm-5.3",
        "api_base": "https://open.bigmodel.cn/api/paas/v4",
        "api_key_env": "GLM_API_KEY",
    },
    "zhipu": {
        "model": "glm-4-flash",
        "api_base": "https://open.bigmodel.cn/api/paas/v4",
        "api_key_env": "GLM_API_KEY",
    },
    "kimi": {
        "model": "kimi-k2.6",
        "api_base": "https://api.moonshot.cn/v1",
        "api_key_env": "MOONSHOT_API_KEY",
    },
    "moonshot": {
        "model": "kimi-k2.6",
        "api_base": "https://api.moonshot.cn/v1",
        "api_key_env": "MOONSHOT_API_KEY",
    },
    "kimi-k2.6": {
        "model": "kimi-k2.6",
        "api_base": "https://api.moonshot.cn/v1",
        "api_key_env": "MOONSHOT_API_KEY",
    },
}

# 上游已下线 / 改名的 model id → 当前可用 id
_STALE_MODELS: dict[str, str] = {
    "moonshot-v1-8k": "kimi-k2.6",
    "moonshot-v1-32k": "kimi-k2.6",
    "moonshot-v1-128k": "kimi-k2.6",
    "moonshot-v1-auto": "kimi-k2.6",
    "kimi-latest": "kimi-k2.6",
    "kimi-k2-turbo-preview": "kimi-k2.6",
}


def load_seat_secrets() -> dict[str, str]:
    """seat_id → api_key。本机私密文件，永不经 list_seats 回传。"""
    try:
        if _SEAT_SECRETS_PATH.is_file():
            raw = json.loads(_SEAT_SECRETS_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                keys = raw.get("keys") if isinstance(raw.get("keys"), dict) else raw
                return {
                    str(k): str(v)
                    for k, v in keys.items()
                    if str(k).strip() and str(v).strip()
                }
    except Exception:  # noqa: BLE001
        pass
    return {}


def save_seat_secrets(keys: dict[str, str]) -> dict[str, Any]:
    clean = {str(k): str(v) for k, v in (keys or {}).items() if str(k).strip() and str(v).strip()}
    try:
        _SEAT_SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _SEAT_SECRETS_PATH.write_text(
            json.dumps({"version": 1, "keys": clean, "updated_at": time.time()}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as e:  # noqa: BLE001
        return _err("secrets_save_failed", f"{type(e).__name__}: {e}")
    return _ok({"count": len(clean)}, diagnosable="席位密钥已保存（仅本机）")


def set_seat_api_key(seat_id: str, api_key: str = "", *, clear: bool = False) -> dict[str, Any]:
    sid = str(seat_id or "").strip()
    if not sid:
        return _err("invalid_seat_id", "seat_id 必填")
    keys = load_seat_secrets()
    if clear or not str(api_key or "").strip():
        keys.pop(sid, None)
    else:
        keys[sid] = str(api_key).strip()
    saved = save_seat_secrets(keys)
    if not saved.get("ok"):
        return saved
    return _ok({"seat_id": sid, "has_api_key": sid in load_seat_secrets()}, diagnosable="密钥已更新")


def get_seat_api_key(seat_id: str) -> str:
    return load_seat_secrets().get(str(seat_id or "").strip(), "")


def seat_has_api_key(seat_id: str) -> bool:
    return bool(get_seat_api_key(seat_id))


def enrich_endpoint_from_alias(ep: dict[str, Any]) -> dict[str, Any]:
    """model=deepseek/kimi 等简写时补全 api_base / api_key_env / 上游 model id。"""
    out = dict(ep or {})
    raw_model = str(out.get("model") or "").strip()
    if not raw_model or raw_model.startswith("stub:"):
        return out
    # 先替换已下线 model id
    stale_to = _STALE_MODELS.get(raw_model) or _STALE_MODELS.get(raw_model.split("/")[-1])
    if stale_to:
        out["model"] = stale_to
        raw_model = stale_to
    nick = raw_model.split("/")[-1].strip().lower()
    meta = _ENDPOINT_ALIASES.get(nick)
    if not meta:
        # label=kimi 但 model 已是具体 id 时仍可补 base
        lab = str(out.get("label") or "").strip().lower()
        meta = _ENDPOINT_ALIASES.get(lab) if lab else None
        if not meta:
            return out
        if not str(out.get("api_base") or "").strip():
            out["api_base"] = meta["api_base"]
        if not str(out.get("api_key_env") or "").strip():
            out["api_key_env"] = meta["api_key_env"]
        return out
    if not str(out.get("api_base") or "").strip():
        out["api_base"] = meta["api_base"]
    if not str(out.get("api_key_env") or "").strip():
        out["api_key_env"] = meta["api_key_env"]
    # 简写别名换成上游真实 model id（保留 openai/ 前缀时仍用 meta model）
    if nick in _ENDPOINT_ALIASES and (
        raw_model.lower() == nick or raw_model.lower().endswith("/" + nick)
    ):
        out["model"] = meta["model"]
    if not str(out.get("label") or "").strip():
        out["label"] = nick[:64]
    return out


def normalize_seat_endpoint(endpoint: Any = None, *, prev: dict[str, Any] | None = None) -> dict[str, Any]:
    """本机多模型端点绑定：model=keyring 别名或 stub:标签；不存 api_key 明文。

    可选 api_base（OpenAI 兼容根）+ api_key_env（环境变量名）用于同房多托管平台。
    """
    prev_ep = (prev or {}).get("endpoint") if isinstance((prev or {}).get("endpoint"), dict) else {}
    out = {
        "model": str(prev_ep.get("model") or "").strip()[:128],
        "label": str(prev_ep.get("label") or "").strip()[:64],
        "proto": str(prev_ep.get("proto") or "").strip()[:32],
        "api_base": str(prev_ep.get("api_base") or "").strip()[:256],
        "api_key_env": str(prev_ep.get("api_key_env") or "").strip()[:64],
    }
    if isinstance(endpoint, dict):
        if "model" in endpoint:
            out["model"] = str(endpoint.get("model") or "").strip()[:128]
        if "label" in endpoint:
            out["label"] = str(endpoint.get("label") or "").strip()[:64]
        if "proto" in endpoint:
            out["proto"] = str(endpoint.get("proto") or "").strip()[:32]
        if "api_base" in endpoint:
            out["api_base"] = str(endpoint.get("api_base") or "").strip()[:256].rstrip("/")
        if "api_key_env" in endpoint:
            # 只允许环境变量名形态，拒绝疑似明文 key
            raw = str(endpoint.get("api_key_env") or "").strip()[:64]
            out["api_key_env"] = raw if raw.isidentifier() or (raw and raw.replace("_", "").isalnum()) else ""
    elif isinstance(endpoint, str) and endpoint.strip():
        out["model"] = endpoint.strip()[:128]
    if out["model"] and not out["label"]:
        out["label"] = out["model"][:64]
    return enrich_endpoint_from_alias(out)


def upsert_seat(
    seat_id: str,
    *,
    display_name: str = "",
    slot: str = "",
    kind: str = "agent",
    vendor: str = "",
    aliases: list[str] | None = None,
    mcp_endpoint: str = "",
    acl: dict[str, Any] | None = None,
    wake: dict[str, Any] | None = None,
    endpoint: Any = None,
    api_key: str | None = None,
    clear_api_key: bool = False,
) -> dict[str, Any]:
    sid = str(seat_id or "").strip()
    if not sid or len(sid) > 64:
        return _err("invalid_seat_id", "seat_id 必填且 ≤64 字符")
    if not re.match(r"^[\w\-]+$", sid, re.UNICODE):
        return _err("invalid_seat_id", "seat_id 仅允许字母数字下划线连字符")
    kind = str(kind or "agent").strip().lower()
    if kind not in ("agent", "human"):
        return _err("invalid_kind", "kind 须为 agent 或 human")
    with _LOCK:
        cfg = load_seats_cfg()
        prev = dict(cfg["seats"].get(sid) or {})
        row = {
            "display_name": (display_name or prev.get("display_name") or sid).strip()[:64],
            "slot": (slot or prev.get("slot") or "").strip()[:32],
            "kind": kind,
            "vendor": (vendor if vendor is not None else prev.get("vendor") or "").strip()[:64],
            "aliases": [],
            "mcp_endpoint": (mcp_endpoint if mcp_endpoint is not None else prev.get("mcp_endpoint") or "").strip()[:256],
            "acl": acl if isinstance(acl, dict) else (prev.get("acl") if isinstance(prev.get("acl"), dict) else {}),
            "endpoint": normalize_seat_endpoint(endpoint, prev=prev),
        }
        alias_src = aliases if aliases is not None else prev.get("aliases")
        clean_aliases: list[str] = []
        if isinstance(alias_src, list):
            for a in alias_src:
                t = str(a or "").strip()
                if t and t not in clean_aliases and len(t) <= 32:
                    clean_aliases.append(t)
        # seat_id / display_name / slot 自动可被 @
        for a in (sid, row["display_name"], row["slot"]):
            if a and a not in clean_aliases:
                clean_aliases.append(a)
        row["aliases"] = clean_aliases[:16]
        # @-wake 默认：新席位写 wake；显式传入覆盖；旧席位无字段则补默认
        if isinstance(wake, dict):
            base = seat_wake_defaults(kind=kind, slot=row["slot"], seat_id=sid)
            base.update({k: wake[k] for k in wake if k in ("events", "for_seat", "for_slot", "poll_hint", "note")})
            row["wake"] = base
        elif isinstance(prev.get("wake"), dict):
            row["wake"] = dict(prev["wake"])
            # slot/kind 变了则刷新 poll_hint
            row["wake"]["poll_hint"] = seat_wake_defaults(
                kind=kind, slot=row["slot"], seat_id=sid,
            ).get("poll_hint") or row["wake"].get("poll_hint") or ""
        else:
            row["wake"] = seat_wake_defaults(kind=kind, slot=row["slot"], seat_id=sid)
        cfg["seats"][sid] = row
        saved = save_seats_cfg(cfg)
        if not saved.get("ok"):
            return saved
        if clear_api_key or api_key is not None:
            sk = set_seat_api_key(sid, str(api_key or ""), clear=bool(clear_api_key) or not str(api_key or "").strip())
            if not sk.get("ok"):
                return sk
        out = {
            "seat_id": sid,
            **row,
            "can_receive_dispatch": can_receive_dispatch(row["slot"], kind=kind),
            "has_api_key": seat_has_api_key(sid),
        }
        return _ok(out, diagnosable=f"席位 {sid} 已登记；唤醒: {(row.get('wake') or {}).get('poll_hint') or '—'}")


def remove_seat(seat_id: str) -> dict[str, Any]:
    sid = str(seat_id or "").strip()
    with _LOCK:
        cfg = load_seats_cfg()
        if sid not in cfg.get("seats", {}):
            return _err("not_found", f"席位 {sid} 不存在")
        del cfg["seats"][sid]
        saved = save_seats_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"removed": sid}, diagnosable=f"已移除席位 {sid}")


def set_active_pack(pack_id: str) -> dict[str, Any]:
    pid = str(pack_id or "").strip()
    loaded = load_pack(pid)
    if not loaded.get("ok"):
        return loaded
    with _LOCK:
        cfg = load_seats_cfg()
        cfg["active_pack_id"] = pid
        saved = save_seats_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"active_pack_id": pid}, diagnosable=f"活动编排卡已设为 {pid}")


# ── Room mention policy ───────────────────────────────────────────────


def _policy_defaults() -> dict[str, Any]:
    return {
        "allow_agent_mention_agent": True,
        "lead_only_agent_dispatch": True,
        "require_brief_on_dispatch": False,  # True=硬拦缺验收的派活；默认软提示
        "rooms": {},
    }


def _load_policy_file() -> dict[str, Any]:
    cfg = _policy_defaults()
    try:
        if _ROOM_POLICY_PATH.is_file():
            raw = json.loads(_ROOM_POLICY_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "allow_agent_mention_agent" in raw:
                    cfg["allow_agent_mention_agent"] = bool(raw["allow_agent_mention_agent"])
                if "lead_only_agent_dispatch" in raw:
                    cfg["lead_only_agent_dispatch"] = bool(raw["lead_only_agent_dispatch"])
                if "require_brief_on_dispatch" in raw:
                    cfg["require_brief_on_dispatch"] = bool(raw["require_brief_on_dispatch"])
                if isinstance(raw.get("rooms"), dict):
                    cfg["rooms"] = {str(k): dict(v) for k, v in raw["rooms"].items() if isinstance(v, dict)}
    except Exception:  # noqa: BLE001
        pass
    return cfg


def _save_policy_file(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        _ROOM_POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
        _ROOM_POLICY_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")
    return _ok(True)


def load_mention_policy(room: str = "") -> dict[str, Any]:
    cfg = _load_policy_file()
    room = str(room or "").strip()
    out = {
        "allow_agent_mention_agent": bool(cfg.get("allow_agent_mention_agent", True)),
        "lead_only_agent_dispatch": bool(cfg.get("lead_only_agent_dispatch", True)),
        "require_brief_on_dispatch": bool(cfg.get("require_brief_on_dispatch", False)),
        "closer_seat_id": "",
        "reviewer_seat_id": "",
        "pack_id": "",  # E2：房间覆盖编排卡；空=用 hub active_pack_id
    }
    if room and isinstance(cfg.get("rooms", {}).get(room), dict):
        ov = cfg["rooms"][room]
        if "allow_agent_mention_agent" in ov:
            out["allow_agent_mention_agent"] = bool(ov["allow_agent_mention_agent"])
        if "lead_only_agent_dispatch" in ov:
            out["lead_only_agent_dispatch"] = bool(ov["lead_only_agent_dispatch"])
        if "require_brief_on_dispatch" in ov:
            out["require_brief_on_dispatch"] = bool(ov["require_brief_on_dispatch"])
        out["closer_seat_id"] = str(ov.get("closer_seat_id") or "")
        out["reviewer_seat_id"] = str(ov.get("reviewer_seat_id") or "")
        out["pack_id"] = str(ov.get("pack_id") or "").strip()
    out["room"] = room or None
    return out


def save_mention_policy(
    *,
    allow_agent_mention_agent: bool | None = None,
    lead_only_agent_dispatch: bool | None = None,
    require_brief_on_dispatch: bool | None = None,
    closer_seat_id: str | None = None,
    reviewer_seat_id: str | None = None,
    pack_id: str | None = None,
    room: str = "",
) -> dict[str, Any]:
    cfg = _load_policy_file()
    room = str(room or "").strip()
    if room:
        ov = dict(cfg["rooms"].get(room) or {})
        if allow_agent_mention_agent is not None:
            ov["allow_agent_mention_agent"] = bool(allow_agent_mention_agent)
        if lead_only_agent_dispatch is not None:
            ov["lead_only_agent_dispatch"] = bool(lead_only_agent_dispatch)
        if require_brief_on_dispatch is not None:
            ov["require_brief_on_dispatch"] = bool(require_brief_on_dispatch)
        if closer_seat_id is not None:
            ov["closer_seat_id"] = str(closer_seat_id or "").strip()
        if reviewer_seat_id is not None:
            ov["reviewer_seat_id"] = str(reviewer_seat_id or "").strip()
        if pack_id is not None:
            # 空串 = 清除房间覆盖，回落 hub 默认
            ov["pack_id"] = str(pack_id or "").strip()
        cfg["rooms"][room] = ov
    else:
        if allow_agent_mention_agent is not None:
            cfg["allow_agent_mention_agent"] = bool(allow_agent_mention_agent)
        if lead_only_agent_dispatch is not None:
            cfg["lead_only_agent_dispatch"] = bool(lead_only_agent_dispatch)
        if require_brief_on_dispatch is not None:
            cfg["require_brief_on_dispatch"] = bool(require_brief_on_dispatch)
    saved = _save_policy_file(cfg)
    if not saved.get("ok"):
        return saved
    return _ok(load_mention_policy(room), diagnosable="房间/提及策略已保存", config_path=str(_ROOM_POLICY_PATH))


def resolve_room_pack(room: str = "") -> dict[str, Any]:
    """E2：房间 pack_id 覆盖 > hub active_pack_id。返回 pack_id + source。"""
    room = str(room or "").strip()
    policy = load_mention_policy(room) if room else {}
    room_pid = str((policy or {}).get("pack_id") or "").strip()
    hub_pid = str(load_seats_cfg().get("active_pack_id") or _DEFAULT_PACK_ID)
    if room_pid:
        loaded = load_pack(room_pid)
        if loaded.get("ok"):
            return {
                "pack_id": room_pid,
                "source": "room",
                "hub_pack_id": hub_pid,
                "room": room or None,
                "pack": (loaded.get("output") or {}).get("pack"),
            }
        # 房间指定了坏卡：仍回落 hub，并标记
        hub = load_pack(hub_pid)
        return {
            "pack_id": hub_pid,
            "source": "hub_fallback",
            "hub_pack_id": hub_pid,
            "room": room or None,
            "room_pack_id": room_pid,
            "room_pack_error": loaded.get("diagnosable") or loaded.get("error"),
            "pack": (hub.get("output") or {}).get("pack") if hub.get("ok") else None,
        }
    hub = load_pack(hub_pid)
    return {
        "pack_id": hub_pid,
        "source": "hub",
        "hub_pack_id": hub_pid,
        "room": room or None,
        "pack": (hub.get("output") or {}).get("pack") if hub.get("ok") else None,
    }


def set_room_pack(room: str, pack_id: str = "") -> dict[str, Any]:
    """为房间挂/卸编排卡。pack_id 空 = 清除覆盖。"""
    room = str(room or "").strip()
    if not room:
        return _err("need_room", "set_room_pack 需要 room")
    pid = str(pack_id or "").strip()
    if pid:
        loaded = load_pack(pid)
        if not loaded.get("ok"):
            return loaded
    saved = save_mention_policy(room=room, pack_id=pid)
    if not saved.get("ok"):
        return saved
    resolved = resolve_room_pack(room)
    return _ok(
        {
            **(saved.get("output") or {}),
            "resolved_pack": resolved,
        },
        diagnosable=(
            f"房间 {room} 编排卡 → {resolved.get('pack_id')}（{resolved.get('source')}）"
            if pid else f"房间 {room} 已清除编排卡覆盖，回落 hub"
        ),
    )


def resolve_room_closer(room: str = "") -> dict[str, Any]:
    """公司拼房收口席：房间指定 closer_seat_id > 全局 slot=lead 席位 > pack closer_slot。"""
    room = str(room or "").strip()
    policy = load_mention_policy(room)
    seats_cfg = load_seats_cfg()
    seats = seats_cfg.get("seats") or {}
    cid = str(policy.get("closer_seat_id") or "").strip()
    if cid and cid in seats:
        return _ok({"source": "room", "seat_id": cid, "seat": seats[cid], "room": room or None})
    for sid, s in seats.items():
        if str(s.get("slot") or "") == "lead":
            return _ok({"source": "slot_lead", "seat_id": sid, "seat": s, "room": room or None})
    rp = resolve_room_pack(room)
    pack = rp.get("pack") if isinstance(rp.get("pack"), dict) else None
    closer_slot = str((pack or {}).get("closer_slot") or "lead")
    return _ok({
        "source": "pack_default",
        "seat_id": None,
        "closer_slot": closer_slot or "lead",
        "pack_id": rp.get("pack_id"),
        "seat": None,
        "room": room or None,
        "note": "尚未绑定 closer 席位；请登记 slot=lead 或在房间指定 closer_seat_id",
    })

# ── Pack ──────────────────────────────────────────────────────────────


def list_packs(*, include_legacy: bool = False) -> dict[str, Any]:
    """列出编排卡。默认只返回 gallery!=false 的流程卡；旧卡兹克副本需 include_legacy。"""
    items = []
    if _PACKS_DIR.is_dir():
        for p in sorted(_PACKS_DIR.iterdir()):
            if p.name.startswith("_"):
                continue
            pj = p / "pack.json"
            if p.is_dir() and pj.is_file():
                try:
                    meta = json.loads(pj.read_text(encoding="utf-8"))
                    gallery = meta.get("gallery", True)
                    legacy = bool(meta.get("legacy"))
                    if not include_legacy and (gallery is False or legacy):
                        continue
                    flow = meta.get("flow") if isinstance(meta.get("flow"), dict) else {}
                    lanes = flow.get("lanes") if isinstance(flow.get("lanes"), list) else []
                    items.append({
                        "id": meta.get("id") or p.name,
                        "title": meta.get("title") or p.name,
                        "summary": meta.get("summary") or flow.get("title") or "",
                        "version": meta.get("version"),
                        "path": str(p),
                        "gallery": gallery is not False,
                        "legacy": legacy,
                        "flow_kind": flow.get("kind") or "",
                        "lane_labels": [
                            str(x.get("label") or x.get("id") or "")
                            for x in lanes
                            if isinstance(x, dict)
                        ],
                        "has_flow": bool(flow.get("lanes") or flow.get("nodes")),
                    })
                except Exception:  # noqa: BLE001
                    items.append({"id": p.name, "title": p.name, "path": str(p), "corrupt": True})
    return _ok({"packs": items, "packs_dir": str(_PACKS_DIR), "default_pack_id": _DEFAULT_PACK_ID})


def load_pack(pack_id: str = "") -> dict[str, Any]:
    pid = str(pack_id or "").strip() or load_seats_cfg().get("active_pack_id") or _DEFAULT_PACK_ID
    root = _PACKS_DIR / pid
    pj = root / "pack.json"
    if not pj.is_file():
        return _err("pack_not_found", f"编排卡不存在: {pid}", pack_id=pid)
    try:
        meta = json.loads(pj.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return _err("pack_corrupt", f"{type(e).__name__}: {e}", pack_id=pid)
    contract = validate_pack_contract(meta)
    if not contract.get("ok"):
        return contract
    return _ok({
        "pack_id": pid,
        "pack": meta,
        "path": str(root),
        "contract": contract.get("output"),
    })


def validate_pack_contract(meta: dict[str, Any]) -> dict[str, Any]:
    """最小契约：closer、slots、brief_schema。自定义 Pack 可换内容，不可缺这些。"""
    errors: list[str] = []
    if not isinstance(meta, dict):
        return _err("invalid_pack", "pack.json 须为对象")
    closer = str(meta.get("closer_slot") or "").strip()
    slots = meta.get("slots")
    if not closer:
        errors.append("缺少 closer_slot")
    if not isinstance(slots, dict) or not slots:
        errors.append("缺少 slots")
    elif closer and closer not in slots:
        errors.append(f"closer_slot={closer} 不在 slots 中")
    elif closer and not bool((slots.get(closer) or {}).get("required", True)):
        # closer 允许 required=false 但必须存在
        pass
    brief = meta.get("brief_schema")
    if not isinstance(brief, list) or not all(isinstance(x, str) and x for x in brief):
        errors.append("brief_schema 须为非空字符串列表")
    else:
        needed = {"goal", "scope", "acceptance", "forbidden"}
        if not needed.issubset(set(brief)):
            errors.append(f"brief_schema 至少含 {sorted(needed)}")
    if errors:
        return _err("contract_failed", "; ".join(errors), violations=errors)
    return _ok({"valid": True, "closer_slot": closer, "slots": list(slots.keys())})


def get_pack_rules(slot: str = "", pack_id: str = "", *, room: str = "") -> dict[str, Any]:
    pid = str(pack_id or "").strip()
    if not pid and room:
        pid = str(resolve_room_pack(room).get("pack_id") or "")
    loaded = load_pack(pid)
    if not loaded.get("ok"):
        return loaded
    meta = loaded["output"]["pack"]
    pid = loaded["output"]["pack_id"]
    root = Path(loaded["output"]["path"])
    slot = str(slot or "").strip()
    if not slot:
        # 返回全部规则摘要
        rules = {}
        for sid, sdef in (meta.get("slots") or {}).items():
            rf = str((sdef or {}).get("rules_file") or "")
            text = ""
            if rf:
                fp = root / rf
                if fp.is_file():
                    text = fp.read_text(encoding="utf-8")
            rules[sid] = {"rules_file": rf, "text": text, "meta": sdef}
        return _ok({"pack_id": pid, "slot": None, "rules": rules, "room": room or None})
    sdef = (meta.get("slots") or {}).get(slot)
    if not isinstance(sdef, dict):
        return _err("slot_not_found", f"编排卡 {pid} 无槽位 {slot}")
    rf = str(sdef.get("rules_file") or "")
    text = ""
    if rf:
        fp = root / rf
        if fp.is_file():
            text = fp.read_text(encoding="utf-8")
        else:
            return _err("rules_missing", f"规则文件不存在: {rf}")
    return _ok({
        "pack_id": pid,
        "slot": slot,
        "rules_file": rf,
        "text": text,
        "meta": sdef,
        "aliases": list(sdef.get("aliases") or []),
        "room": room or None,
    })


def export_pack_zip(pack_id: str = "", dest_path: str = "") -> dict[str, Any]:
    """导出编排卡目录为 zip（含 pack.json + rules）。"""
    import zipfile

    loaded = load_pack(pack_id)
    if not loaded.get("ok"):
        return loaded
    pid = loaded["output"]["pack_id"]
    root = Path(loaded["output"]["path"])
    if dest_path:
        out = Path(dest_path)
    else:
        export_dir = _PACK_EXPORTS_DIR
        export_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out = export_dir / f"{pid}-{stamp}.zip"
    try:
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fp in root.rglob("*"):
                if fp.is_file():
                    zf.write(fp, arcname=str(fp.relative_to(root)).replace("\\", "/"))
    except Exception as e:  # noqa: BLE001
        return _err("export_failed", f"{type(e).__name__}: {e}")
    return _ok({"pack_id": pid, "zip_path": str(out)}, diagnosable=f"已导出到 {out}")


def import_pack_zip(zip_path: str, pack_id: str = "", *, activate: bool = False) -> dict[str, Any]:
    """从 zip 导入编排卡；解压到 packs/<id>/，先校验契约再落盘。"""
    import shutil
    import tempfile
    import zipfile

    zp = Path(str(zip_path or "").strip())
    if not zp.is_file():
        return _err("zip_not_found", f"找不到 zip: {zp}")
    tmp = Path(tempfile.mkdtemp(prefix="securedm_pack_"))
    try:
        with zipfile.ZipFile(zp, "r") as zf:
            # 防 zip-slip
            for info in zf.infolist():
                name = info.filename.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/"):
                    return _err("unsafe_zip", f"非法路径: {info.filename}")
            zf.extractall(tmp)
        # 允许 zip 根即 pack，或单层目录包一层
        cand = tmp
        pj = cand / "pack.json"
        if not pj.is_file():
            subs = [p for p in tmp.iterdir() if p.is_dir()]
            if len(subs) == 1 and (subs[0] / "pack.json").is_file():
                cand = subs[0]
                pj = cand / "pack.json"
        if not pj.is_file():
            return _err("no_pack_json", "zip 内缺少 pack.json")
        try:
            meta = json.loads(pj.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            return _err("pack_corrupt", f"{type(e).__name__}: {e}")
        contract = validate_pack_contract(meta)
        if not contract.get("ok"):
            return contract
        pid = str(pack_id or meta.get("id") or zp.stem).strip()
        if not re.match(r"^[\w\-]+$", pid):
            return _err("invalid_pack_id", "pack_id 仅允许字母数字下划线连字符")
        # 禁止覆盖内置默认卡（除非显式同名覆盖自定义副本——仍允许覆盖非 default 或用户坚持）
        dest = _PACKS_DIR / pid
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(cand, dest)
        # 确保 id 字段与目录一致
        meta["id"] = pid
        (dest / "pack.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if activate:
            act = set_active_pack(pid)
            if not act.get("ok"):
                return act
        return _ok({
            "pack_id": pid,
            "path": str(dest),
            "activated": bool(activate),
            "contract": contract.get("output"),
        }, diagnosable=f"已导入编排卡 {pid}" + (" 并设为活动" if activate else ""))
    except Exception as e:  # noqa: BLE001
        return _err("import_failed", f"{type(e).__name__}: {e}")
    finally:
        try:
            shutil.rmtree(tmp, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass


# ── Mentions ──────────────────────────────────────────────────────────


def _alias_index(seats: dict[str, dict[str, Any]], pack: dict[str, Any] | None = None) -> dict[str, str]:
    """alias(lower) → seat_id。席位优先；pack 槽位别名映射到已绑定该 slot 的席位。"""
    idx: dict[str, str] = {}
    slot_to_seat: dict[str, str] = {}
    for sid, s in seats.items():
        slot = str(s.get("slot") or "").strip()
        if slot and slot not in slot_to_seat:
            slot_to_seat[slot] = sid
        for a in [sid, s.get("display_name"), slot, *(s.get("aliases") or [])]:
            key = str(a or "").strip().lower()
            if key and key not in idx:
                idx[key] = sid
    if isinstance(pack, dict):
        for slot, sdef in (pack.get("slots") or {}).items():
            target = slot_to_seat.get(slot)
            if not target:
                # 无绑定席位时仍解析到虚拟 slot:xxx，便于事件路由
                target = f"slot:{slot}"
            for a in [slot, *((sdef or {}).get("aliases") or [])]:
                key = str(a or "").strip().lower()
                if key and key not in idx:
                    idx[key] = target
    return idx


def parse_mentions(text: str, *, room: str = "") -> dict[str, Any]:
    """从正文解析 @；匹配已登记席位 + 房间/活动 Pack 槽位别名。"""
    text = text or ""
    raw_handles = [m.group(1) for m in _MENTION_RE.finditer(text)]
    cfg = load_seats_cfg()
    rp = resolve_room_pack(room) if room else {
        "pack_id": cfg.get("active_pack_id") or _DEFAULT_PACK_ID,
        "source": "hub",
        "pack": None,
    }
    pack = rp.get("pack") if isinstance(rp.get("pack"), dict) else None
    if pack is None:
        pack_out = load_pack(str(rp.get("pack_id") or ""))
        pack = pack_out["output"]["pack"] if pack_out.get("ok") else None
    idx = _alias_index(cfg.get("seats") or {}, pack)
    resolved: list[dict[str, Any]] = []
    unresolved: list[str] = []
    seen: set[str] = set()
    for h in raw_handles:
        key = h.lower()
        target = idx.get(key)
        if not target:
            unresolved.append(h)
            continue
        if target in seen:
            continue
        seen.add(target)
        if target.startswith("slot:"):
            resolved.append({
                "handle": h,
                "seat_id": None,
                "slot": target.split(":", 1)[1],
                "virtual": True,
            })
        else:
            seat = (cfg.get("seats") or {}).get(target) or {}
            resolved.append({
                "handle": h,
                "seat_id": target,
                "slot": seat.get("slot") or "",
                "display_name": seat.get("display_name") or target,
                "kind": seat.get("kind") or "agent",
                "virtual": False,
            })
    policy = load_mention_policy(room)
    return _ok({
        "text": text,
        "handles": raw_handles,
        "resolved": resolved,
        "unresolved": unresolved,
        "pack_id": rp.get("pack_id"),
        "pack_source": rp.get("source"),
        "policy": {
            "allow_agent_mention_agent": policy.get("allow_agent_mention_agent"),
            "lead_only_agent_dispatch": policy.get("lead_only_agent_dispatch"),
        },
    })


def build_mention_event(
    *,
    channel: str,
    text: str,
    mentions: list[dict[str, Any]],
    sender_seat_id: str = "",
    sender_name: str = "",
    room: str = "",
    contact_id: str = "",
) -> dict[str, Any]:
    """构造 emit_agent_event('mention', ...) 的 payload。"""
    targets = []
    for m in mentions:
        if m.get("virtual"):
            targets.append({"slot": m.get("slot"), "seat_id": None})
        else:
            targets.append({
                "seat_id": m.get("seat_id"),
                "slot": m.get("slot") or "",
                "display_name": m.get("display_name") or "",
            })
    return {
        "channel": channel,
        "room": room or None,
        "contact_id": contact_id or None,
        "sender_seat_id": sender_seat_id or None,
        "sender_name": sender_name or None,
        "text": (text or "")[:2000],
        "targets": targets,
        "for_seats": [t["seat_id"] for t in targets if t.get("seat_id")],
        "for_slots": [t["slot"] for t in targets if t.get("slot")],
    }


def filter_events_for_seat(events: list[dict[str, Any]], seat_id: str = "", slot: str = "") -> list[dict[str, Any]]:
    """events 长轮询可选过滤：只留与本席位相关的 mention，其它 kind 原样保留。"""
    seat_id = str(seat_id or "").strip()
    slot = str(slot or "").strip()
    if not seat_id and not slot:
        return list(events)
    out = []
    for ev in events:
        if ev.get("kind") != "mention":
            out.append(ev)
            continue
        seats = set(ev.get("for_seats") or [])
        slots = set(ev.get("for_slots") or [])
        if seat_id and seat_id in seats:
            out.append(ev)
        elif slot and slot in slots:
            out.append(ev)
    return out


def resolve_sender_seat(name: str = "", seat_id: str = "") -> dict[str, Any]:
    cfg = load_seats_cfg()
    if seat_id and seat_id in (cfg.get("seats") or {}):
        s = cfg["seats"][seat_id]
        return {"seat_id": seat_id, **s}
    name_l = str(name or "").strip().lower()
    if not name_l:
        return {}
    for sid, s in (cfg.get("seats") or {}).items():
        aliases = [sid, s.get("display_name"), s.get("slot"), *(s.get("aliases") or [])]
        if any(str(a or "").strip().lower() == name_l for a in aliases):
            return {"seat_id": sid, **s}
    return {}


def check_mention_allowed(
    sender: dict[str, Any],
    targets: list[dict[str, Any]],
    *,
    room: str = "",
) -> dict[str, Any]:
    """lead_only_agent_dispatch 时：仅 lead 槽或房间有效 closer 的 agent 可 @ 其它 agent。

    closer 判定：房间 closer_seat_id，或 resolve_room_closer 解析出的收口席（含 slot=lead 回落）。
    """
    policy = load_mention_policy(room)
    if not targets:
        return _ok({"allowed": True})
    sender_kind = str(sender.get("kind") or "human")
    sender_slot = str(sender.get("slot") or "")
    sender_id = str(sender.get("seat_id") or "")
    if sender_kind != "agent":
        return _ok({"allowed": True})
    agent_targets = [t for t in targets if (t.get("kind") == "agent") or t.get("virtual") or t.get("seat_id")]
    if not agent_targets:
        return _ok({"allowed": True})
    if not policy.get("allow_agent_mention_agent", True):
        return _err("mention_denied", "房间禁止 Agent@Agent")
    if policy.get("lead_only_agent_dispatch", True):
        closer_ids: set[str] = set()
        pol_closer = str(policy.get("closer_seat_id") or "").strip()
        if pol_closer:
            closer_ids.add(pol_closer)
        resolved = (resolve_room_closer(room).get("output") or {})
        rid = str(resolved.get("seat_id") or "").strip()
        if rid:
            closer_ids.add(rid)
        is_closer = bool(sender_id and sender_id in closer_ids)
        if sender_slot != "lead" and not is_closer:
            return _err(
                "mention_denied",
                "默认仅领队席位或房间 closer 可向专家 @ 派活；或关闭 lead_only_agent_dispatch",
            )
    return _ok({"allowed": True})


# ── Brief 解析 + 任务线程（房间级收拢，不是看板产品）────────────────


def parse_brief(text: str, *, pack_id: str = "") -> dict[str, Any]:
    """从派活正文抽取 brief 字段（goal/scope/acceptance/forbidden）。"""
    text = text or ""
    pack_r = load_pack(pack_id)
    schema = ["goal", "scope", "acceptance", "forbidden"]
    if pack_r.get("ok"):
        bs = ((pack_r.get("output") or {}).get("pack") or {}).get("brief_schema")
        if isinstance(bs, list) and bs:
            schema = [str(x) for x in bs if str(x).strip()]
    found: dict[str, str] = {k: "" for k in schema}
    # 归一化所有已知标签 → 规范字段
    label_to_field: dict[str, str] = {}
    for field, labels in _BRIEF_LABELS.items():
        if field not in found:
            continue
        for lab in labels:
            label_to_field[lab.lower()] = field
    # 按行扫：label[:：] value；连续非标签行并入当前字段
    cur_field = ""
    # 派活正文常把 brief 写在与 @ 同一行（"@专家 目标: ..."）。
    # 先剥掉行首的 @handle，否则第一个字段（goal）会被吞掉。
    _lead_mention = re.compile(r"^(?:\s*@[\w\u4e00-\u9fff\-]{1,32}[ \t,，、:：]*)+")
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        line = _lead_mention.sub("", raw_line).strip()
        if not line:
            continue
        m = re.match(
            r"^(?:[-*•]\s*)?(?:\*\*)?([A-Za-z\u4e00-\u9fff]{1,16})(?:\*\*)?\s*[:：]\s*(.*)$",
            line,
        )
        if m:
            lab = m.group(1).strip().lower()
            rest = (m.group(2) or "").strip()
            field = label_to_field.get(lab)
            if field:
                cur_field = field
                if rest:
                    found[field] = (found[field] + ("\n" if found[field] else "") + rest).strip()
                continue
        if cur_field:
            found[cur_field] = (found[cur_field] + ("\n" if found[cur_field] else "") + line).strip()
    # 单行兜底：正文里内联 goal: xxx scope: yyy
    if not any(found.values()):
        for field, labels in _BRIEF_LABELS.items():
            if field not in found:
                continue
            for lab in labels:
                m2 = re.search(
                    rf"(?i)(?:^|[\s;；|｜]){re.escape(lab)}\s*[:：]\s*([^;；|｜\n]+)",
                    text,
                )
                if m2:
                    found[field] = m2.group(1).strip()
                    break
    missing = [k for k in schema if not str(found.get(k) or "").strip()]
    return _ok({
        "fields": found,
        "schema": schema,
        "missing": missing,
        "complete": len(missing) == 0,
        "has_acceptance": bool(str(found.get("acceptance") or "").strip()),
    })


def check_dispatch_brief(
    text: str,
    targets: list[dict[str, Any]] | None = None,
    *,
    room: str = "",
) -> dict[str, Any]:
    """派活验收闸：向 worker/advisor/reviewer 派活时检查 brief。

    默认 soft warn；房间/全局 require_brief_on_dispatch=true 时硬拦（缺 acceptance）。
    """
    targets = list(targets or [])
    brief_r = parse_brief(text)
    brief = brief_r.get("output") or {}
    expert_slots = {"worker", "advisor", "reviewer"}
    expert_targets = [
        t for t in targets
        if str(t.get("slot") or "") in expert_slots
        or (t.get("virtual") and str(t.get("slot") or "") in expert_slots)
    ]
    if not expert_targets:
        return _ok({
            "severity": "ok",
            "brief": brief,
            "expert_dispatch": False,
            "allowed": True,
        }, diagnosable="无专家派活，跳过 brief 闸")
    policy = load_mention_policy(room)
    hard = bool(policy.get("require_brief_on_dispatch"))
    has_acc = bool(brief.get("has_acceptance"))
    missing = list(brief.get("missing") or [])
    if has_acc and not missing:
        return _ok({
            "severity": "ok",
            "brief": brief,
            "expert_dispatch": True,
            "allowed": True,
        }, diagnosable="brief 完整")
    if not has_acc:
        msg = "派活缺少 acceptance/验收；请补验收标准后再 @ 专家（或仅 @领队 本地做小活）"
        if hard:
            return _err(
                "brief_required",
                msg,
                severity="block",
                brief=brief,
                expert_dispatch=True,
                allowed=False,
            )
        return _ok({
            "severity": "warn",
            "brief": brief,
            "expert_dispatch": True,
            "allowed": True,
            "warning": msg,
        }, diagnosable=msg)
    # 有验收但缺其它字段 → 一律 warn
    msg = f"brief 不完整，缺：{', '.join(missing)}"
    return _ok({
        "severity": "warn",
        "brief": brief,
        "expert_dispatch": True,
        "allowed": True,
        "warning": msg,
    }, diagnosable=msg)


def _tasks_defaults() -> dict[str, Any]:
    return {"version": 1, "tasks": {}, "updated_at": 0.0}


def load_tasks_cfg() -> dict[str, Any]:
    cfg = _tasks_defaults()
    try:
        if _TASKS_PATH.is_file():
            raw = json.loads(_TASKS_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("tasks"), dict):
                cfg["tasks"] = {
                    str(k): dict(v) for k, v in raw["tasks"].items() if isinstance(v, dict)
                }
                cfg["updated_at"] = float(raw.get("updated_at") or 0)
    except Exception:  # noqa: BLE001
        pass
    return cfg


def save_tasks_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(cfg)
    cfg["updated_at"] = time.time()
    try:
        _TASKS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _TASKS_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        return _err("save_failed", f"{type(e).__name__}: {e}")
    return _ok(True, config_path=str(_TASKS_PATH))


def _new_task_id() -> str:
    return f"t{int(time.time() * 1000) % 10_000_000_000:010d}"


def _hash_file(path: str) -> str:
    """产物文件指纹；不是产物（目录/不存在）时返回空串，不报错。"""
    p = str(path or "").strip()
    if not p:
        return ""
    try:
        f = Path(p)
        if not f.is_file():
            return ""
        h = hashlib.sha256()
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except Exception:  # noqa: BLE001
        return ""


def _split_acceptance_checks(acceptance: str) -> list[str]:
    """自然语言验收标准 → 可逐条核对的检查项。

    支持的写法：①②③ 编号、1. 2. 3.、以及「；」分隔。没有分隔符时整句算一条。
    """
    text = str(acceptance or "").strip()
    if not text:
        return []
    for ch in "①②③④⑤⑥⑦⑧⑨⑩":
        text = text.replace(ch, "；")
    parts = [p.strip(" ;；,，。") for p in text.replace("\n", "；").split("；")]
    parts = [p for p in parts if p]
    if len(parts) <= 1:
        parts = [p.strip() for p in re.split(r"(?<=[。！？])\s*", text) if p.strip()]
    return [p[:300] for p in parts][:10] if parts else [text[:300]]


def _task_has_artifact(row: dict[str, Any]) -> bool:
    arts = row.get("artifacts")
    return bool(
        isinstance(arts, list)
        and any(isinstance(a, dict) and str(a.get("summary") or "").strip() for a in arts)
    )


def _task_has_evidence(row: dict[str, Any]) -> bool:
    """验收钩子：至少一条产物或一条人工验收说明。"""
    if _task_has_artifact(row):
        return True
    reviews = row.get("reviews")
    if isinstance(reviews, list) and any(str((r or {}).get("note") or "").strip() for r in reviews):
        return True
    return False


def get_task(task_id: str) -> dict[str, Any]:
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    cfg = load_tasks_cfg()
    row = cfg.get("tasks", {}).get(tid)
    if not isinstance(row, dict):
        return _err("not_found", f"任务不存在: {tid}")
    return _ok({"task_id": tid, **row})


def list_tasks(room: str = "", *, status: str = "", limit: int = 40) -> dict[str, Any]:
    room = str(room or "").strip()
    status = str(status or "").strip().lower()
    cfg = load_tasks_cfg()
    rows: list[dict[str, Any]] = []
    for tid, t in (cfg.get("tasks") or {}).items():
        if room and str(t.get("room") or "") != room:
            continue
        if status and str(t.get("status") or "") != status:
            continue
        row = dict(t)
        row["task_id"] = tid
        rows.append(row)
    rows.sort(key=lambda x: float(x.get("updated_at") or 0), reverse=True)
    lim = max(1, min(int(limit or 40), 200))
    openish = {"open", "in_progress", "awaiting_human", "awaiting_review", "blocked"}
    active = [r for r in rows if str(r.get("status") or "") in openish]
    return _ok({
        "tasks": rows[:lim],
        "active_count": len(active),
        "total_matched": len(rows),
        "room": room or None,
        "config_path": str(_TASKS_PATH),
    })


def upsert_task(
    task_id: str = "",
    *,
    room: str = "",
    goal: str = "",
    scope: str = "",
    acceptance: str = "",
    forbidden: str = "",
    status: str = "",
    assignee_seat_id: str = "",
    assignee_slot: str = "",
    source_text: str = "",
    sender_seat_id: str = "",
    sender_name: str = "",
) -> dict[str, Any]:
    room = str(room or "").strip()
    if not room:
        return _err("need_room", "任务须绑定房间 room")
    with _LOCK:
        cfg = load_tasks_cfg()
        tid = str(task_id or "").strip() or _new_task_id()
        prev = dict(cfg["tasks"].get(tid) or {})
        st = str(status or prev.get("status") or "open").strip().lower()
        if st not in _TASK_STATUSES:
            return _err("invalid_status", f"status 须为 {'/'.join(_TASK_STATUSES)}")
        if st == "accepted" and not str(acceptance or prev.get("acceptance") or "").strip():
            return _err("acceptance_required", "验收通过前须有 acceptance/验收 字段")
        now = time.time()
        row = {
            "room": room,
            "goal": (goal if goal is not None and goal != "" else prev.get("goal") or "")[:500],
            "scope": (scope if scope is not None and scope != "" else prev.get("scope") or "")[:500],
            "acceptance": (
                acceptance if acceptance is not None and acceptance != "" else prev.get("acceptance") or ""
            )[:800],
            "forbidden": (
                forbidden if forbidden is not None and forbidden != "" else prev.get("forbidden") or ""
            )[:500],
            "status": st,
            "assignee_seat_id": (
                assignee_seat_id if assignee_seat_id is not None and assignee_seat_id != ""
                else prev.get("assignee_seat_id") or ""
            )[:64],
            "assignee_slot": (
                assignee_slot if assignee_slot is not None and assignee_slot != ""
                else prev.get("assignee_slot") or ""
            )[:32],
            "source_text": (source_text or prev.get("source_text") or "")[:2000],
            "sender_seat_id": (sender_seat_id or prev.get("sender_seat_id") or "")[:64],
            "sender_name": (sender_name or prev.get("sender_name") or "")[:64],
            "artifacts": list(prev.get("artifacts") or []) if isinstance(prev.get("artifacts"), list) else [],
            "blockers": list(prev.get("blockers") or []) if isinstance(prev.get("blockers"), list) else [],
            "reviews": list(prev.get("reviews") or []) if isinstance(prev.get("reviews"), list) else [],
            "created_at": float(prev.get("created_at") or now),
            "updated_at": now,
            "brief_complete": False,
        }
        # 显式空串覆盖：调用方传 goal="" 且想清字段时用 None 哨兵太麻烦，保留非空优先
        if goal:
            row["goal"] = goal[:500]
        if scope:
            row["scope"] = scope[:500]
        if acceptance:
            row["acceptance"] = acceptance[:800]
        if forbidden:
            row["forbidden"] = forbidden[:500]
        row["brief_complete"] = bool(
            str(row.get("goal") or "").strip()
            and str(row.get("acceptance") or "").strip()
        )
        row["acceptance_checks"] = _split_acceptance_checks(str(row.get("acceptance") or ""))
        if st == "accepted" and not _task_has_artifact(row):
            return _err(
                "evidence_required",
                "验收前需先登记产物（task_add_artifact）或人工验收说明",
            )
        cfg["tasks"][tid] = row
        # 房间最多保留 80 条，优先删已关闭旧任务
        room_ids = [
            k for k, v in cfg["tasks"].items() if str(v.get("room") or "") == room
        ]
        if len(room_ids) > 80:
            closed = sorted(
                [
                    (float((cfg["tasks"][k].get("updated_at") or 0)), k)
                    for k in room_ids
                    if str(cfg["tasks"][k].get("status") or "") in ("accepted", "cancelled")
                ]
            )
            for _, kid in closed[: max(0, len(room_ids) - 80)]:
                cfg["tasks"].pop(kid, None)
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"task_id": tid, **row}, diagnosable=f"任务 {tid} 已保存")


def set_task_status(
    task_id: str,
    status: str,
    *,
    actor_seat_id: str = "",
    note: str = "",
) -> dict[str, Any]:
    tid = str(task_id or "").strip()
    st = str(status or "").strip().lower()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    if st not in _TASK_STATUSES:
        return _err("invalid_status", f"status 须为 {'/'.join(_TASK_STATUSES)}")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        if st == "accepted" and not str(prev.get("acceptance") or "").strip():
            return _err("acceptance_required", "无验收标准不可标为 accepted；请先补 acceptance")
        if st == "accepted" and not _task_has_evidence(prev):
            return _err(
                "evidence_required",
                "验收前需先登记产物（task_add_artifact）或人工验收说明",
                task_id=tid,
            )
        prev = dict(prev)
        prev["status"] = st
        prev["updated_at"] = time.time()
        if note:
            prev["last_note"] = str(note)[:400]
        if actor_seat_id:
            prev["last_actor_seat_id"] = str(actor_seat_id)[:64]
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"task_id": tid, **prev}, diagnosable=f"任务 {tid} → {st}")


def delete_task(task_id: str, *, hard: bool = True) -> dict[str, Any]:
    """删除单条任务。hard=True 从本地盘抹掉；False 仅标 cancelled（仍占文件，直到清理）。"""
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        room = str(prev.get("room") or "")
        if hard:
            cfg["tasks"].pop(tid, None)
            saved = save_tasks_cfg(cfg)
            if not saved.get("ok"):
                return saved
            return _ok(
                {"task_id": tid, "room": room or None, "deleted": True},
                diagnosable=f"已删除任务 {tid}",
            )
        prev = dict(prev)
        prev["status"] = "cancelled"
        prev["updated_at"] = time.time()
        prev["last_note"] = "cancelled_by_delete"
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok(
            {"task_id": tid, "room": room or None, "deleted": False, "status": "cancelled"},
            diagnosable=f"任务 {tid} 已取消（仍留在本地库，可再清已结束）",
        )


def clear_room_tasks(
    room: str,
    *,
    mode: str = "closed",
) -> dict[str, Any]:
    """清理本房任务占用。

    mode=closed：只删已验收/已取消（群顶栏本来就不显示它们，但磁盘还在）
    mode=all：删本房全部任务（含进行中）
    mode=active：只删未结束的活跃任务
    """
    room = str(room or "").strip()
    mode = str(mode or "closed").strip().lower()
    if not room:
        return _err("need_room", "须指定房间 room")
    if mode not in ("closed", "all", "active"):
        return _err("invalid_mode", "mode 须为 closed / all / active")
    openish = {"open", "in_progress", "awaiting_human", "awaiting_review", "blocked"}
    closed = {"accepted", "cancelled"}
    removed: list[str] = []
    with _LOCK:
        cfg = load_tasks_cfg()
        for tid, row in list((cfg.get("tasks") or {}).items()):
            if not isinstance(row, dict):
                continue
            if str(row.get("room") or "") != room:
                continue
            st = str(row.get("status") or "open")
            if mode == "closed" and st not in closed:
                continue
            if mode == "active" and st not in openish:
                continue
            # mode=all：全删
            cfg["tasks"].pop(tid, None)
            removed.append(tid)
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
    tip = {
        "closed": f"已清除本房 {len(removed)} 条已结束任务",
        "all": f"已清除本房全部 {len(removed)} 条任务",
        "active": f"已清除本房 {len(removed)} 条活跃任务",
    }.get(mode, f"已清除 {len(removed)} 条")
    return _ok(
        {"room": room, "mode": mode, "removed": removed, "count": len(removed),
         "config_path": str(_TASKS_PATH)},
        diagnosable=tip,
    )


def add_task_artifact(
    task_id: str,
    *,
    summary: str,
    how_to_verify: str = "",
    from_seat_id: str = "",
    set_awaiting_review: bool = True,
    path: str = "",
    verify_cmd: str = "",
) -> dict[str, Any]:
    """登记产物。

    path/verify_cmd 不是装饰：验收必须绑定「看过的那一版」。
    只写摘要的话，closer 标 accepted 后文件再被改也无从察觉。
    """
    tid = str(task_id or "").strip()
    summary = str(summary or "").strip()
    if not tid or not summary:
        return _err("need_fields", "task_id 与 summary 必填")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        prev = dict(prev)
        arts = list(prev.get("artifacts") or []) if isinstance(prev.get("artifacts"), list) else []
        art_path = str(path or "").strip()
        arts.append({
            "artifact_id": f"a{len(arts) + 1}",
            "summary": summary[:800],
            "how_to_verify": str(how_to_verify or "")[:800],
            "path": art_path[:500],
            "verify_cmd": str(verify_cmd or "")[:500],
            "content_hash": _hash_file(art_path),
            "from_seat_id": str(from_seat_id or "")[:64],
            "at": time.time(),
        })
        prev["artifacts"] = arts[-20:]
        prev["updated_at"] = time.time()
        if set_awaiting_review and prev.get("status") in ("open", "in_progress"):
            prev["status"] = "awaiting_review"
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"task_id": tid, **prev}, diagnosable="已登记产物，待 closer 验收")


def verify_task_artifacts(task_id: str) -> dict[str, Any]:
    """重新计算产物文件哈希，检查「验收后是否被改动」。

    只对登记时带了 path 的产物有效；返回 drift 列表。
    """
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    row = (load_tasks_cfg().get("tasks") or {}).get(tid)
    if not isinstance(row, dict):
        return _err("not_found", f"任务不存在: {tid}")
    rows: list[dict[str, Any]] = []
    for a in row.get("artifacts") or []:
        if not isinstance(a, dict):
            continue
        p = str(a.get("path") or "")
        if not p:
            continue
        recorded = str(a.get("content_hash") or "")
        current = _hash_file(p)
        rows.append({
            "artifact_id": a.get("artifact_id"),
            "path": p,
            "recorded": recorded,
            "current": current,
            "drift": bool(recorded) and recorded != current,
            "missing": current == "",
        })
    drift = [r for r in rows if r["drift"] or r["missing"]]
    return _ok({
        "task_id": tid,
        "status": row.get("status"),
        "checked": rows,
        "drift": drift,
        "clean": not drift,
    })


def review_task(
    task_id: str,
    decision: str,
    *,
    actor_seat_id: str = "",
    note: str = "",
    room: str = "",
) -> dict[str, Any]:
    """closer/审查席验收钩子：accept 需产物或验收说明；reject 退回 in_progress。"""
    tid = str(task_id or "").strip()
    dec = str(decision or "").strip().lower()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    if dec in ("accepted", "pass", "approve"):
        dec = "accept"
    if dec in ("rejected", "fail", "return"):
        dec = "reject"
    if dec not in ("accept", "reject"):
        return _err("invalid_decision", "decision 须为 accept 或 reject")
    note = str(note or "").strip()
    actor = str(actor_seat_id or "").strip()
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        task_room = str(room or prev.get("room") or "")
        policy = load_mention_policy(task_room)
        closer_id = str(policy.get("closer_seat_id") or "")
        reviewer_id = str(policy.get("reviewer_seat_id") or "")
        role_ids = {x for x in (closer_id, reviewer_id) if x}
        if actor and role_ids:
            seat = (load_seats_cfg().get("seats") or {}).get(actor) or {}
            if actor not in role_ids and str(seat.get("slot") or "") != "lead":
                return _err("role_denied", "仅房间 closer / 审查席或 lead 可验收", task_id=tid)
        # 派活对象不得自己验收自己的产物 —— 规则里写着的约束必须在接口层拦，不能靠自觉。
        assignee = str(prev.get("assignee_seat_id") or "")
        if actor and assignee and actor == assignee:
            return _err("self_review_denied", "产物提交方不得自行验收，请由 closer/lead 验收", task_id=tid)
        prev = dict(prev)
        arts = prev.get("artifacts") if isinstance(prev.get("artifacts"), list) else []
        has_art = any(isinstance(a, dict) and str(a.get("summary") or "").strip() for a in arts)
        if dec == "accept":
            if not str(prev.get("acceptance") or "").strip():
                return _err("acceptance_required", "无验收标准不可验收；请先补 acceptance", task_id=tid)
            blockers = prev.get("blockers") if isinstance(prev.get("blockers"), list) else []
            if blockers and not note:
                return _err(
                    "blocker_present",
                    "任务仍有 blocker；解决后在 note 写验收说明再通过",
                    task_id=tid,
                )
            if not has_art and not note:
                return _err(
                    "evidence_required",
                    "验收前需先登记产物（task_add_artifact）或填写验收说明 note",
                    task_id=tid,
                )
            prev["status"] = "accepted"
        else:
            prev["status"] = "in_progress"
        reviews = list(prev.get("reviews") or []) if isinstance(prev.get("reviews"), list) else []
        rev = {
            "decision": dec,
            "note": note[:500],
            "actor_seat_id": actor[:64],
            "at": time.time(),
        }
        if dec == "accept" and arts:
            # 把「看的哪一版」钉进验收记录，事后可 verify_task_artifacts 查漂移
            last = arts[-1] if isinstance(arts[-1], dict) else {}
            rev["accepted_artifact_id"] = last.get("artifact_id")
            rev["accepted_hash"] = last.get("content_hash")
            rev["accepted_path"] = last.get("path")
        reviews.append(rev)
        prev["reviews"] = reviews[-20:]
        prev["last_review"] = rev
        prev["updated_at"] = time.time()
        if note:
            prev["last_note"] = note[:400]
        if actor:
            prev["last_actor_seat_id"] = actor[:64]
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok(
            {"task_id": tid, **prev},
            diagnosable=("已验收通过" if dec == "accept" else "已退回，等待返工"),
        )


def add_task_blocker(
    task_id: str,
    *,
    text: str,
    from_seat_id: str = "",
) -> dict[str, Any]:
    tid = str(task_id or "").strip()
    text = str(text or "").strip()
    if not tid or not text:
        return _err("need_fields", "task_id 与 text 必填")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        prev = dict(prev)
        bl = list(prev.get("blockers") or []) if isinstance(prev.get("blockers"), list) else []
        bl.append({
            "text": text[:500],
            "from_seat_id": str(from_seat_id or "")[:64],
            "at": time.time(),
        })
        prev["blockers"] = bl[-20:]
        prev["status"] = "blocked"
        prev["updated_at"] = time.time()
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"task_id": tid, **prev}, diagnosable="已记 blocker")


def clear_task_blocker(
    task_id: str,
    *,
    index: int | None = None,
    note: str = "",
    actor_seat_id: str = "",
    clear_all: bool = False,
) -> dict[str, Any]:
    """E1：人解阻。清掉一条/全部 blocker；清空且原为 blocked → in_progress。"""
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    note = str(note or "").strip()
    actor = str(actor_seat_id or "").strip()
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        prev = dict(prev)
        bl = list(prev.get("blockers") or []) if isinstance(prev.get("blockers"), list) else []
        if not bl:
            return _ok({"task_id": tid, **prev, "cleared": 0}, diagnosable="无 blocker 可清")
        cleared = 0
        if clear_all or index is None:
            cleared = len(bl)
            # 把解决说明钉进历史（保留最后几条 resolved 痕迹）
            resolved_hist = list(prev.get("resolved_blockers") or []) if isinstance(prev.get("resolved_blockers"), list) else []
            for b in bl:
                if isinstance(b, dict):
                    resolved_hist.append({
                        **b,
                        "resolved_at": time.time(),
                        "resolved_by": actor[:64],
                        "resolve_note": note[:300],
                    })
            prev["resolved_blockers"] = resolved_hist[-20:]
            bl = []
        else:
            try:
                i = int(index)
            except (TypeError, ValueError):
                return _err("bad_index", "index 须为整数")
            if i < 0 or i >= len(bl):
                return _err("bad_index", f"index 越界 0..{len(bl)-1}")
            gone = bl.pop(i)
            cleared = 1
            resolved_hist = list(prev.get("resolved_blockers") or []) if isinstance(prev.get("resolved_blockers"), list) else []
            if isinstance(gone, dict):
                resolved_hist.append({
                    **gone,
                    "resolved_at": time.time(),
                    "resolved_by": actor[:64],
                    "resolve_note": note[:300],
                })
            prev["resolved_blockers"] = resolved_hist[-20:]
        prev["blockers"] = bl
        if not bl and str(prev.get("status") or "") == "blocked":
            prev["status"] = "in_progress"
        if note:
            prev["last_note"] = note[:400]
        prev["last_actor_seat_id"] = actor[:64]
        prev["updated_at"] = time.time()
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok(
            {"task_id": tid, "cleared": cleared, **prev},
            diagnosable=f"已解除 {cleared} 条阻塞" + ("，任务恢复进行中" if prev.get("status") == "in_progress" else ""),
        )


def _norm_goal(s: str) -> str:
    return re.sub(r"\s+", "", str(s or "").strip().lower())


def _wants_force_new(text: str, force_new: bool) -> bool:
    if force_new:
        return True
    t = str(text or "")
    # 正文显式标记：新开任务 / 【新开】 / [parallel]
    return bool(re.search(r"(新开任务|【新开】|\[parallel\]|\[新开\])", t, re.I))


def open_task_from_mention(
    *,
    room: str,
    text: str,
    mentions: list[dict[str, Any]] | None = None,
    sender_seat_id: str = "",
    sender_name: str = "",
    force_new: bool = False,
) -> dict[str, Any]:
    """@ 专家派活时自动开/并任务线程。

    默认：同房同 assignee 合并。
    E1 并行：force_new / 正文含「新开任务」/ 新 goal 与已有任务 goal 不同 → 新开。
    """
    room = str(room or "").strip()
    if not room:
        return _ok({"created": False, "reason": "no_room"})
    mentions = list(mentions or [])
    brief = (parse_brief(text).get("output") or {})
    fields = brief.get("fields") or {}
    new_goal = str(fields.get("goal") or "").strip()
    expert = [
        m for m in mentions
        if str(m.get("slot") or "") in ("worker", "advisor", "reviewer")
    ]
    if not expert:
        return _ok({"created": False, "reason": "no_expert_target", "brief": brief})
    primary = expert[0]
    assignee_seat = str(primary.get("seat_id") or "")
    assignee_slot = str(primary.get("slot") or "")
    want_new = _wants_force_new(text, force_new)
    # 合并同房同 assignee 的开放任务（除非并行/新开）
    if not want_new:
        listed = list_tasks(room, limit=40)
        for t in (listed.get("output") or {}).get("tasks") or []:
            if str(t.get("status") or "") not in ("open", "in_progress", "blocked", "awaiting_review"):
                continue
            same_seat = assignee_seat and str(t.get("assignee_seat_id") or "") == assignee_seat
            same_slot = (not assignee_seat) and assignee_slot and str(t.get("assignee_slot") or "") == assignee_slot
            if not (same_seat or same_slot):
                continue
            old_goal = str(t.get("goal") or "").strip()
            # 两边都有 goal 且不同 → 并行新开，不合并
            if new_goal and old_goal and _norm_goal(new_goal) != _norm_goal(old_goal):
                continue
            merged = upsert_task(
                str(t.get("task_id") or ""),
                room=room,
                goal=str(fields.get("goal") or ""),
                scope=str(fields.get("scope") or ""),
                acceptance=str(fields.get("acceptance") or ""),
                forbidden=str(fields.get("forbidden") or ""),
                status="in_progress" if str(t.get("status")) == "open" else str(t.get("status")),
                assignee_seat_id=assignee_seat,
                assignee_slot=assignee_slot,
                source_text=text,
                sender_seat_id=sender_seat_id,
                sender_name=sender_name,
            )
            if merged.get("ok") and isinstance(merged.get("output"), dict):
                merged["output"] = {**merged["output"], "merged": True, "parallel": False}
            return merged
    created = upsert_task(
        "",
        room=room,
        goal=str(fields.get("goal") or "") or (text[:120] if text else ""),
        scope=str(fields.get("scope") or ""),
        acceptance=str(fields.get("acceptance") or ""),
        forbidden=str(fields.get("forbidden") or ""),
        status="open",
        assignee_seat_id=assignee_seat,
        assignee_slot=assignee_slot,
        source_text=text,
        sender_seat_id=sender_seat_id,
        sender_name=sender_name,
    )
    if created.get("ok") and isinstance(created.get("output"), dict):
        # parallel=true：显式新开，或因 goal 不同而未合并走到此处
        created["output"] = {
            **created["output"],
            "merged": False,
            "parallel": True,
            "force_new": bool(want_new),
        }
    return created

def request_human_gate(
    task_id: str,
    *,
    summary: str,
    question: str = "",
    actor_seat_id: str = "",
) -> dict[str, Any]:
    """领队请求人拍板：任务进入 awaiting_human，等人点「拍板」或带修改意见。"""
    tid = str(task_id or "").strip()
    summary = str(summary or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    if not summary:
        return _err("need_summary", "拍板摘要 summary 必填")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        prev = dict(prev)
        prev["status"] = "awaiting_human"
        prev["updated_at"] = time.time()
        prev["human_gate"] = {
            "summary": summary[:2000],
            "question": str(question or "请拍板：同意，或说明要改什么")[:400],
            "requested_at": time.time(),
            "requested_by": str(actor_seat_id or "")[:64],
            "decision": "",
            "note": "",
            "decided_at": 0,
        }
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok({"task_id": tid, **prev}, diagnosable="已等人拍板")


def human_decide(
    task_id: str,
    decision: str,
    *,
    note: str = "",
    actor_name: str = "",
) -> dict[str, Any]:
    """人拍板或要求修改。decision=approve|revise。"""
    tid = str(task_id or "").strip()
    dec = str(decision or "").strip().lower()
    if dec in ("ok", "yes", "同意", "拍板", "lgtm", "pass", "approved"):
        dec = "approve"
    if dec in ("no", "修改", "revise", "change", "reject_plan"):
        dec = "revise"
    if dec not in ("approve", "revise"):
        return _err("invalid_decision", "decision 须为 approve（拍板）或 revise（需修改）")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        if str(prev.get("status") or "") != "awaiting_human":
            return _err("not_awaiting_human", "任务不在等人拍板状态", task_id=tid)
        prev = dict(prev)
        gate = dict(prev.get("human_gate") or {}) if isinstance(prev.get("human_gate"), dict) else {}
        gate["decision"] = dec
        gate["note"] = str(note or "")[:800]
        gate["decided_at"] = time.time()
        gate["actor_name"] = str(actor_name or "")[:64]
        prev["human_gate"] = gate
        prev["status"] = "in_progress"
        prev["updated_at"] = time.time()
        prev["last_note"] = f"human_{dec}: {note}"[:400]
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        tip = "已拍板，领队继续" if dec == "approve" else "已记下修改意见，领队继续"
        return _ok({"task_id": tid, **prev}, diagnosable=tip)


def _mark_orchestration(task_id: str, kind: str = "lead") -> None:
    tid = str(task_id or "").strip()
    if not tid:
        return
    with _LOCK:
        cfg = load_tasks_cfg()
        row = cfg["tasks"].get(tid)
        if isinstance(row, dict):
            row = dict(row)
            row["orchestration"] = str(kind or "lead")[:32]
            cfg["tasks"][tid] = row
            save_tasks_cfg(cfg)


def open_lead_orchestration_task(
    *,
    room: str,
    text: str,
    lead_seat_id: str = "",
    sender_seat_id: str = "",
    sender_name: str = "",
) -> dict[str, Any]:
    """人对 @领队 说需求时开/并编排任务（两次交互的起点）。"""
    room = str(room or "").strip()
    if not room:
        return _ok({"created": False, "reason": "no_room"})
    brief = (parse_brief(text).get("output") or {})
    fields = brief.get("fields") or {}
    new_goal = str(fields.get("goal") or "").strip() or (str(text or "").strip()[:120])
    lead = str(lead_seat_id or "").strip()
    force_new = _wants_force_new(text, False)
    if not force_new:
        listed = list_tasks(room, limit=40)
        for t in (listed.get("output") or {}).get("tasks") or []:
            if str(t.get("status") or "") not in (
                "open", "in_progress", "awaiting_human", "awaiting_review", "blocked",
            ):
                continue
            if str(t.get("orchestration") or "") != "lead":
                continue
            if lead and str(t.get("assignee_seat_id") or "") and str(t.get("assignee_seat_id")) != lead:
                continue
            old_goal = str(t.get("goal") or "").strip()
            if new_goal and old_goal and _norm_goal(new_goal) != _norm_goal(old_goal):
                continue
            merged = upsert_task(
                str(t.get("task_id") or ""),
                room=room,
                goal=str(fields.get("goal") or "") or new_goal,
                scope=str(fields.get("scope") or ""),
                acceptance=str(fields.get("acceptance") or ""),
                forbidden=str(fields.get("forbidden") or ""),
                status="in_progress" if str(t.get("status")) == "awaiting_human"
                else ("in_progress" if str(t.get("status")) == "open" else str(t.get("status"))),
                assignee_seat_id=lead or str(t.get("assignee_seat_id") or ""),
                assignee_slot="lead",
                source_text=text,
                sender_seat_id=sender_seat_id,
                sender_name=sender_name,
            )
            if merged.get("ok") and isinstance(merged.get("output"), dict):
                tid = str(merged["output"].get("task_id") or "")
                _mark_orchestration(tid, "lead")
                merged["output"] = {**merged["output"], "merged": True, "orchestration": "lead"}
            return merged
    created = upsert_task(
        "",
        room=room,
        goal=new_goal,
        scope=str(fields.get("scope") or ""),
        acceptance=str(fields.get("acceptance") or ""),
        forbidden=str(fields.get("forbidden") or ""),
        status="in_progress",
        assignee_seat_id=lead,
        assignee_slot="lead",
        source_text=text,
        sender_seat_id=sender_seat_id,
        sender_name=sender_name,
    )
    if created.get("ok") and isinstance(created.get("output"), dict):
        tid = str(created["output"].get("task_id") or "")
        _mark_orchestration(tid, "lead")
        created["output"] = {
            **created["output"],
            "merged": False,
            "orchestration": "lead",
        }
    return created


def room_collab_status(room: str = "") -> dict[str, Any]:
    """房间协作快照：closer + 活跃任务（非看板）。"""
    room = str(room or "").strip()
    closer = resolve_room_closer(room).get("output") or {}
    policy = load_mention_policy(room)
    rp = resolve_room_pack(room)
    tasks_r = list_tasks(room, limit=30)
    tasks = (tasks_r.get("output") or {}).get("tasks") or []
    openish = {"open", "in_progress", "awaiting_human", "awaiting_review", "blocked"}
    active = [t for t in tasks if str(t.get("status") or "") in openish]
    by_status: dict[str, int] = {}
    artifacts_total = 0
    blockers_total = 0
    for t in active:
        st = str(t.get("status") or "open")
        by_status[st] = by_status.get(st, 0) + 1
        if isinstance(t.get("artifacts"), list):
            artifacts_total += len(t["artifacts"])
        if isinstance(t.get("blockers"), list):
            blockers_total += len(t["blockers"])
    return _ok({
        "room": room or None,
        "closer": closer,
        "reviewer_seat_id": str(policy.get("reviewer_seat_id") or ""),
        "pack_id": rp.get("pack_id"),
        "pack_source": rp.get("source"),
        "hub_pack_id": rp.get("hub_pack_id"),
        "mention_policy": {
            "lead_only_agent_dispatch": policy.get("lead_only_agent_dispatch"),
            "require_brief_on_dispatch": policy.get("require_brief_on_dispatch"),
            "reviewer_seat_id": policy.get("reviewer_seat_id"),
            "pack_id": policy.get("pack_id") or "",
        },
        "active_tasks": active[:20],
        "counts": by_status,
        "active_count": len(active),
        "awaiting_review_count": by_status.get("awaiting_review", 0),
        "blocked_count": by_status.get("blocked", 0),
        "artifacts_total": artifacts_total,
        "blockers_total": blockers_total,
    })


# ── Coding handoff (Slice 3t · context only, R4) ──────────────────────

_CODING_BRIEF_MAX = 6000
_CODING_BRIEF_ARTIFACTS = 5


def format_coding_brief(task: dict[str, Any] | None = None, *, task_id: str = "") -> dict[str, Any]:
    """SecureDM Task → markdown brief for a T3 coding draft (context only; not Task merge)."""
    tid = str(task_id or "").strip()
    row: dict[str, Any] | None = None
    if isinstance(task, dict) and task:
        row = dict(task)
        tid = tid or str(row.get("task_id") or "")
    elif tid:
        got = get_task(tid)
        if not got.get("ok"):
            return got
        out = got.get("output") if isinstance(got.get("output"), dict) else {}
        row = dict(out)
        tid = str(row.get("task_id") or tid)
    if not row:
        return _err("need_task", "缺少 task / task_id")
    tid = tid or str(row.get("task_id") or "")
    room = str(row.get("room") or "")
    goal = str(row.get("goal") or "").strip()
    scope = str(row.get("scope") or "").strip()
    acceptance = str(row.get("acceptance") or "").strip()
    forbidden = str(row.get("forbidden") or "").strip()
    source = str(row.get("source_text") or "").strip()
    status = str(row.get("status") or "")
    assignee = str(row.get("assignee_seat_id") or row.get("assignee_slot") or "")
    lines: list[str] = [
        "# SecureDM → coding brief",
        "",
        "Context handoff only (R4): review in T3, pick a model, then send.",
        "Do not treat this as the SecureDM Task lifecycle.",
        "",
        f"- task_id: `{tid or '(unknown)'}`",
        f"- room: `{room or '(unknown)'}`",
        f"- status: `{status or '(unknown)'}`",
    ]
    if assignee:
        lines.append(f"- assignee: `{assignee}`")
    lines.append("")
    lines.append("## Goal")
    lines.append(goal or source or "(empty)")
    if scope:
        lines.extend(["", "## Scope", scope])
    if acceptance:
        lines.extend(["", "## Acceptance", acceptance])
    if forbidden:
        lines.extend(["", "## Forbidden", forbidden])
    gate = row.get("human_gate") if isinstance(row.get("human_gate"), dict) else None
    if gate:
        lines.extend(["", "## Human gate"])
        if gate.get("summary"):
            lines.append(f"- summary: {str(gate.get('summary'))[:400]}")
        if gate.get("question"):
            lines.append(f"- question: {str(gate.get('question'))[:400]}")
        if gate.get("decision"):
            lines.append(f"- decision: {gate.get('decision')}")
        if gate.get("note"):
            lines.append(f"- note: {str(gate.get('note'))[:400]}")
    arts = row.get("artifacts") if isinstance(row.get("artifacts"), list) else []
    recent = [a for a in arts if isinstance(a, dict)][-_CODING_BRIEF_ARTIFACTS:]
    if recent:
        lines.extend(["", "## Artifacts (recent)"])
        for i, a in enumerate(recent, 1):
            summary = str(a.get("summary") or "").strip() or "(no summary)"
            how = str(a.get("how_to_verify") or "").strip()
            path = str(a.get("path") or "").strip()
            lines.append(f"{i}. {summary[:300]}")
            if how:
                lines.append(f"   - verify: {how[:200]}")
            if path:
                lines.append(f"   - path: `{path[:200]}`")
    blockers = row.get("blockers") if isinstance(row.get("blockers"), list) else []
    open_bl = [b for b in blockers if isinstance(b, dict) and not b.get("resolved")]
    if open_bl:
        lines.extend(["", "## Open blockers"])
        for b in open_bl[:5]:
            lines.append(f"- {str(b.get('text') or b.get('blocker') or '')[:200]}")
    lines.extend(
        [
            "",
            "## Footer",
            f"SecureDM deep-link ids: room=`{room}` task=`{tid}` (open in SecureDM pane, not this thread).",
        ]
    )
    brief = "\n".join(lines).strip() + "\n"
    truncated = False
    if len(brief) > _CODING_BRIEF_MAX:
        brief = brief[: _CODING_BRIEF_MAX - 40].rstrip() + "\n\n…(brief truncated)\n"
        truncated = True
    return _ok(
        {
            "task_id": tid,
            "room": room or None,
            "brief": brief,
            "chars": len(brief),
            "truncated": truncated,
        },
        diagnosable=f"coding brief {tid} ({len(brief)} chars)",
    )


def record_coding_handoff(task_id: str, *, kind: str = "coding_brief") -> dict[str, Any]:
    """Append a handoff audit row on the task (no thread id until T3 send)."""
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    with _LOCK:
        cfg = load_tasks_cfg()
        prev = cfg["tasks"].get(tid)
        if not isinstance(prev, dict):
            return _err("not_found", f"任务不存在: {tid}")
        prev = dict(prev)
        hops = list(prev.get("handoffs") or []) if isinstance(prev.get("handoffs"), list) else []
        hops.append(
            {
                "at": time.time(),
                "kind": str(kind or "coding_brief")[:32],
            }
        )
        prev["handoffs"] = hops[-20:]
        prev["updated_at"] = time.time()
        prev["last_note"] = "coding_handoff"
        cfg["tasks"][tid] = prev
        saved = save_tasks_cfg(cfg)
        if not saved.get("ok"):
            return saved
        return _ok(
            {"task_id": tid, "handoffs": prev["handoffs"], "status": prev.get("status")},
            diagnosable=f"recorded handoff on {tid}",
        )


def handoff_coding(task_id: str) -> dict[str, Any]:
    """Format brief + record handoff for UI one-shot (Slice 3t)."""
    tid = str(task_id or "").strip()
    if not tid:
        return _err("need_task_id", "缺少 task_id")
    brief_res = format_coding_brief(task_id=tid)
    if not brief_res.get("ok"):
        return brief_res
    rec = record_coding_handoff(tid)
    if not rec.get("ok"):
        return rec
    out = dict(brief_res.get("output") or {})
    out["handoff_recorded"] = True
    out["handoffs"] = (rec.get("output") or {}).get("handoffs") or []
    return _ok(out, diagnosable=brief_res.get("diagnosable") or f"handoff {tid}")
