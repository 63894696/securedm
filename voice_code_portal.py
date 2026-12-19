"""voice_code_portal.py — 内测发码站(个人微信/支付宝收款码)

正确流程(个人码无支付回调):
  1) 选套餐/支付方式 → 创建订单 + 出示收款码
  2) 用户点「我已付款」→ 订单进入「待确认」
  3) 发码二选一:
       - 人工: /admin 核对到账后点确认
       - 自动: 开启 auto_approve 后,延迟 N 秒无人拒绝则自动 mint(可随时关闭)
  4) 用户用订单号查询 / 页面轮询拿到 VX- 码 → 密信兑换

环境:
  VOICE_PORTAL_HOST / VOICE_PORTAL_PORT   默认 127.0.0.1:18821
  VOICE_PORTAL_ADMIN_TOKEN                管理确认必填(公网务必设置)
  VOICE_PORTAL_AUTO_APPROVE               1=默认开启自动发码(写入 cfg,可在 /admin 改)
  VOICE_PORTAL_AUTO_APPROVE_DELAY_SEC     默认延迟秒数(默认 120)
  VOICE_PORTAL_CFG / VOICE_BILLING_*      配置与账本

启动: python voice_code_portal.py
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import voice_billing as vb  # noqa: E402

HOST = os.environ.get("VOICE_PORTAL_HOST", "127.0.0.1")
PORT = int(os.environ.get("VOICE_PORTAL_PORT", "18821"))
ADMIN_TOKEN = os.environ.get("VOICE_PORTAL_ADMIN_TOKEN", "").strip()
CFG_PATH = Path(
    os.environ.get(
        "VOICE_PORTAL_CFG",
        str(Path.home() / ".local" / "share" / "aureon" / "voice_code_portal.json"),
    )
)
ASSETS = Path(os.environ.get("VOICE_PORTAL_ASSETS", str(CFG_PATH.parent / "voice_portal_assets")))
ORDERS_PATH = Path(
    os.environ.get(
        "VOICE_PORTAL_ORDERS",
        str(CFG_PATH.parent / "voice_portal_orders.json"),
    )
)
_LOCK = threading.RLock()
_RATE: dict[str, list[float]] = {}
_RATE_WINDOW = 60.0
_RATE_MAX = 20
# 同 IP 创建订单上限(滚动窗口);可用环境变量覆盖
ORDER_CREATE_IP_MAX = max(1, int(os.environ.get("VOICE_PORTAL_ORDER_IP_MAX", "5") or "5"))
ORDER_CREATE_IP_WINDOW = max(
    60.0,
    float(os.environ.get("VOICE_PORTAL_ORDER_IP_WINDOW", str(24 * 3600)) or (24 * 3600)),
)
_AUTO_STOP = threading.Event()


def _env_truthy(name: str, default: str = "0") -> bool:
    return (os.environ.get(name, default) or default).strip().lower() in ("1", "true", "yes", "on")


def _env_auto_delay_default() -> int:
    try:
        return max(0, int(os.environ.get("VOICE_PORTAL_AUTO_APPROVE_DELAY_SEC", "120") or "120"))
    except (TypeError, ValueError):
        return 120


def _default_promo_html(lang: str = "zh") -> str:
    """充值页专业宣传文案。lang=zh|en；可被 cfg.promo_html / promo_html_en 覆盖。"""
    n = ORDER_CREATE_IP_MAX
    if lang == "en":
        return (
            "<h2>End-to-End Encryption · Voice Minutes Top-Up</h2>"
            "<p>SecureDM uses our <strong>in-house Double Ratchet</strong> end-to-end encryption: "
            "session keys advance with every message, so relays and operators cannot decrypt "
            "calls or DMs—confidentiality is enforced at the protocol layer.</p>"
            "<p>Global nodes forward ciphertext only, with <strong>zero readable retention</strong>—"
            "no plaintext message store and no archivable cleartext sessions. Built for privacy "
            "and cross-border connectivity.</p>"
            "<p>Demand for voice, video, and group chat keeps rising. We <strong>do not run paid ads</strong>; "
            "savings go back to users through transparent pricing and <strong>exceptional value</strong>.</p>"
            f"<p>To protect everyday call quality for users worldwide, each network is limited to "
            f"<strong>{n} orders per 24 hours</strong>. Choose packages that match your real usage "
            "and combine them as needed—avoid burning quota on unused orders.</p>"
        )
    return (
        "<h2>端到端加密 · 语音时长充值</h2>"
        "<p>密信采用<strong>自研双棘轮（Double Ratchet）</strong>端到端加密：会话密钥随消息持续演进，"
        "中继与运营侧无法解密通话与私信内容，从协议层保护通信机密性。</p>"
        "<p>全球节点仅作密文转发，<strong>协议级零信息存留</strong>——"
        "不落库可读正文、不以明文存档会话，适合对隐私与跨境连通性并重的日常沟通。</p>"
        "<p>语音、视频与群聊需求持续走高。我们<strong>不投放商业广告</strong>，把成本让渡给用户，"
        "以透明计价提供<strong>超高性价比</strong>的加密通信体验。</p>"
        f"<p>为保障海内外用户日常通信质量与线路稳定，同一网络"
        f"<strong>每 24 小时限购 {n} 次</strong>下单机会。"
        "请按实际使用时长合理搭配套餐组合下单，避免无效占用额度。</p>"
    )


def _default_warning(lang: str = "zh", *, auto: bool = False) -> str:
    if lang == "en":
        if auto:
            return (
                "Payment: scan the personal WeChat/Alipay QR code, put the order ID in the payment note, "
                "then tap “I’ve paid”. Auto-issue is on — after a short delay this page shows your redeem "
                "code (you can also look it up by order ID)."
            )
        return (
            "Payment: scan the personal WeChat/Alipay QR code, put the order ID in the payment note, "
            "then tap “I’ve paid”. After an admin confirms the transfer, this page shows your redeem "
            "code automatically (you can also look it up by order ID)."
        )
    if auto:
        return (
            "付款说明：个人微信/支付宝收款码扫码时请在备注填写订单号，然后点「我已付款」。"
            "当前已开启自动发码：短时等待后本页会显示兑换码（也可凭订单号查询）。"
        )
    return (
        "付款说明：个人微信/支付宝收款码扫码时请在备注填写订单号，然后点「我已付款」。"
        "管理员核对到账并确认后，本页自动显示兑换码（也可凭订单号查询）。"
    )


def _default_cfg() -> dict[str, Any]:
    auto_on = _env_truthy("VOICE_PORTAL_AUTO_APPROVE", "0")
    return {
        "title": "密信语音 · 内测充值",
        "title_en": "SecureDM Voice · Beta Top-Up",
        "warning": _default_warning("zh", auto=auto_on),
        "warning_en": _default_warning("en", auto=auto_on),
        "promo_html": _default_promo_html("zh"),
        "promo_html_en": _default_promo_html("en"),
        # 无人值守:开启后 awaiting_review 过 delay 自动 mint(个人码无回调,靠限购控风险)
        "auto_approve": auto_on,
        "auto_approve_delay_sec": _env_auto_delay_default(),
        # None=不限价;设数字则超过该金额仍人工审
        "auto_approve_max_price_cny": None,
        # 对齐早期活动:兑换码有效期到年底(运行时用 days_until_campaign_end 覆盖更准)
        "code_days": None,
        "packages": [
            {"id": "p30", "label": "30 分钟", "label_en": "30 min", "minutes": 30, "price_cny": 1},
            {"id": "p120", "label": "2 小时", "label_en": "2 hours", "minutes": 120, "price_cny": 3},
            {"id": "p600", "label": "10 小时", "label_en": "10 hours", "minutes": 600, "price_cny": 10},
        ],
        "pay_methods": [
            {
                "id": "wechat",
                "label": "微信支付",
                "label_en": "WeChat Pay",
                "qr": "wechat_qr.png",
                "hint": "微信扫一扫；付款备注请填下方订单号",
                "hint_en": "Scan with WeChat; put the order ID in the payment note",
            },
            {
                "id": "alipay",
                "label": "支付宝",
                "label_en": "Alipay",
                "qr": "alipay_qr.png",
                "hint": "支付宝扫一扫；付款备注请填下方订单号",
                "hint_en": "Scan with Alipay; put the order ID in the payment note",
            },
        ],
    }


def load_cfg() -> dict[str, Any]:
    ASSETS.mkdir(parents=True, exist_ok=True)
    if not CFG_PATH.exists():
        CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        cfg = _default_cfg()
        CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        readme = ASSETS / "README.txt"
        if not readme.exists():
            readme.write_text(
                "收款码图片:\n  wechat_qr.png\n  alipay_qr.png\n",
                encoding="utf-8",
            )
        return cfg
    try:
        data = json.loads(CFG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            changed = False
            dflt = _default_cfg()
            warn = str(data.get("warning") or "")
            if ("直接发兑换码" in warn) or ("没有自动到账通知" in warn) or ("本页会自动显示兑换码" in warn):
                data["warning"] = dflt["warning"]
                changed = True
            if not str(data.get("warning_en") or "").strip():
                data["warning_en"] = dflt["warning_en"]
                changed = True
            if not str(data.get("title_en") or "").strip():
                data["title_en"] = dflt["title_en"]
                changed = True
            promo = str(data.get("promo_html") or "")
            if (not promo.strip()) or ("自研双棘轮" not in promo):
                data["promo_html"] = _default_promo_html("zh")
                changed = True
            elif f"限购 {ORDER_CREATE_IP_MAX} 次" not in promo and "限购" in promo:
                data["promo_html"] = _default_promo_html("zh")
                changed = True
            promo_en = str(data.get("promo_html_en") or "")
            if (not promo_en.strip()) or ("Double Ratchet" not in promo_en):
                data["promo_html_en"] = _default_promo_html("en")
                changed = True
            # 套餐/支付方式补 label_en / hint_en
            by_id = {str(p["id"]): p for p in dflt["packages"]}
            pkgs = data.get("packages") or []
            if isinstance(pkgs, list):
                for p in pkgs:
                    if not isinstance(p, dict):
                        continue
                    src = by_id.get(str(p.get("id")))
                    if src and not p.get("label_en"):
                        p["label_en"] = src["label_en"]
                        changed = True
            pay_by = {str(p["id"]): p for p in dflt["pay_methods"]}
            pays = data.get("pay_methods") or []
            if isinstance(pays, list):
                for p in pays:
                    if not isinstance(p, dict):
                        continue
                    src = pay_by.get(str(p.get("id")))
                    if src:
                        if not p.get("label_en"):
                            p["label_en"] = src["label_en"]
                            changed = True
                        if not p.get("hint_en"):
                            p["hint_en"] = src["hint_en"]
                            changed = True
            if "auto_approve" not in data:
                data["auto_approve"] = _env_truthy("VOICE_PORTAL_AUTO_APPROVE", "0")
                changed = True
            if "auto_approve_delay_sec" not in data:
                data["auto_approve_delay_sec"] = _env_auto_delay_default()
                changed = True
            if "auto_approve_max_price_cny" not in data:
                data["auto_approve_max_price_cny"] = None
                changed = True
            if changed:
                CFG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            return data
    except Exception:  # noqa: BLE001
        pass
    return _default_cfg()


def save_cfg(cfg: dict[str, Any]) -> None:
    CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = CFG_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(CFG_PATH)


def get_auto_approve_settings() -> dict[str, Any]:
    cfg = load_cfg()
    try:
        delay = max(0, int(cfg.get("auto_approve_delay_sec") if cfg.get("auto_approve_delay_sec") is not None else _env_auto_delay_default()))
    except (TypeError, ValueError):
        delay = _env_auto_delay_default()
    max_price = cfg.get("auto_approve_max_price_cny")
    try:
        max_price_f = float(max_price) if max_price is not None and str(max_price).strip() != "" else None
    except (TypeError, ValueError):
        max_price_f = None
    return {
        "enabled": bool(cfg.get("auto_approve")),
        "delay_sec": delay,
        "max_price_cny": max_price_f,
    }


def set_auto_approve_settings(
    admin_token: str,
    *,
    enabled: bool | None = None,
    delay_sec: int | None = None,
    max_price_cny: Any = None,
    clear_max_price: bool = False,
) -> dict[str, Any]:
    if not ADMIN_TOKEN or admin_token != ADMIN_TOKEN:
        return {"ok": False, "error": "unauthorized", "diagnosable": "管理员口令错误或未配置"}
    with _LOCK:
        cfg = load_cfg()
        if enabled is not None:
            cfg["auto_approve"] = bool(enabled)
        if delay_sec is not None:
            cfg["auto_approve_delay_sec"] = max(0, int(delay_sec))
        if clear_max_price:
            cfg["auto_approve_max_price_cny"] = None
        elif max_price_cny is not None and str(max_price_cny).strip() != "":
            cfg["auto_approve_max_price_cny"] = float(max_price_cny)
        # 同步对外说明文案口径
        auto_on = bool(cfg.get("auto_approve"))
        cfg["warning"] = _default_warning("zh", auto=auto_on)
        cfg["warning_en"] = _default_warning("en", auto=auto_on)
        save_cfg(cfg)
    return {"ok": True, "auto_approve": get_auto_approve_settings()}


def _load_orders() -> dict[str, Any]:
    if not ORDERS_PATH.exists():
        return {"orders": {}}
    try:
        data = json.loads(ORDERS_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("orders", {})
            return data
    except Exception:  # noqa: BLE001
        pass
    return {"orders": {}}


def _save_orders(data: dict[str, Any]) -> None:
    ORDERS_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = ORDERS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(ORDERS_PATH)


def _rate_ok(ip: str) -> bool:
    now = time.time()
    bucket = [t for t in _RATE.get(ip, []) if now - t < _RATE_WINDOW]
    if len(bucket) >= _RATE_MAX:
        _RATE[ip] = bucket
        return False
    bucket.append(now)
    _RATE[ip] = bucket
    return True


_LOOKUP_RATE: dict[str, list[float]] = {}
_LOOKUP_RATE_WINDOW = 60.0
_LOOKUP_RATE_MAX = 90   # 页面轮询约 15/min；留余量但挡批量枚举


def _lookup_rate_ok(ip: str) -> bool:
    now = time.time()
    bucket = [t for t in _LOOKUP_RATE.get(ip, []) if now - t < _LOOKUP_RATE_WINDOW]
    if len(bucket) >= _LOOKUP_RATE_MAX:
        _LOOKUP_RATE[ip] = bucket
        return False
    bucket.append(now)
    _LOOKUP_RATE[ip] = bucket
    return True


def _pkg(cfg: dict[str, Any], pid: str) -> dict[str, Any] | None:
    for p in cfg.get("packages") or []:
        if isinstance(p, dict) and str(p.get("id")) == pid:
            return p
    return None


def _status_diag(status: str, *, lang: str = "zh", reject_reason: str = "", auto: bool = False) -> str:
    st = str(status or "")
    if lang == "en":
        awaiting = (
            "Submitted. Auto-issue is on — your code will appear here shortly. Keep the order ID."
            if auto
            else "Submitted for review. After admin confirms payment, this page shows your code automatically. Keep the order ID."
        )
        return {
            "created": "Scan to pay, put the order ID in the note, then tap “I’ve paid”.",
            "awaiting_review": awaiting,
            "approved": "Payment confirmed. Copy the redeem code into SecureDM voice channel.",
            "rejected": "Order rejected: " + (reject_reason or "no reason given"),
        }.get(st, "")
    awaiting_zh = (
        "已提交。自动发码已开启，兑换码稍后会出现在本页；请保留订单号。"
        if auto
        else "已提交待确认。管理员核对到账后，本页会自动显示兑换码；请保留订单号。"
    )
    return {
        "created": "请扫码付款，备注填订单号，然后点「我已付款」。",
        "awaiting_review": awaiting_zh,
        "approved": "已确认到账，请复制兑换码到密信语音频道兑换。",
        "rejected": "订单已拒绝：" + (reject_reason or "未说明"),
    }.get(st, "")


def _public_order(o: dict[str, Any], *, lang: str = "zh") -> dict[str, Any]:
    reason = str(o.get("reject_reason") or "")
    auto = bool(get_auto_approve_settings().get("enabled"))
    return {
        "id": o.get("id"),
        "status": o.get("status"),
        "package_id": o.get("package_id"),
        "minutes": o.get("minutes"),
        "price_cny": o.get("price_cny"),
        "pay_method": o.get("pay_method"),
        "note": o.get("note"),
        "created_at": o.get("created_at"),
        "paid_at": o.get("paid_at"),
        "approved_at": o.get("approved_at"),
        "approved_by": o.get("approved_by"),
        "code": o.get("code") if o.get("status") == "approved" else None,
        "expires_days": o.get("expires_days"),
        "diagnosable": _status_diag(str(o.get("status") or ""), lang=lang, reject_reason=reason, auto=auto),
        "diagnosable_zh": _status_diag(str(o.get("status") or ""), lang="zh", reject_reason=reason, auto=auto),
        "diagnosable_en": _status_diag(str(o.get("status") or ""), lang="en", reject_reason=reason, auto=auto),
    }


def _normalize_ip(raw: str) -> str:
    ip = (raw or "").strip()[:64]
    return ip or "?"


def count_orders_for_ip(client_ip: str, *, now: float | None = None) -> int:
    """统计该 IP 在滚动窗口内已创建的订单数(含未付款/已拒绝)。"""
    ip = _normalize_ip(client_ip)
    if ip in ("?",):
        return 0
    t0 = float(now if now is not None else time.time())
    cutoff = t0 - ORDER_CREATE_IP_WINDOW
    with _LOCK:
        data = _load_orders()
        n = 0
        for o in data.get("orders", {}).values():
            if not isinstance(o, dict):
                continue
            if _normalize_ip(str(o.get("client_ip") or "")) != ip:
                continue
            if float(o.get("created_at") or 0) >= cutoff:
                n += 1
        return n


def create_order(
    package_id: str,
    pay_method: str,
    note: str = "",
    *,
    client_ip: str = "",
) -> dict[str, Any]:
    cfg = load_cfg()
    pkg = _pkg(cfg, package_id)
    if not pkg:
        return {"ok": False, "error": "bad_package", "diagnosable": "未知套餐"}
    methods = {str(m.get("id")) for m in (cfg.get("pay_methods") or []) if isinstance(m, dict)}
    if pay_method not in methods:
        return {"ok": False, "error": "bad_pay", "diagnosable": "未知支付方式"}
    ip = _normalize_ip(client_ip)
    now = time.time()
    with _LOCK:
        data = _load_orders()
        if ip not in ("?",):
            cutoff = now - ORDER_CREATE_IP_WINDOW
            used = 0
            for o in data.get("orders", {}).values():
                if not isinstance(o, dict):
                    continue
                if _normalize_ip(str(o.get("client_ip") or "")) != ip:
                    continue
                if float(o.get("created_at") or 0) >= cutoff:
                    used += 1
            if used >= ORDER_CREATE_IP_MAX:
                return {
                    "ok": False,
                    "error": "order_ip_limited",
                    "diagnosable": (
                        f"同一网络 24 小时内最多下单 {ORDER_CREATE_IP_MAX} 次，"
                        f"已达上限。请稍后再试或凭已有订单号查询。"
                    ),
                    "diagnosable_en": (
                        f"This network may place at most {ORDER_CREATE_IP_MAX} orders "
                        f"per 24 hours. Limit reached—try later or look up an existing order ID."
                    ),
                    "limit": ORDER_CREATE_IP_MAX,
                    "used": used,
                    "window_hours": round(ORDER_CREATE_IP_WINDOW / 3600.0, 2),
                }
        oid = "VO" + secrets.token_hex(8).upper()   # 64-bit 熵(原 4 字节可被枚举)
        days = cfg.get("code_days")
        try:
            days_i = int(days) if days is not None else vb.days_until_campaign_end()
        except (TypeError, ValueError):
            days_i = vb.days_until_campaign_end()
        # 早期活动:兑换码至少覆盖到年底活动截止(旧 cfg 写 30 天也会被抬高)
        days_i = max(days_i, vb.days_until_campaign_end())
        order = {
            "id": oid,
            "status": "created",
            "package_id": package_id,
            "minutes": int(pkg.get("minutes") or 0),
            "price_cny": pkg.get("price_cny"),
            "pay_method": pay_method,
            "note": (note or "")[:64],
            "created_at": now,
            "paid_at": None,
            "approved_at": None,
            "code": None,
            "expires_days": days_i,
            "client_ip": ip,
        }
        data["orders"][oid] = order
        _save_orders(data)
    return {"ok": True, "order": _public_order(order)}


def _price_ok_for_auto(o: dict[str, Any], max_price: float | None) -> bool:
    if max_price is None:
        return True
    try:
        return float(o.get("price_cny") or 0) <= float(max_price)
    except (TypeError, ValueError):
        return False


def _mint_into_order(o: dict[str, Any], *, approved_by: str) -> None:
    """持锁调用:给订单 mint 并标 approved。已有码则幂等返回。"""
    if o.get("status") == "approved" and o.get("code"):
        return
    minutes = int(o.get("minutes") or 0)
    if minutes <= 0:
        raise ValueError("bad_minutes")
    days = o.get("expires_days")
    try:
        days_i = int(days) if days is not None else vb.days_until_campaign_end()
    except (TypeError, ValueError):
        days_i = vb.days_until_campaign_end()
    days_i = max(days_i, vb.days_until_campaign_end())
    who = (approved_by or "admin").strip()[:32] or "admin"
    codes = vb.mint_codes(
        minutes,
        1,
        note=f"portal-{who}:{o.get('id')}:{o.get('pay_method')}:{o.get('note')}",
        days=days_i,
    )
    o["code"] = codes[0]
    o["status"] = "approved"
    o["approved_at"] = time.time()
    o["approved_by"] = who
    if not o.get("paid_at"):
        o["paid_at"] = o["approved_at"]


def mark_paid(order_id: str) -> dict[str, Any]:
    auto = get_auto_approve_settings()
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        if o.get("status") == "approved":
            return {"ok": True, "order": _public_order(o)}
        if o.get("status") == "rejected":
            return {"ok": False, "error": "rejected", "diagnosable": _public_order(o)["diagnosable"]}
        o["status"] = "awaiting_review"
        o["paid_at"] = time.time()
        # 延迟 0 且金额在自动额度内 → 立即发码
        if (
            auto.get("enabled")
            and int(auto.get("delay_sec") or 0) <= 0
            and _price_ok_for_auto(o, auto.get("max_price_cny"))
        ):
            try:
                _mint_into_order(o, approved_by="auto")
            except Exception as e:  # noqa: BLE001
                _save_orders(data)
                return {
                    "ok": False,
                    "error": "auto_mint_failed",
                    "diagnosable": f"自动发码失败: {e!r}",
                }
            _save_orders(data)
            return {
                "ok": True,
                "order": _public_order(o),
                "diagnosable": "已自动发码。",
                "diagnosable_en": "Code issued automatically.",
            }
        _save_orders(data)
        diag = (
            "已提交。自动发码开启中，稍后本页显示兑换码。"
            if auto.get("enabled")
            else "未发码。等待管理员确认到账。"
        )
        return {
            "ok": True,
            "order": _public_order(o),
            "diagnosable": diag,
        }


def get_order(order_id: str) -> dict[str, Any]:
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        return {"ok": True, "order": _public_order(o)}


def list_pending(*, include_created: bool = False) -> list[dict[str, Any]]:
    """默认只返回 awaiting_review(用户已点「我已付款」)。
    include_created=True 时附带未付款 created(兼容旧审核习惯)。"""
    want = {"awaiting_review"}
    if include_created:
        want.add("created")
    with _LOCK:
        data = _load_orders()
        rows = []
        for o in data["orders"].values():
            if isinstance(o, dict) and o.get("status") in want:
                rows.append(_public_order(o))
        # 待确认优先按 paid_at,其次 created_at
        rows.sort(
            key=lambda x: float(x.get("paid_at") or x.get("created_at") or 0),
            reverse=True,
        )
        return rows


def approve_order(order_id: str, admin_token: str) -> dict[str, Any]:
    if not ADMIN_TOKEN:
        return {
            "ok": False,
            "error": "admin_token_unset",
            "diagnosable": "服务器未设置 VOICE_PORTAL_ADMIN_TOKEN，拒绝确认",
        }
    if admin_token != ADMIN_TOKEN:
        return {"ok": False, "error": "unauthorized", "diagnosable": "管理员口令错误"}
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        if o.get("status") == "approved" and o.get("code"):
            return {"ok": True, "order": _public_order(o)}
        try:
            _mint_into_order(o, approved_by="admin")
        except ValueError:
            return {"ok": False, "error": "bad_minutes"}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": "mint_failed", "diagnosable": f"发码失败: {e!r}"}
        _save_orders(data)
        return {"ok": True, "order": _public_order(o)}


def _auto_approve_tick() -> int:
    """扫描可自动发码的 awaiting_review。返回本次发码数。"""
    auto = get_auto_approve_settings()
    if not auto.get("enabled"):
        return 0
    delay = int(auto.get("delay_sec") or 0)
    max_price = auto.get("max_price_cny")
    now = time.time()
    minted = 0
    with _LOCK:
        data = _load_orders()
        dirty = False
        for o in data.get("orders", {}).values():
            if not isinstance(o, dict):
                continue
            if o.get("status") != "awaiting_review":
                continue
            paid_at = float(o.get("paid_at") or 0)
            if paid_at <= 0 or now < paid_at + delay:
                continue
            if not _price_ok_for_auto(o, max_price):
                continue
            try:
                _mint_into_order(o, approved_by="auto")
                minted += 1
                dirty = True
            except Exception as e:  # noqa: BLE001
                print(f"[auto_approve] mint fail {o.get('id')}: {e!r}")
        if dirty:
            _save_orders(data)
    return minted


def _auto_approve_loop() -> None:
    while not _AUTO_STOP.wait(10.0):
        try:
            n = _auto_approve_tick()
            if n:
                print(f"[auto_approve] minted {n} order(s)")
        except Exception as e:  # noqa: BLE001
            print(f"[auto_approve] tick error: {e!r}")


def reject_order(order_id: str, admin_token: str, reason: str = "") -> dict[str, Any]:
    if not ADMIN_TOKEN or admin_token != ADMIN_TOKEN:
        return {"ok": False, "error": "unauthorized", "diagnosable": "管理员口令错误或未配置"}
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found"}
        o["status"] = "rejected"
        o["reject_reason"] = (reason or "未确认到账")[:120]
        _save_orders(data)
        return {"ok": True, "order": _public_order(o)}


_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--bg:#f4f1ea;--ink:#1c1917;--mut:#78716c;--line:#d6d3d1;--acc:#0f766e;--bad:#b91c1c;--card:#fffefb}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:
  radial-gradient(1200px 600px at 10% -10%,#dce8e4 0%,transparent 55%),
  radial-gradient(900px 500px at 100% 0%,#e8dfd2 0%,transparent 50%),var(--bg);color:var(--ink)}
main{max-width:720px;margin:0 auto;padding:28px 18px 48px}
h1{font-size:1.55rem;margin:0 0 8px}
.promo{margin:14px 0 18px;padding:16px 18px;border-radius:14px;border:1px solid rgba(15,118,110,.22);
  background:linear-gradient(165deg,rgba(255,254,251,.96),rgba(220,232,228,.55));line-height:1.65;font-size:13.5px;color:#292524}
.promo h2{margin:0 0 10px;font-size:1.05rem;font-weight:700;color:#134e4a;letter-spacing:.02em}
.promo p{margin:0 0 10px}
.promo p:last-child{margin-bottom:0}
.promo strong{color:#0f766e;font-weight:650}
.warn{background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;padding:12px 14px;border-radius:10px;font-size:13px;line-height:1.5;margin:0 0 16px}
.row{display:flex;flex-wrap:wrap;gap:10px;margin:10px 0}
.pkg,.pay{border:1px solid var(--line);background:var(--card);border-radius:12px;padding:12px 14px;cursor:pointer;min-width:140px}
.pkg.on,.pay.on{border-color:var(--acc);box-shadow:0 0 0 2px rgba(15,118,110,.15)}
.pkg b,.pay b{display:block;font-size:15px}
.pkg span,.pay span{font-size:12px;color:var(--mut)}
.panel{margin-top:16px;padding:16px;border:1px solid var(--line);border-radius:14px;background:var(--card);display:none}
.panel.show{display:block}
.panel img{max-width:240px;width:100%;border-radius:8px;border:1px solid var(--line);background:#fff}
.hint{font-size:13px;color:var(--mut);margin-top:8px;line-height:1.45}
label{display:block;font-size:12px;color:var(--mut);margin:12px 0 4px}
input,button{font:inherit}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:#fff}
button{margin-top:12px;width:100%;padding:12px;border:none;border-radius:10px;background:var(--acc);color:#fff;font-weight:600;cursor:pointer}
button.sec{background:#fff;color:var(--ink);border:1px solid var(--line)}
button:disabled{opacity:.5;cursor:not-allowed}
.oid{font-size:1.2rem;font-weight:700;letter-spacing:.04em;margin:8px 0}
.out{margin-top:14px;padding:12px;border-radius:10px;background:#f5f5f4;font-size:13px;line-height:1.5;display:none}
.out.ok{background:#ecfdf5;border:1px solid #a7f3d0}
.out.err{background:#fef2f2;border:1px solid #fecaca;color:var(--bad)}
.code{font-size:1.25rem;font-weight:700;margin:6px 0;word-break:break-all}
.foot{margin-top:28px;font-size:12px;color:var(--mut);line-height:1.5}
.langbar{display:flex;justify-content:flex-end;gap:6px;margin:0 0 8px}
.langbar button{margin:0;width:auto;padding:6px 12px;font-size:12px;font-weight:600;border-radius:999px;border:1px solid var(--line);background:#fff;color:var(--mut)}
.langbar button.on{background:var(--acc);border-color:var(--acc);color:#fff}
</style>
</head>
<body>
<main>
  <div class="langbar">
    <button type="button" id="langZh" onclick="setLang('zh')">中文</button>
    <button type="button" id="langEn" onclick="setLang('en')">English</button>
  </div>
  <h1 id="pageTitle"></h1>
  <section class="promo" id="promo"></section>
  <div class="warn" id="warn"></div>
  <div style="font-size:13px;margin:0 0 12px"><a id="dlLink" href="https://dm.babelspan.com/" style="color:var(--acc);font-weight:600"></a><span id="dlHint" style="color:var(--mut)"></span></div>
  <div id="webEntries" style="font-size:13px;margin:0 0 14px;display:flex;flex-wrap:wrap;gap:8px"></div>
  <div id="steps" style="font-size:13px;color:var(--mut)"></div>
  <div id="labPkg" style="margin-top:16px;font-size:13px;font-weight:600"></div>
  <div class="row" id="pkgs"></div>
  <div id="labPay" style="font-size:13px;font-weight:600"></div>
  <div class="row" id="pays"></div>
  <label id="labNote"></label>
  <input id="note" maxlength="64">
  <button type="button" id="btnCreate" class="sec"></button>
  <div class="panel" id="payPanel">
    <div id="labOid"></div>
    <div class="oid" id="oid"></div>
    <img id="qrImg" alt="QR">
    <div class="hint" id="qrHint"></div>
    <button type="button" id="btnPaid"></button>
    <button type="button" id="btnPoll" class="sec"></button>
  </div>
  <div class="out" id="out"></div>
  <div class="foot"><span id="labLookup"></span>
    <input id="lookup" style="margin-top:6px">
    <button type="button" id="btnLookup" class="sec"></button>
  </div>
</main>
<script>
const CFG=__CFG__;
const BASE=__BASE__;
const UI={
  zh:{
    download:'打开密信网页入口', downloadHint:' · 浏览器即用，无需安装包',
    openPc:'电脑端打开', openPad:'平板端打开',
    steps:'①选套餐 ②选支付并生成订单 ③扫码付款(备注填订单号) ④点「我已付款」 ⑤管理员后台确认后本页自动出码',
    packages:'套餐', pay:'支付方式', note:'付款备注 / 昵称（可选）', notePh:'方便人工对账',
    create:'生成订单并显示收款码', oidLab:'订单号（付款备注请填这个）',
    paid:'我已付款（提交待确认）', poll:'查询发码状态',
    lookup:'已有订单？直接查询：', lookupPh:'订单号 VOxxxxxxxxxxxxxxxx', lookupBtn:'查询',
    personalQr:'个人收款码', minutesUnit:'分钟',
    needPick:'请先选择套餐和支付方式', needOid:'请输入订单号',
    confirmed:'已确认到账', copyCode:'复制兑换码', copied:'已复制',
    pasteHint:'粘贴到密信语音频道兑换 · ', minUnit:' 分钟',
    pendingPoll:' · 本页约每 4 秒自动查询', orderLab:'订单 ',
    queryFail:'查询失败', queryErr:'查询异常: ', awaiting:'待确认', rejected:'已拒绝', payScan:'请扫码付款',
    qrAlt:'收款码'
  },
  en:{
    download:'Open SecureDM web entry', downloadHint:' · Browser only — no install package',
    openPc:'Open on PC', openPad:'Open on tablet',
    steps:'1) Choose a package  2) Choose payment & create order  3) Pay (note = order ID)  4) Tap “I’ve paid”  5) Code appears here after admin confirms',
    packages:'Packages', pay:'Payment method', note:'Payment note / nickname (optional)', notePh:'Helps manual reconciliation',
    create:'Create order & show QR code', oidLab:'Order ID (put this in the payment note)',
    paid:'I’ve paid (submit for review)', poll:'Check code status',
    lookup:'Already have an order? Look up:', lookupPh:'Order ID VOxxxxxxxxxxxxxxxx', lookupBtn:'Look up',
    personalQr:'Personal QR code', minutesUnit:'min',
    needPick:'Please select a package and payment method first', needOid:'Enter an order ID',
    confirmed:'Payment confirmed', copyCode:'Copy redeem code', copied:'Copied',
    pasteHint:'Paste into SecureDM voice channel · ', minUnit:' min',
    pendingPoll:' · This page refreshes about every 4s', orderLab:'Order ',
    queryFail:'Lookup failed', queryErr:'Lookup error: ', awaiting:'Pending review', rejected:'Rejected', payScan:'Please scan to pay',
    qrAlt:'Payment QR'
  }
};
let lang='zh', pkgId=null, payId=null, orderId=null, timer=null, lastOrder=null;
const pkgs=document.getElementById('pkgs');
const pays=document.getElementById('pays');
const out=document.getElementById('out');
try{ const s=localStorage.getItem('voice_portal_lang'); if(s==='en'||s==='zh') lang=s;
  else if((navigator.language||'').toLowerCase().startsWith('en')) lang='en';
}catch(e){}
function t(k){ return (UI[lang]||UI.zh)[k]||(UI.zh[k]||k); }
function show(msg, ok){ out.style.display='block'; out.className='out '+(ok===true?'ok':ok===false?'err':''); out.innerHTML=msg; }
function esc(s){ return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function copyText(v){
  v=String(v||''); if(!v) return;
  if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(v).catch(()=>{}); return; }
  const ta=document.createElement('textarea'); ta.value=v; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); }catch(e){} ta.remove();
}
function orderDiag(o){
  if(!o) return '';
  if(lang==='en') return o.diagnosable_en||o.diagnosable||'';
  return o.diagnosable_zh||o.diagnosable||'';
}
function errText(j){
  if(!j) return '';
  if(lang==='en' && j.diagnosable_en) return j.diagnosable_en;
  return j.diagnosable||j.error||'';
}
function codeBlock(code, minutes){
  return '<div>'+esc(t('confirmed'))+'</div><div class="code" id="vxCode">'+esc(code)+'</div>'
    +'<button type="button" id="btnCopyCode" class="sec" style="margin-top:8px;width:auto;padding:8px 14px">'+esc(t('copyCode'))+'</button>'
    +'<div class="hint">'+esc(t('pasteHint'))+esc(minutes)+esc(t('minUnit'))+'</div>';
}
function bindCopy(){
  const btn=document.getElementById('btnCopyCode');
  const el=document.getElementById('vxCode');
  if(btn&&el) btn.onclick=()=>{ copyText(el.textContent||''); btn.textContent=t('copied'); setTimeout(()=>{btn.textContent=t('copyCode');},1200); };
}
function startPoll(){ if(timer){ clearInterval(timer); timer=null; } timer=setInterval(poll, 4000); }
function pkgLabel(p){ return (lang==='en' && p.label_en) ? p.label_en : (p.label||p.id); }
function payLabel(p){ return (lang==='en' && p.label_en) ? p.label_en : (p.label||p.id); }
function payHint(p){ return (lang==='en' && p.hint_en) ? p.hint_en : (p.hint||''); }
function renderChoices(){
  pkgs.innerHTML=''; pays.innerHTML='';
  (CFG.packages||[]).forEach(p=>{
    const d=document.createElement('div'); d.className='pkg'+(pkgId===p.id?' on':'');
    d.innerHTML='<b>'+esc(pkgLabel(p))+'</b><span>¥'+esc(p.price_cny)+' · '+esc(p.minutes)+' '+esc(t('minutesUnit'))+'</span>';
    d.onclick=()=>{ pkgId=p.id; renderChoices(); };
    pkgs.appendChild(d);
  });
  (CFG.pay_methods||[]).forEach(p=>{
    const d=document.createElement('div'); d.className='pay'+(payId===p.id?' on':'');
    d.innerHTML='<b>'+esc(payLabel(p))+'</b><span>'+esc(t('personalQr'))+'</span>';
    d.onclick=()=>{ payId=p.id; renderChoices(); };
    pays.appendChild(d);
  });
}
function applyStatic(){
  document.documentElement.lang = lang==='en' ? 'en' : 'zh-CN';
  document.getElementById('langZh').classList.toggle('on', lang==='zh');
  document.getElementById('langEn').classList.toggle('on', lang==='en');
  document.getElementById('pageTitle').textContent = (lang==='en' ? (CFG.title_en||CFG.title) : CFG.title) || '';
  document.title = document.getElementById('pageTitle').textContent;
  document.getElementById('promo').innerHTML = (lang==='en' ? (CFG.promo_html_en||CFG.promo_html) : CFG.promo_html) || '';
  document.getElementById('warn').textContent = (lang==='en' ? (CFG.warning_en||CFG.warning) : CFG.warning) || '';
  document.getElementById('dlLink').textContent = t('download');
  document.getElementById('dlHint').textContent = t('downloadHint');
  const we=document.getElementById('webEntries');
  if(we){
    // 2026-12-19：公网托管 Web UI 已整体下线（隐私优先：不再公开暴露本机 hub 的 web 入口）。
    // 桌面/移动端请用客户端（本机 Web 仅 127.0.0.1 / 应用壳内）。
    we.innerHTML='';
    we.style.display='none';
  }
  document.getElementById('steps').textContent = t('steps');
  document.getElementById('labPkg').textContent = t('packages');
  document.getElementById('labPay').textContent = t('pay');
  document.getElementById('labNote').textContent = t('note');
  document.getElementById('note').placeholder = t('notePh');
  document.getElementById('btnCreate').textContent = t('create');
  document.getElementById('labOid').textContent = t('oidLab');
  document.getElementById('btnPaid').textContent = t('paid');
  document.getElementById('btnPoll').textContent = t('poll');
  document.getElementById('labLookup').textContent = t('lookup');
  document.getElementById('lookup').placeholder = t('lookupPh');
  document.getElementById('btnLookup').textContent = t('lookupBtn');
  document.getElementById('qrImg').alt = t('qrAlt');
  renderChoices();
  if(lastOrder) renderOrder(lastOrder);
}
function setLang(l){ lang=(l==='en')?'en':'zh'; try{ localStorage.setItem('voice_portal_lang', lang); }catch(e){} applyStatic(); }
function renderOrder(o){
  if(!o) return;
  lastOrder=o; orderId=o.id;
  document.getElementById('oid').textContent=o.id;
  const m=(CFG.pay_methods||[]).find(x=>x.id===o.pay_method);
  if(m){
    document.getElementById('qrImg').src=BASE+'assets/'+encodeURIComponent(m.qr)+'?t='+Date.now();
    document.getElementById('qrHint').textContent=payHint(m);
  }
  document.getElementById('payPanel').classList.add('show');
  if(o.status==='approved' && o.code){
    show(codeBlock(o.code, o.minutes), true); bindCopy();
    if(timer){ clearInterval(timer); timer=null; }
  }else if(o.status==='awaiting_review'){
    show(esc(orderDiag(o)||t('awaiting'))+'<div class="hint">'+esc(t('orderLab')+o.id)+esc(t('pendingPoll'))+'</div>', null);
  }else if(o.status==='rejected'){
    show(esc(orderDiag(o)||t('rejected')), false);
    if(timer){ clearInterval(timer); timer=null; }
  }else{
    show(esc(orderDiag(o)||t('payScan')), null);
  }
}
async function api(path, body){
  const opt=body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{};
  const r=await fetch(BASE+path.replace(/^\//,''), opt);
  return r.json();
}
document.getElementById('btnCreate').onclick=async()=>{
  if(!pkgId||!payId){ show(esc(t('needPick')), false); return; }
  const j=await api('api/order/create',{package_id:pkgId,pay_method:payId,note:document.getElementById('note').value||''});
  if(!j.ok){ show(esc(errText(j)), false); return; }
  renderOrder(j.order);
};
document.getElementById('btnPaid').onclick=async()=>{
  if(!orderId) return;
  const j=await api('api/order/paid',{order_id:orderId});
  if(!j.ok){ show(esc(errText(j)), false); return; }
  renderOrder(j.order); startPoll();
};
async function poll(){
  if(!orderId) return;
  const j=await api('api/order?id='+encodeURIComponent(orderId));
  if(j.ok) renderOrder(j.order);
}
document.getElementById('btnPoll').onclick=poll;
document.getElementById('btnLookup').onclick=async()=>{
  orderId=(document.getElementById('lookup').value||'').trim().toUpperCase();
  if(!orderId){ show(esc(t('needOid')), false); return; }
  try{
    const j=await api('api/order?id='+encodeURIComponent(orderId));
    if(!j.ok){ show(esc((j.error||t('queryFail'))+' — '+errText(j)), false); return; }
    renderOrder(j.order);
    document.getElementById('payPanel').classList.add('show');
    if(j.order && j.order.status==='awaiting_review') startPoll();
  }catch(e){ show(esc(t('queryErr')+e), false); }
};
applyStatic();
</script>
</body></html>
"""

_ADMIN = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>发码站管理</title>
<style>
body{font-family:sans-serif;max-width:860px;margin:24px auto;padding:0 16px 40px;background:#fafaf9;color:#1c1917}
.card{border:1px solid #d6d3d1;border-radius:12px;padding:14px;margin:10px 0;background:#fff}
.card.done{border-color:#a7f3d0;background:#ecfdf5}
.card.err{border-color:#fecaca;background:#fef2f2}
.bar{display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;margin:12px 0 8px}
button{margin-right:8px;padding:8px 12px;border-radius:8px;border:1px solid #0f766e;background:#0f766e;color:#fff;cursor:pointer}
button.sec{background:#fff;color:#1c1917;border-color:#d6d3d1}
button:disabled{opacity:.55;cursor:default}
input[type=password],input[type=text]{padding:8px;width:100%;max-width:360px;margin:6px 0;border:1px solid #d6d3d1;border-radius:8px}
.mut{color:#78716c;font-size:13px}
.stat{font-size:14px;font-weight:600}
code{background:#f5f5f4;padding:2px 6px;border-radius:4px;word-break:break-all}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:8px}
.msg{font-size:13px;margin-top:8px}
label.chk{font-size:13px;display:inline-flex;align-items:center;gap:6px;cursor:pointer}
</style></head><body>
<h1>内测发码 · 审核台</h1>
<p class="mut">核对微信/支付宝到账（金额 + 备注订单号）后点「确认发码」。离开时可开「自动发码」：用户点「我已付款」后延迟发码（个人码无到账回调，靠限购控风险；随时可关）。</p>
<label>管理员口令</label><br>
<input id="tok" type="password" placeholder="VOICE_PORTAL_ADMIN_TOKEN" autocomplete="current-password">
<div class="bar">
  <button type="button" id="reload">立即刷新</button>
  <label class="chk"><input type="checkbox" id="auto" checked> 每 5 秒自动刷新</label>
  <label class="chk"><input type="checkbox" id="incCreated"> 含未付款 created</label>
  <label class="chk"><input type="checkbox" id="mute"> 静音</label>
  <span class="stat" id="stat">待确认 —</span>
  <span class="mut" id="synced">尚未刷新</span>
</div>
<div class="card" style="margin-top:8px">
  <div class="stat">无人值守 · 自动发码</div>
  <div class="row" style="margin-top:8px">
    <label class="chk"><input type="checkbox" id="autoAppr"> 开启自动发码</label>
    <label class="mut">延迟 <input id="autoDelay" type="number" min="0" step="10" value="120" style="width:88px;padding:6px;border:1px solid #d6d3d1;border-radius:8px"> 秒</label>
    <label class="mut">金额上限 ¥ <input id="autoMax" type="number" min="0" step="1" placeholder="不限" style="width:88px;padding:6px;border:1px solid #d6d3d1;border-radius:8px"></label>
    <button type="button" id="saveAuto">保存自动规则</button>
  </div>
  <div class="msg mut" id="autoMsg">保存后立即生效，无需重启服务。</div>
</div>
<div id="list"></div>
<script>
const BASE=__BASE__;
const LS_TOK='voice_portal_admin_tok';
const LS_MUTE='voice_portal_admin_mute';
const LS_INC='voice_portal_admin_inc';
let lastCount=null, timer=null, busy=false;
const tokEl=document.getElementById('tok');
const listEl=document.getElementById('list');
const autoEl=document.getElementById('auto');
const incEl=document.getElementById('incCreated');
const muteEl=document.getElementById('mute');
const autoApprEl=document.getElementById('autoAppr');
const autoDelayEl=document.getElementById('autoDelay');
const autoMaxEl=document.getElementById('autoMax');
const autoMsgEl=document.getElementById('autoMsg');
try{ tokEl.value=localStorage.getItem(LS_TOK)||''; }catch(e){}
try{ muteEl.checked=localStorage.getItem(LS_MUTE)==='1'; }catch(e){}
try{ incEl.checked=localStorage.getItem(LS_INC)==='1'; }catch(e){}
function saveTok(){ try{ localStorage.setItem(LS_TOK, tokEl.value.trim()); }catch(e){} }
function savePrefs(){
  try{ localStorage.setItem(LS_MUTE, muteEl.checked?'1':'0'); }catch(e){}
  try{ localStorage.setItem(LS_INC, incEl.checked?'1':'0'); }catch(e){}
}
function paintAuto(a){
  if(!a) return;
  autoApprEl.checked=!!a.enabled;
  autoDelayEl.value=String(a.delay_sec!=null?a.delay_sec:120);
  autoMaxEl.value=(a.max_price_cny==null||a.max_price_cny==='')?'':String(a.max_price_cny);
  autoMsgEl.textContent=a.enabled
    ?('当前：已开启 · 延迟 '+a.delay_sec+' 秒'+(a.max_price_cny!=null?(' · 上限 ¥'+a.max_price_cny):' · 金额不限'))
    :'当前：已关闭（仅人工确认发码）';
}
function esc(s){ return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function copyText(t){
  const v=String(t||'');
  if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(v).catch(()=>{}); return; }
  const ta=document.createElement('textarea'); ta.value=v; document.body.appendChild(ta); ta.select();
  try{ document.execCommand('copy'); }catch(e){} ta.remove();
}
function relTime(ts){
  if(!ts) return '—';
  const sec=Math.max(0, Math.floor(Date.now()/1000 - Number(ts)));
  if(sec<60) return sec+'秒前';
  if(sec<3600) return Math.floor(sec/60)+'分钟前';
  if(sec<86400) return Math.floor(sec/3600)+'小时前';
  return Math.floor(sec/86400)+'天前';
}
function beep(){
  if(muteEl.checked) return;
  try{
    const ctx=new (window.AudioContext||window.webkitAudioContext)();
    const o=ctx.createOscillator(); const g=ctx.createGain();
    o.type='sine'; o.frequency.value=880; g.gain.value=0.05;
    o.connect(g); g.connect(ctx.destination); o.start();
    setTimeout(()=>{ try{o.stop(); ctx.close();}catch(e){} }, 160);
  }catch(e){}
}
function schedule(){
  if(timer){ clearInterval(timer); timer=null; }
  if(autoEl.checked && tokEl.value.trim()) timer=setInterval(load, 5000);
}
async function load(){
  const tok=tokEl.value.trim();
  saveTok(); savePrefs();
  if(!tok){ listEl.innerHTML='<div class="mut">请先填写管理员口令</div>'; document.getElementById('stat').textContent='待确认 —'; return; }
  if(busy) return;
  busy=true;
  try{
    let url=BASE+'api/admin/pending?token='+encodeURIComponent(tok);
    if(incEl.checked) url+='&include_created=1';
    const r=await fetch(url);
    const j=await r.json();
    const now=new Date();
    document.getElementById('synced').textContent='刷新于 '+now.toLocaleTimeString();
    if(!j.ok){
      listEl.innerHTML='<div class="card err">'+(esc(j.diagnosable||j.error||'失败'))+'</div>';
      document.getElementById('stat').textContent='待确认 —';
      document.title='发码站管理';
      return;
    }
    if(j.auto_approve) paintAuto(j.auto_approve);
    const orders=j.orders||[];
    const awaiting=orders.filter(o=>o.status==='awaiting_review').length;
    document.getElementById('stat').textContent='待确认 '+awaiting+(incEl.checked?(' · 列表 '+orders.length):'');
    document.title=(awaiting?('('+awaiting+') '):'')+'发码站管理';
    if(lastCount!==null && awaiting>lastCount) beep();
    lastCount=awaiting;
    listEl.innerHTML='';
    if(!orders.length){ listEl.textContent='暂无待确认订单'; return; }
    orders.forEach(o=>{
      const d=document.createElement('div'); d.className='card';
      const paid=o.paid_at?('提交 '+relTime(o.paid_at)):'未点已付款';
      const by=o.approved_by?(' · 发码:'+o.approved_by):'';
      d.innerHTML='<div><b>'+esc(o.id)+'</b> · <span class="mut">'+esc(o.status)+'</span>'
        +' · <b>¥'+esc(o.price_cny)+'</b> · '+esc(o.minutes)+' 分钟 · '+esc(o.pay_method)+esc(by)+'</div>'
        +'<div class="mut">备注: '+esc(o.note||'-')+' · '+paid+'</div>'
        +'<div class="row">'
        +'<button type="button" data-a="copy">复制订单号</button>'
        +(o.status==='awaiting_review'||o.status==='created'
          ?('<button type="button" data-a="ok">确认发码</button><button type="button" class="sec" data-a="no">拒绝</button>')
          :'')
        +'</div>'
        +'<div class="msg" data-msg></div>';
      const msg=d.querySelector('[data-msg]');
      d.querySelector('[data-a=copy]').onclick=()=>{ copyText(o.id); msg.textContent='订单号已复制'; };
      const okBtn=d.querySelector('[data-a=ok]');
      const noBtn=d.querySelector('[data-a=no]');
      if(okBtn) okBtn.onclick=async()=>{
        okBtn.disabled=true;
        const x=await fetch(BASE+'api/admin/approve',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({order_id:o.id,token:tok})});
        const y=await x.json();
        if(y.ok && y.order && y.order.code){
          d.classList.add('done');
          msg.innerHTML='已发码 <code id="c_'+esc(o.id)+'">'+esc(y.order.code)+'</code> '
            +'<button type="button" class="sec" data-a="cc">复制码</button>';
          const cc=msg.querySelector('[data-a=cc]');
          if(cc) cc.onclick=()=>copyText(y.order.code);
          if(okBtn) okBtn.remove(); if(noBtn) noBtn.remove();
        }else{
          okBtn.disabled=false;
          d.classList.add('err');
          msg.textContent=y.diagnosable||y.error||'发码失败';
        }
      };
      if(noBtn) noBtn.onclick=async()=>{
        noBtn.disabled=true;
        const x=await fetch(BASE+'api/admin/reject',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({order_id:o.id,token:tok,reason:'未确认到账'})});
        const y=await x.json();
        if(y.ok){ d.classList.add('err'); msg.textContent='已拒绝'; if(okBtn) okBtn.remove(); noBtn.remove(); }
        else{ noBtn.disabled=false; msg.textContent=y.diagnosable||y.error||'拒绝失败'; }
      };
      listEl.appendChild(d);
    });
  }catch(e){
    listEl.innerHTML='<div class="card err">刷新异常: '+esc(e)+'</div>';
  }finally{
    busy=false;
    schedule();
  }
}
document.getElementById('reload').onclick=()=>{ lastCount=null; load(); };
document.getElementById('saveAuto').onclick=async()=>{
  const tok=tokEl.value.trim(); saveTok();
  if(!tok){ autoMsgEl.textContent='请先填写管理员口令'; return; }
  const body={
    token:tok,
    enabled:!!autoApprEl.checked,
    delay_sec:Math.max(0, parseInt(autoDelayEl.value||'120',10)||0),
  };
  const mx=String(autoMaxEl.value||'').trim();
  if(mx==='') body.clear_max_price=true;
  else body.max_price_cny=Number(mx);
  autoMsgEl.textContent='保存中…';
  try{
    const r=await fetch(BASE+'api/admin/auto_approve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const j=await r.json();
    if(j.ok){ paintAuto(j.auto_approve); autoMsgEl.textContent='已保存 · '+(j.auto_approve&&j.auto_approve.enabled?'自动发码开启':'已关闭'); }
    else autoMsgEl.textContent=j.diagnosable||j.error||'保存失败';
  }catch(e){ autoMsgEl.textContent='保存异常: '+e; }
};
tokEl.addEventListener('change',()=>{ saveTok(); lastCount=null; load(); });
tokEl.addEventListener('keydown',e=>{ if(e.key==='Enter'){ saveTok(); lastCount=null; load(); }});
autoEl.onchange=schedule;
incEl.onchange=()=>{ savePrefs(); lastCount=null; load(); };
muteEl.onchange=savePrefs;
if(tokEl.value.trim()) load();
else schedule();
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: ANN002
        pass

    def _client_ip(self) -> str:
        # 仅信任反代设置的头：优先 X-Real-IP；XFF 取最后一跳(nginx 已用 $remote_addr 覆盖)
        xri = (self.headers.get("X-Real-IP") or "").strip()
        if xri:
            return _normalize_ip(xri)
        xff = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
        if xff:
            return _normalize_ip(xff)
        return _normalize_ip(self.client_address[0] if self.client_address else "?")

    def _json(self, obj: dict[str, Any], code: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _html(self, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        try:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n).decode("utf-8") if n else "{}")
        except Exception:  # noqa: BLE001
            return {}

    def do_GET(self) -> None:  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        path = u.path
        q = urllib.parse.parse_qs(u.query)
        if path in ("/", "/index.html"):
            cfg = load_cfg()
            base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
            if not base.endswith("/"):
                base += "/"
            page = (
                _PAGE.replace("__BASE__", json.dumps(base))
                .replace("__CFG__", json.dumps({
                    "title": cfg.get("title") or "密信语音 · 内测充值",
                    "title_en": cfg.get("title_en") or "SecureDM Voice · Beta Top-Up",
                    "warning": cfg.get("warning") or _default_warning("zh"),
                    "warning_en": cfg.get("warning_en") or _default_warning("en"),
                    "promo_html": cfg.get("promo_html") or _default_promo_html("zh"),
                    "promo_html_en": cfg.get("promo_html_en") or _default_promo_html("en"),
                    "packages": cfg.get("packages") or [],
                    "pay_methods": cfg.get("pay_methods") or [],
                    "auto_approve": get_auto_approve_settings(),
                }, ensure_ascii=False))
            )
            return self._html(page)
        if path == "/admin":
            base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
            if not base.endswith("/"):
                base += "/"
            return self._html(_ADMIN.replace("__BASE__", json.dumps(base)))
        if path.startswith("/assets/"):
            name = Path(path[len("/assets/") :]).name
            fp = ASSETS / name
            if not fp.is_file():
                self.send_response(404)
                self.end_headers()
                self.wfile.write(f"missing {name} under {ASSETS}\n".encode())
                return
            data = fp.read_bytes()
            mime = "image/png"
            low = name.lower()
            if low.endswith((".jpg", ".jpeg")):
                mime = "image/jpeg"
            elif low.endswith(".webp"):
                mime = "image/webp"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/api/health":
            return self._json({"ok": True})
        if path == "/api/order":
            if not _lookup_rate_ok(self._client_ip()):
                return self._json({"ok": False, "error": "rate_limited",
                                   "diagnosable": "查询过于频繁，请稍后再试"}, 429)
            oid = (q.get("id") or [""])[0].strip().upper()
            return self._json(get_order(oid))
        if path == "/api/admin/pending":
            tok = (q.get("token") or [""])[0]
            if not ADMIN_TOKEN or tok != ADMIN_TOKEN:
                return self._json({"ok": False, "error": "unauthorized", "diagnosable": "需要正确管理员口令"}, 401)
            inc_raw = (q.get("include_created") or ["0"])[0].strip().lower()
            include_created = inc_raw in ("1", "true", "yes", "on")
            return self._json({
                "ok": True,
                "orders": list_pending(include_created=include_created),
                "auto_approve": get_auto_approve_settings(),
            })
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        path = u.path
        ip = self._client_ip()
        if not _rate_ok(ip):
            return self._json({"ok": False, "error": "rate_limited", "diagnosable": "请求过频"}, 429)
        body = self._read_json()
        if path == "/api/order/create":
            r = create_order(
                str(body.get("package_id") or ""),
                str(body.get("pay_method") or ""),
                str(body.get("note") or ""),
                client_ip=ip,
            )
            code = 429 if (not r.get("ok") and r.get("error") == "order_ip_limited") else 200
            return self._json(r, code)
        if path == "/api/order/paid":
            return self._json(mark_paid(str(body.get("order_id") or "").strip().upper()))
        if path == "/api/code/consume":
            # 密信兑码:发码站核销;若带 account 则同时写入发码站账本
            # (公网 ws_signal 与本站共用 VOICE_BILLING_PATH 时,语音门禁能立刻读到余额)
            code = str(body.get("code") or "")
            account = str(body.get("account") or "").strip()[:128]
            used_by = account or "remote"
            ok, info = vb.consume_code(code, used_by=f"remote:{used_by}")
            if not ok:
                return self._json(info, 400)
            seconds = int(info.get("seconds") or 0)
            if account and seconds > 0:
                snap = vb.grant_seconds(
                    account,
                    seconds,
                    note=f"portal-consume:{hashlib.sha256(code.encode()).hexdigest()[:16]}",
                    source="portal_consume",
                )
                info["granted_account"] = account
                info["balance_sec"] = snap.get("balance_sec")
                info["remaining_sec"] = snap.get("remaining_sec")
            return self._json(info)
        if path == "/api/admin/approve":
            return self._json(approve_order(str(body.get("order_id") or "").strip().upper(), str(body.get("token") or "")))
        if path == "/api/admin/reject":
            return self._json(reject_order(
                str(body.get("order_id") or "").strip().upper(),
                str(body.get("token") or ""),
                str(body.get("reason") or ""),
            ))
        if path == "/api/admin/auto_approve":
            clear_max = bool(body.get("clear_max_price"))
            delay_raw = body.get("delay_sec", None)
            try:
                delay_i = int(delay_raw) if delay_raw is not None else None
            except (TypeError, ValueError):
                delay_i = None
            enabled = body.get("enabled", None)
            if enabled is not None:
                enabled = bool(enabled)
            return self._json(set_auto_approve_settings(
                str(body.get("token") or ""),
                enabled=enabled,
                delay_sec=delay_i,
                max_price_cny=body.get("max_price_cny", None),
                clear_max_price=clear_max,
            ))
        return self._json({"ok": False, "error": "not_found"}, 404)


def main() -> None:
    load_cfg()
    if not ADMIN_TOKEN:
        print("WARNING: VOICE_PORTAL_ADMIN_TOKEN 未设置 — 公网将无法确认发码；请 export 后再启动")
    auto = get_auto_approve_settings()
    print(
        f"auto_approve enabled={auto.get('enabled')} delay_sec={auto.get('delay_sec')} "
        f"max_price={auto.get('max_price_cny')}"
    )
    th = threading.Thread(target=_auto_approve_loop, name="voice-portal-auto-approve", daemon=True)
    th.start()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"voice_code_portal http://{HOST}:{PORT}/  admin=/admin  assets={ASSETS}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        _AUTO_STOP.set()
        pass


if __name__ == "__main__":
    main()
