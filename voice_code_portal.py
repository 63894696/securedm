"""voice_code_portal.py — SecureDM voice top-up portal (Base Sepolia x402 only)

正确流程:
  1) 选择套餐并通过 x402 在 Base Sepolia 测试网付款
  2) facilitator 结算成功后幂等发放兑换码
  3) 订单号只作公开标识；查询和领码还需要独立的订单访问密钥

环境:
  VOICE_PORTAL_HOST / VOICE_PORTAL_PORT   默认 127.0.0.1:18821
  VOICE_PORTAL_ADMIN_TOKEN                管理确认必填(公网务必设置)
  VOICE_PORTAL_CFG / VOICE_BILLING_*      配置与账本

启动: python voice_code_portal.py
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import voice_billing as vb  # noqa: E402
import voice_x402  # noqa: E402

HOST = os.environ.get("VOICE_PORTAL_HOST", "127.0.0.1")
PORT = int(os.environ.get("VOICE_PORTAL_PORT", "18821"))
ADMIN_TOKEN = os.environ.get("VOICE_PORTAL_ADMIN_TOKEN", "").strip()
MCP_INTERNAL_TOKEN = os.environ.get("VOICE_X402_MCP_INTERNAL_TOKEN", "").strip()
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
X402_PAYER_ORDER_MAX = max(1, int(os.environ.get("VOICE_X402_PAYER_ORDER_MAX", "5") or "5"))
_AUTO_STOP = threading.Event()
_X402_GATEWAY: Any = None
_X402_GATEWAY_LOCK = threading.Lock()


def _x402_client_asset_path() -> Path | None:
    for directory in (ASSETS, _HERE / "assets", _HERE / "web_assets"):
        candidate = directory / "voice_x402.js"
        if candidate.is_file():
            return candidate
    return None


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
    enabled = voice_x402.enabled()
    if lang == "en":
        if enabled:
            return (
                "Public testnet experiment only: currently, only Base Sepolia test USDC is supported. "
                "Test tokens have no cash value and cannot be withdrawn or exchanged for cash. "
                "Do not send real funds; mainnet and other networks or tokens are not supported."
            )
        return (
            "Top-ups are temporarily unavailable. The old payment methods are retired; "
            "x402 testnet payments are not enabled yet. Do not transfer funds."
        )
    if enabled:
        return (
            "仅用于公开测试网实验：目前只支持 Base Sepolia 测试网 USDC。测试币无现金价值，"
            "不可提现或兑换现金。请勿转入真实资金；主网及其他网络、币种均未接入。"
        )
    return (
        "充值暂未开放：原支付方式已停用，x402 测试网付款尚未启用。请勿转账。"
    )


def _default_cfg() -> dict[str, Any]:
    auto_on = False
    return {
        "title": "密信语音 · x402 测试网充值",
        "title_en": "SecureDM Voice · x402 Testnet Top-Up",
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
            {"id": "p30", "label": "30 分钟", "label_en": "30 min", "minutes": 30, "price_cny": 1, "price_usdc": "$0.15"},
            {"id": "p120", "label": "2 小时", "label_en": "2 hours", "minutes": 120, "price_cny": 3, "price_usdc": "$0.45"},
            {"id": "p600", "label": "10 小时", "label_en": "10 hours", "minutes": 600, "price_cny": 10, "price_usdc": "$1.40"},
        ],
        "pay_methods": [],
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
                "新充值只支持 Base Sepolia 测试网 x402。\n"
                "配置 VOICE_X402_ENABLED=1 和 VOICE_X402_PAY_TO 后才能开放测试网付款。\n",
                encoding="utf-8",
            )
        return cfg
    try:
        data = json.loads(CFG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            changed = False
            dflt = _default_cfg()
            warn = str(data.get("warning") or "")
            warn_en = str(data.get("warning_en") or "")
            if (
                ("直接发兑换码" in warn)
                or ("没有自动到账通知" in warn)
                or ("本页会自动显示兑换码" in warn)
                or ("自动发码" in warn)
                or ("也可凭订单号查询" in warn)
                or ("Auto-issue is on" in warn_en)
            ):
                data["warning"] = dflt["warning"]
                data["warning_en"] = dflt["warning_en"]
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
                    if src:
                        if not p.get("label_en"):
                            p["label_en"] = src["label_en"]
                            changed = True
                        if not p.get("price_usdc"):
                            p["price_usdc"] = src["price_usdc"]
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
                data["auto_approve"] = False
                changed = True
            elif data.get("auto_approve"):
                data["auto_approve"] = False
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
        "enabled": False,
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
    if enabled:
        return {
            "ok": False,
            "error": "auto_approve_disabled",
            "diagnosable": "自动发码已移除；仅管理员人工确认或 x402 结算成功后发码",
        }
    with _LOCK:
        cfg = load_cfg()
        cfg["auto_approve"] = False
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


def _new_order_access_secret() -> str:
    return secrets.token_urlsafe(32)


def _access_secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _has_order_access(order: dict[str, Any], secret: str) -> bool:
    expected = str(order.get("access_secret_hash") or "")
    supplied = _access_secret_hash(secret) if secret else ""
    return bool(expected and supplied and secrets.compare_digest(expected, supplied))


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


def _valid_usdc_price(value: Any) -> bool:
    price = str(value or "").strip()
    return bool(re.fullmatch(r"\$(?:0|[1-9]\d*)(?:\.\d{1,6})?", price)) and float(price[1:]) > 0


def _x402_gateway() -> Any:
    global _X402_GATEWAY
    if not voice_x402.enabled():
        raise RuntimeError(voice_x402.configuration_error())
    with _X402_GATEWAY_LOCK:
        if _X402_GATEWAY is None:
            _X402_GATEWAY = voice_x402.Gateway()
        return _X402_GATEWAY


def _x402_resource_url(order_id: str) -> str:
    origin = (
        os.environ.get("VOICE_X402_PUBLIC_ORIGIN", "").strip()
        or "https://www.babelspan.com"
    ).rstrip("/")
    base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
    if not base.startswith("/"):
        base = "/" + base
    if not base.endswith("/"):
        base += "/"
    return f"{origin}{base}api/topup/orders/{order_id}/pay"


def _status_diag(status: str, *, lang: str = "zh", reject_reason: str = "", auto: bool = False) -> str:
    st = str(status or "")
    if lang == "en":
        awaiting = (
            "Submitted. Auto-issue is on — your code will appear here shortly. Keep the order ID."
            if auto
            else             "Submitted for review. After admin confirms payment, this page shows your code. Keep the order ID and private access key."
        )
        return {
            "created": "Scan to pay, put the order ID in the note, then tap “I’ve paid”. Keep the private access key.",
            "awaiting_review": awaiting,
            "approved": "Payment confirmed. Copy the redeem code into SecureDM voice channel.",
            "settling": "Payment is being settled. Keep this page open or check the order again shortly.",
            "settled": "Payment settled. Your redeem code is being prepared.",
            "fulfilled": "Payment confirmed. Your redeem code is ready.",
            "failed": "Payment was not settled. Create a new order to try again.",
            "settlement_review": "Payment needs manual reconciliation. Contact support with the order ID.",
            "rejected": "Order rejected: " + (reject_reason or "no reason given"),
        }.get(st, "")
    awaiting_zh = (
        "已提交。自动发码已开启，兑换码稍后会出现在本页；请保留订单号。"
        if auto
        else         "已提交待确认。管理员核对到账后，本页显示兑换码；请保留订单号和订单访问密钥。"
    )
    return {
        "created": "请扫码付款，备注填订单号，然后点「我已付款」。请保留订单访问密钥。",
        "awaiting_review": awaiting_zh,
        "approved": "已确认到账，请复制兑换码到密信语音频道兑换。",
        "settling": "付款正在结算中，请稍后刷新查询。",
        "settled": "付款已结算，正在生成兑换码。",
        "fulfilled": "付款已确认，兑换码已就绪。",
        "failed": "付款未完成，请重新创建订单。",
        "settlement_review": "付款需要人工核对，请联系支持并提供订单号。",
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
        "price_usdc": o.get("price_usdc"),
        "pay_method": o.get("pay_method"),
        "payment_network": o.get("payment_network"),
        "tx_hash": o.get("tx_hash"),
        "note": o.get("note"),
        "created_at": o.get("created_at"),
        "paid_at": o.get("paid_at"),
        "approved_at": o.get("approved_at"),
        "approved_by": o.get("approved_by"),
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
    if pay_method != "x402":
        return {
            "ok": False,
            "error": "legacy_payment_disabled",
            "diagnosable": "旧支付方式已停用；新充值仅支持 Base Sepolia x402 测试网。",
        }
    if not voice_x402.enabled():
        return {"ok": False, "error": "x402_disabled", "diagnosable": "Base Sepolia x402 未启用"}
    price_usdc = pkg.get("price_usdc") if pay_method == "x402" else None
    if pay_method == "x402" and not _valid_usdc_price(price_usdc):
        return {"ok": False, "error": "bad_x402_price", "diagnosable": "该套餐缺少有效的 USDC 测试网价格"}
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
        oid = "VO" + secrets.token_hex(16).upper()
        access_secret = _new_order_access_secret()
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
            "access_secret_hash": _access_secret_hash(access_secret),
            "package_id": package_id,
            "minutes": int(pkg.get("minutes") or 0),
            "price_cny": None if pay_method == "x402" else pkg.get("price_cny"),
            "price_usdc": price_usdc,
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
    return {"ok": True, "order": _public_order(order), "access_secret": access_secret}


def _price_ok_for_auto(o: dict[str, Any], max_price: float | None) -> bool:
    if max_price is None:
        return True
    try:
        return float(o.get("price_cny") or 0) <= float(max_price)
    except (TypeError, ValueError):
        return False


def _mint_into_order(o: dict[str, Any], *, approved_by: str) -> None:
    """持锁调用:给订单 mint 并标 approved。已有码则幂等返回。"""
    if o.get("pay_method") == "x402":
        raise ValueError("x402_settlement_required")
    if o.get("status") in ("approved", "fulfilled") and o.get("code"):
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


def mark_paid(order_id: str, access_secret: str) -> dict[str, Any]:
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        if not _has_order_access(o, access_secret):
            return {"ok": False, "error": "unauthorized", "diagnosable": "订单访问密钥无效"}
        if o.get("status") in ("approved", "fulfilled"):
            return {"ok": True, "order": _public_order(o)}
        if o.get("status") == "rejected":
            return {"ok": False, "error": "rejected", "diagnosable": _public_order(o)["diagnosable"]}
        if o.get("status") not in ("created", "awaiting_review"):
            return {"ok": False, "error": "invalid_state"}
        if o.get("pay_method") == "x402":
            return {"ok": False, "error": "x402_only", "diagnosable": "x402 订单须由钱包完成链上付款"}
        o["status"] = "awaiting_review"
        o["paid_at"] = o.get("paid_at") or time.time()
        _save_orders(data)
        return {
            "ok": True,
            "order": _public_order(o),
            "diagnosable": "已提交；此操作不证明付款，等待管理员核对到账。",
        }


def get_order(order_id: str, access_secret: str) -> dict[str, Any]:
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        if not _has_order_access(o, access_secret):
            return {"ok": False, "error": "unauthorized", "diagnosable": "订单访问密钥无效"}
        return {"ok": True, "order": _public_order(o)}


def get_order_code(order_id: str, access_secret: str) -> dict[str, Any]:
    with _LOCK:
        data = _load_orders()
        o = data["orders"].get(order_id)
        if not isinstance(o, dict):
            return {"ok": False, "error": "not_found", "diagnosable": "订单不存在"}
        if not _has_order_access(o, access_secret):
            return {"ok": False, "error": "unauthorized", "diagnosable": "订单访问密钥无效"}
        if o.get("status") not in ("approved", "fulfilled") or not o.get("code"):
            return {"ok": False, "error": "not_ready", "order": _public_order(o)}
        return {"ok": True, "order": _public_order(o), "code": o["code"]}


def _x402_payment_key(payment: Any, payer: str, network: str, asset: str) -> str:
    payload = getattr(payment, "payload", None)
    if not isinstance(payload, dict):
        return ""
    authorization = payload.get("authorization")
    if not isinstance(authorization, dict):
        return ""
    nonce = str(authorization.get("nonce") or "").strip().lower()
    if not nonce:
        return ""
    value = f"{network.lower()}:{asset.lower()}:{payer.lower()}:{nonce}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_mcp_x402_order(package_id: str, payment: dict[str, Any]) -> dict[str, Any]:
    if not voice_x402.enabled():
        return {"ok": False, "error": "x402_disabled"}
    cfg = load_cfg()
    package = _pkg(cfg, package_id)
    if not package or not _valid_usdc_price(package.get("price_usdc")):
        return {"ok": False, "error": "bad_package"}

    payer = str(payment.get("payer") or "").strip()
    network = str(payment.get("network") or "").strip()
    asset = str(payment.get("asset") or "").strip()
    amount = str(payment.get("amount") or "").strip()
    nonce = str(payment.get("nonce") or "").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", payer):
        return {"ok": False, "error": "invalid_payer"}
    if network != voice_x402.NETWORK or asset.lower() != voice_x402.USDC_ASSET.lower():
        return {"ok": False, "error": "unsupported_payment"}
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", nonce):
        return {"ok": False, "error": "invalid_payment_nonce"}
    expected_amount = str(
        int(Decimal(str(package["price_usdc"])[1:]) * (10**voice_x402.USDC_DECIMALS))
    )
    if amount != expected_amount:
        return {"ok": False, "error": "payment_amount_mismatch"}

    payment_key = hashlib.sha256(
        f"{network.lower()}:{asset.lower()}:{payer.lower()}:{nonce.lower()}".encode("utf-8")
    ).hexdigest()
    now = time.time()
    with _LOCK:
        data = _load_orders()
        if any(
            isinstance(existing, dict) and existing.get("payment_key") == payment_key
            for existing in data.get("orders", {}).values()
        ):
            return {"ok": False, "error": "payment_replayed"}
        cutoff = now - ORDER_CREATE_IP_WINDOW
        payer_orders = sum(
            1
            for existing in data.get("orders", {}).values()
            if isinstance(existing, dict)
            and existing.get("pay_method") == "x402"
            and str(existing.get("payment_payer") or "").lower() == payer.lower()
            and float(existing.get("created_at") or 0) >= cutoff
            and existing.get("status")
            in ("settling", "settled", "fulfilled", "settlement_review")
        )
        if payer_orders >= X402_PAYER_ORDER_MAX:
            return {"ok": False, "error": "payer_order_limited"}

        created = create_order(package_id, "x402", note="mcp", client_ip="?")
        if not created.get("ok"):
            return created
        data = _load_orders()
        order = data["orders"].get(str(created["order"]["id"]))
        if not isinstance(order, dict) or order.get("status") != "created":
            return {"ok": False, "error": "order_creation_failed"}
        order.update({
            "status": "settling",
            "payment_key": payment_key,
            "payment_payer": payer,
            "payment_network": network,
            "payment_asset": asset,
            "payment_amount": amount,
            "payment_method": "mcp",
            "settlement_started_at": now,
        })
        _save_orders(data)
        created["order"] = _public_order(order)
        created["payment_key"] = payment_key
        return created


def finalize_mcp_x402_order(order_id: str, receipt: dict[str, Any]) -> dict[str, Any]:
    transaction = str(receipt.get("transaction") or "").strip()
    network = str(receipt.get("network") or "").strip()
    payer = str(receipt.get("payer") or "").strip()
    asset = str(receipt.get("asset") or "").strip()
    amount = str(receipt.get("amount") or "").strip()
    payment_key = str(receipt.get("payment_key") or "").strip()
    if receipt.get("success") is not True:
        return {"ok": False, "error": "settlement_not_successful"}
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction):
        return {"ok": False, "error": "invalid_settlement_transaction"}

    with _LOCK:
        data = _load_orders()
        order = data["orders"].get(order_id)
        if not isinstance(order, dict):
            return {"ok": False, "error": "not_found"}
        if order.get("pay_method") != "x402" or order.get("payment_method") != "mcp":
            return {"ok": False, "error": "wrong_payment_method"}
        if (
            network != voice_x402.NETWORK
            or payer.lower() != str(order.get("payment_payer") or "").lower()
            or asset.lower() != str(order.get("payment_asset") or "").lower()
            or amount != str(order.get("payment_amount") or "")
            or payment_key != str(order.get("payment_key") or "")
        ):
            return {"ok": False, "error": "settlement_receipt_mismatch"}
        if order.get("status") == "fulfilled":
            if str(order.get("tx_hash") or "").lower() == transaction.lower():
                return {"ok": True, "order": _public_order(order)}
            return {"ok": False, "error": "settlement_receipt_mismatch"}
        if order.get("status") not in ("settling", "settled"):
            return {"ok": False, "error": "invalid_state"}
        order["status"] = "settled"
        order["tx_hash"] = transaction
        order["paid_at"] = order.get("paid_at") or time.time()
        order["approved_at"] = order.get("approved_at") or order["paid_at"]
        _save_orders(data)
        return _fulfill_settled_x402_order(order, data)


def _fulfill_settled_x402_order(order: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    if order.get("status") == "fulfilled" and order.get("code"):
        return {"ok": True, "order": _public_order(order)}
    if order.get("status") != "settled":
        return {"ok": False, "error": "invalid_state"}
    code = vb.mint_code_once(
        int(order.get("minutes") or 0),
        f"x402:{order['id']}",
        note=f"portal-x402:{order['id']}",
        days=int(order.get("expires_days") or vb.days_until_campaign_end()),
    )
    order["code"] = code
    order["status"] = "fulfilled"
    order["approved_at"] = order.get("approved_at") or time.time()
    order["approved_by"] = "x402"
    _save_orders(data)
    return {"ok": True, "order": _public_order(order)}


def x402_pay_order(
    order_id: str,
    access_secret: str,
    payment_header: str,
) -> tuple[dict[str, Any], int, dict[str, str]]:
    with _LOCK:
        data = _load_orders()
        order = data["orders"].get(order_id)
        if not isinstance(order, dict):
            return {"ok": False, "error": "not_found"}, 404, {}
        if not _has_order_access(order, access_secret):
            return {"ok": False, "error": "unauthorized"}, 401, {}
        if order.get("pay_method") != "x402":
            return {"ok": False, "error": "wrong_payment_method"}, 400, {}
        if order.get("status") == "fulfilled":
            return (
                {"ok": True, "order": _public_order(order)},
                200,
                {"PAYMENT-RESPONSE": str(order.get("payment_response_header") or "")},
            )
        if order.get("status") == "settled":
            result = _fulfill_settled_x402_order(order, data)
            return result, 200, {"PAYMENT-RESPONSE": str(order.get("payment_response_header") or "")}
        if order.get("status") == "settling":
            return {
                "ok": False,
                "error": "settlement_pending",
                "order": _public_order(order),
                "diagnosable": "结算结果仍在确认；为避免重复扣款，请稍后查询订单状态。",
            }, 202, {}
        if order.get("status") != "created":
            return {"ok": False, "error": "invalid_state", "order": _public_order(order)}, 409, {}
        if not voice_x402.enabled():
            return {"ok": False, "error": "x402_disabled"}, 503, {}

        try:
            price = str(order.get("price_usdc") or "")
            if not _valid_usdc_price(price):
                raise ValueError("invalid configured USDC price")
            gateway = _x402_gateway()
            requirements, resource = gateway.requirements(
                price,
                _x402_resource_url(order_id),
                str(order.get("package_id") or ""),
            )
        except Exception as error:  # noqa: BLE001
            print(f"[x402] requirements unavailable for {order_id}: {error!r}")
            return {"ok": False, "error": "x402_unavailable"}, 503, {}

        if not payment_header:
            body, header = gateway.challenge(requirements, resource)
            return body, 402, {"PAYMENT-REQUIRED": header}
        try:
            payment = gateway.decode_payment(payment_header)
            verification = gateway.verify(payment, requirements)
        except Exception as error:  # noqa: BLE001
            print(f"[x402] payment verification error for {order_id}: {error!r}")
            body, header = gateway.challenge(requirements, resource, error="invalid_payment")
            return body, 402, {"PAYMENT-REQUIRED": header}
        if not getattr(verification, "is_valid", False):
            reason = str(getattr(verification, "invalid_reason", None) or "invalid_payment")
            body, header = gateway.challenge(requirements, resource, error=reason)
            return body, 402, {"PAYMENT-REQUIRED": header}

        payer = str(getattr(verification, "payer", None) or "").strip()
        payment_key = _x402_payment_key(
            payment,
            payer,
            str(requirements.network),
            str(requirements.asset),
        )
        if not payer or not payment_key:
            body, header = gateway.challenge(requirements, resource, error="missing_eip3009_nonce")
            return body, 402, {"PAYMENT-REQUIRED": header}
        for existing_id, existing in data["orders"].items():
            if (
                existing_id != order_id
                and isinstance(existing, dict)
                and existing.get("payment_key") == payment_key
            ):
                body, header = gateway.challenge(requirements, resource, error="payment_replayed")
                return body, 409, {"PAYMENT-REQUIRED": header}
        cutoff = time.time() - ORDER_CREATE_IP_WINDOW
        payer_orders = sum(
            1
            for existing_id, existing in data["orders"].items()
            if existing_id != order_id
            and isinstance(existing, dict)
            and existing.get("pay_method") == "x402"
            and str(existing.get("payment_payer") or "").lower() == payer.lower()
            and float(existing.get("created_at") or 0) >= cutoff
            and existing.get("status")
            in ("settling", "settled", "fulfilled", "settlement_review")
        )
        if payer_orders >= X402_PAYER_ORDER_MAX:
            return {
                "ok": False,
                "error": "payer_order_limited",
                "diagnosable": "该钱包 24 小时内的测试网订单数已达上限。",
            }, 429, {}

        order["status"] = "settling"
        order["payment_key"] = payment_key
        order["payment_payer"] = payer
        order["payment_network"] = str(requirements.network)
        order["payment_asset"] = str(requirements.asset)
        order["payment_amount"] = str(requirements.amount)
        order["settlement_started_at"] = time.time()
        _save_orders(data)
        try:
            settled = gateway.settle(payment, requirements)
        except Exception as error:  # noqa: BLE001
            order["settlement_error"] = "facilitator_unavailable"
            _save_orders(data)
            print(f"[x402] settlement outcome unknown for {order_id}: {error!r}")
            return {
                "ok": False,
                "error": "settlement_pending",
                "order": _public_order(order),
                "diagnosable": "结算结果暂不可确认；请稍后查询，勿重复支付。",
            }, 202, {}

        tx_hash = str(getattr(settled, "transaction", "") or "")
        settled_network = str(getattr(settled, "network", "") or "")
        settled_payer = str(getattr(settled, "payer", "") or "")
        settled_amount = str(getattr(settled, "amount", "") or "")
        if not getattr(settled, "success", False):
            order["tx_hash"] = tx_hash or None
            order["settlement_error"] = str(
                getattr(settled, "error_reason", None) or "settlement_failed"
            )[:80]
            if tx_hash:
                order["status"] = "settling"
            else:
                order["status"] = "failed"
            _save_orders(data)
            return {
                "ok": False,
                "error": "settlement_pending" if tx_hash else "settlement_failed",
                "order": _public_order(order),
                "diagnosable": "结算结果待确认，请查询订单状态。" if tx_hash else "付款未结算，请重新创建订单。",
            }, 202 if tx_hash else 402, {}
        if (
            not tx_hash
            or settled_network != voice_x402.NETWORK
            or (settled_payer and settled_payer.lower() != payer.lower())
            or (settled_amount and settled_amount != str(requirements.amount))
        ):
            order["status"] = "settlement_review"
            order["tx_hash"] = tx_hash or None
            order["settlement_error"] = "settlement_receipt_mismatch"
            _save_orders(data)
            print(f"[x402] settlement receipt mismatch for {order_id}")
            return {
                "ok": False,
                "error": "settlement_review",
                "order": _public_order(order),
                "diagnosable": "付款需要人工核对，请联系支持并提供订单号。",
            }, 202, {}

        try:
            payment_response_header = gateway.settlement_header(settled)
        except Exception as error:  # noqa: BLE001
            order["status"] = "settlement_review"
            order["tx_hash"] = tx_hash
            order["settlement_error"] = "receipt_encoding_failed"
            _save_orders(data)
            print(f"[x402] receipt encoding failed for {order_id}: {error!r}")
            return {
                "ok": False,
                "error": "settlement_review",
                "order": _public_order(order),
                "diagnosable": "付款需要人工核对，请联系支持并提供订单号。",
            }, 202, {}

        order["status"] = "settled"
        order["tx_hash"] = tx_hash
        order["payment_network"] = settled_network
        order["payment_payer"] = settled_payer or payer
        order["payment_amount"] = settled_amount or str(requirements.amount)
        order["paid_at"] = time.time()
        order["approved_at"] = order["paid_at"]
        order["payment_response_header"] = payment_response_header
        _save_orders(data)
        result = _fulfill_settled_x402_order(order, data)
        return result, 200, {"PAYMENT-RESPONSE": str(order["payment_response_header"])}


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
        if o.get("pay_method") == "x402":
            return {"ok": False, "error": "settlement_required", "diagnosable": "x402 订单只能在 facilitator 结算成功后发码"}
        if o.get("status") == "approved" and o.get("code"):
            admin_order = _public_order(o)
            admin_order["code"] = o["code"]
            return {"ok": True, "order": admin_order}
        try:
            _mint_into_order(o, approved_by="admin")
        except ValueError:
            return {"ok": False, "error": "bad_minutes"}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": "mint_failed", "diagnosable": f"发码失败: {e!r}"}
        _save_orders(data)
        admin_order = _public_order(o)
        admin_order["code"] = o["code"]
        return {"ok": True, "order": admin_order}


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
        if o.get("status") not in ("created", "awaiting_review"):
            return {"ok": False, "error": "invalid_state", "diagnosable": "仅可拒绝尚未完成的订单"}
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
__X402_SCRIPT__
<style>
:root{--bg:#f4f1ea;--ink:#1a2220;--mut:#5a6a66;--line:#d7e0dd;--acc:#0f766e;--bad:#b91c1c;--card:#fffefb}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--ink);min-height:100vh}
.gh-fab{position:fixed;top:12px;right:12px;z-index:99;display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:50%;background:var(--card);border:1px solid var(--line);color:var(--ink);box-shadow:0 2px 8px rgba(0,0,0,.06);text-decoration:none}
.gh-fab:hover{color:var(--acc);border-color:var(--acc)}
.gh-fab svg{width:19px;height:19px;fill:currentColor}
main{max-width:720px;margin:0 auto;padding:28px 18px 48px}
h1{font-size:1.55rem;margin:0 0 8px}
.promo{margin:14px 0 18px;padding:16px 18px;border-radius:14px;border:1px solid var(--line);
  background:var(--card);line-height:1.65;font-size:13.5px;color:var(--ink)}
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
.langbar{display:flex;justify-content:flex-end;gap:6px;margin:0 0 8px;padding-right:46px}
.langbar button{margin:0;width:auto;padding:6px 12px;font-size:12px;font-weight:600;border-radius:999px;border:1px solid var(--line);background:#fff;color:var(--mut)}
.langbar button.on{background:var(--acc);border-color:var(--acc);color:#fff}
</style>
</head>
<body>
<a class="gh-fab" href="https://github.com/63894696/securedm" target="_blank" rel="noopener noreferrer" title="GitHub 项目仓 · SecureDM" aria-label="SecureDM on GitHub"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg></a>
<main>
  <div class="langbar">
    <button type="button" id="langZh" onclick="setLang('zh')">中文</button>
    <button type="button" id="langEn" onclick="setLang('en')">English</button>
  </div>
  <h1 id="pageTitle"></h1>
  <section class="promo" id="promo"></section>
  <div class="warn" id="warn"></div>
  <p class="hint" style="margin:-6px 0 14px"><a id="guideLink" href="guide"></a></p>
  <div style="font-size:13px;margin:0 0 12px"><a id="dlLink" href="https://dm.babelspan.com/downloads/securedm-setup-win.exe?v=0.1.3" style="color:var(--acc);font-weight:600"></a><span id="dlHint" style="color:var(--mut)"></span></div>
  <div id="webEntries" style="font-size:13px;margin:0 0 14px;display:flex;flex-wrap:wrap;gap:8px"></div>
  <div id="steps" style="font-size:13px;color:var(--mut)"></div>
  <div id="labPkg" style="margin-top:16px;font-size:13px;font-weight:600"></div>
  <div class="row" id="pkgs"></div>
  <div id="labPay" style="font-size:13px;font-weight:600"></div>
  <div class="row" id="pays"></div>
  <div class="warn" id="paymentUnavailable" style="display:none"></div>
  <label id="labNote"></label>
  <input id="note" maxlength="64">
  <button type="button" id="btnCreate" class="sec"></button>
  <div class="panel" id="payPanel">
    <div id="labOid"></div>
    <div class="oid" id="oid"></div>
    <div class="hint" id="accessRow" style="display:none"><span id="accessLabel"></span>
      <code id="accessValue" style="word-break:break-all"></code>
      <button type="button" id="copyAccess" class="sec" style="width:auto;padding:6px 10px"></button>
    </div>
    <img id="qrImg" alt="QR">
    <div class="hint" id="qrHint"></div>
    <button type="button" id="btnPaid"></button>
    <button type="button" id="btnX402" style="display:none"></button>
    <button type="button" id="btnPoll" class="sec"></button>
  </div>
  <div class="out" id="out"></div>
  <div class="foot"><span id="labLookup"></span>
    <input id="lookup" style="margin-top:6px">
    <input id="lookupSecret" style="margin-top:6px" autocomplete="off">
    <button type="button" id="btnLookup" class="sec"></button>
  </div>
</main>
<script>
const CFG=__CFG__;
const BASE=__BASE__;
const UI={
  zh:{
    download:'下载密信 Windows 客户端', downloadHint:' · 安装包自带运行时，会话保存在本机',
    guideLink:'测试网支付实验说明：钱包、测试币与安全注意事项',
    openPc:'电脑端打开', openPad:'平板端打开',
    steps:'①选择套餐 ②连接钱包并在 Base Sepolia 测试网付款 ③结算成功后领取语音兑换码',
    x402Steps:'①选择 USDC 套餐 ②连接钱包并在 Base Sepolia 测试网付款 ③结算成功后领取语音兑换码',
    unavailable:'充值暂未开放。原支付方式已停用；请勿转账。', packages:'套餐', pay:'x402 钱包支付',
    note:'', notePh:'',
    create:'创建订单并连接钱包', createX402:'创建订单并连接钱包', oidLab:'订单号',
    x402OidLab:'订单号（访问状态还需要下方私密密钥）',
    paid:'我已付款（提交待确认）', poll:'查询发码状态',
    lookup:'已有订单？直接查询：', lookupPh:'订单号 VOxxxxxxxxxxxxxxxx', lookupBtn:'查询',
    personalQr:'已停用', minutesUnit:'分钟',
    needPick:'请先选择套餐', needOid:'请输入订单号',
    confirmed:'已确认到账', copyCode:'复制兑换码', copied:'已复制',
    pasteHint:'粘贴到密信语音频道兑换 · ', minUnit:' 分钟',
    pendingPoll:' · 本页约每 4 秒自动查询', orderLab:'订单 ',
    queryFail:'查询失败', queryErr:'查询异常: ', awaiting:'待确认', rejected:'已拒绝', payScan:'请扫码付款',
    qrAlt:'收款码',
    accessKey:'订单访问密钥（请保密，可用于跨设备查询）',copyAccess:'复制密钥',
    lookupSecretPh:'订单访问密钥',x402Label:'USDC · Base Sepolia 测试网',
    walletPay:'Base Sepolia 测试网付款',
    x402Pay:'连接钱包并支付 USDC（测试网）',x402Unavailable:'x402 钱包脚本未加载，请刷新后重试',
    x402Starting:'正在等待钱包处理支付请求。请核对 Base Sepolia、测试 USDC 和金额；未确认前不要重复点击。',
    x402Pending:'x402 正在结算，请稍后查询',x402PriceMissing:'套餐未配置 USDC 测试网价格',
    legacyClosed:'该历史订单使用的支付方式已停用，请勿付款。请联系支持处理。',
    legacyPending:'这是旧支付方式的历史订单，请勿再次付款；已付款订单将由管理员收尾。',
  },
  en:{
    download:'Download SecureDM Windows client', downloadHint:' · Self-contained installer; chats stay on your PC',
    guideLink:'Testnet payment guide: wallets, test tokens, and safety',
    openPc:'Open on PC', openPad:'Open on tablet',
    steps:'1) Choose a package  2) Connect a wallet and pay on Base Sepolia testnet  3) Redeem voice credit after settlement',
    x402Steps:'1) Choose a USDC package  2) Connect a wallet and pay on Base Sepolia testnet  3) Redeem voice credit after settlement',
    unavailable:'Top-ups are temporarily unavailable. The old payment methods are retired; do not transfer funds.',
    packages:'Packages', pay:'x402 wallet payment', note:'', notePh:'',
    create:'Create order and connect wallet', createX402:'Create order and connect wallet', oidLab:'Order ID',
    x402OidLab:'Order ID (private access key below is also required)',
    paid:'I’ve paid (submit for review)', poll:'Check code status',
    lookup:'Already have an order? Look up:', lookupPh:'Order ID VOxxxxxxxxxxxxxxxx', lookupBtn:'Look up',
    personalQr:'Unavailable', minutesUnit:'min',
    needPick:'Please select a package first', needOid:'Enter an order ID',
    confirmed:'Payment confirmed', copyCode:'Copy redeem code', copied:'Copied',
    pasteHint:'Paste into SecureDM voice channel · ', minUnit:' min',
    pendingPoll:' · This page refreshes about every 4s', orderLab:'Order ',
    queryFail:'Lookup failed', queryErr:'Lookup error: ', awaiting:'Pending review', rejected:'Rejected', payScan:'Please scan to pay',
    qrAlt:'Payment QR',
    accessKey:'Private order access key (keep it secret)',copyAccess:'Copy key',
    lookupSecretPh:'Order access key',x402Label:'USDC · Base Sepolia testnet',
    walletPay:'Base Sepolia testnet payment',
    x402Pay:'Connect wallet and pay USDC (testnet)',x402Unavailable:'Wallet client is unavailable; refresh and try again',
    x402Starting:'Waiting for the wallet payment request. Check Base Sepolia, test USDC, and the amount; do not click again while it is pending.',
    x402Pending:'x402 settlement is pending. Check the order again shortly.',
    x402PriceMissing:'This package has no configured USDC testnet price',
    legacyClosed:'This historical order uses a retired payment method. Do not pay; contact support.',
    legacyPending:'This is a historical order using a retired payment method. Do not pay again; paid orders will be reconciled by an administrator.',
  }
};
let lang='zh', pkgId=null, payId=CFG.x402_enabled?'x402':null, orderId=null, timer=null, lastOrder=null;
let currentAccessSecret='';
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
  const isX402=!!CFG.x402_enabled;
  payId=isX402?'x402':null;
  document.getElementById('labNote').style.display='none';
  document.getElementById('note').style.display='none';
  document.getElementById('steps').textContent=isX402?t('x402Steps'):t('unavailable');
  const unavailable=document.getElementById('paymentUnavailable');
  unavailable.textContent=t('unavailable');
  unavailable.style.display=isX402?'none':'block';
  document.getElementById('labPkg').style.display=isX402?'block':'none';
  document.getElementById('pkgs').style.display=isX402?'flex':'none';
  document.getElementById('labPay').style.display=isX402?'block':'none';
  document.getElementById('pays').style.display=isX402?'flex':'none';
  document.getElementById('btnCreate').textContent=t('createX402');
  document.getElementById('btnCreate').disabled=!isX402;
  pkgs.innerHTML=''; pays.innerHTML='';
  (CFG.packages||[]).forEach(p=>{
    const d=document.createElement('div'); d.className='pkg'+(pkgId===p.id?' on':'');
    const price=payId==='x402' ? (p.price_usdc||t('x402PriceMissing')) : ('¥'+(p.price_cny||''));
    d.innerHTML='<b>'+esc(pkgLabel(p))+'</b><span>'+esc(price)+' · '+esc(p.minutes)+' '+esc(t('minutesUnit'))+'</span>';
    d.onclick=()=>{ pkgId=p.id; renderChoices(); };
    pkgs.appendChild(d);
  });
  const methods=isX402?[{id:'x402',label:t('x402Label'),label_en:t('x402Label')}]:[];
  methods.forEach(p=>{
    const d=document.createElement('div'); d.className='pay'+(payId===p.id?' on':'');
    d.innerHTML='<b>'+esc(payLabel(p))+'</b><span>'+esc(p.id==='x402'?t('walletPay'):t('personalQr'))+'</span>';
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
  document.getElementById('guideLink').textContent = t('guideLink');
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
  document.getElementById('accessLabel').textContent = t('accessKey')+': ';
  document.getElementById('copyAccess').textContent = t('copyAccess');
  document.getElementById('lookupSecret').placeholder = t('lookupSecretPh');
  document.getElementById('btnX402').textContent = t('x402Pay');
  document.getElementById('qrImg').alt = t('qrAlt');
  renderChoices();
  if(lastOrder) renderOrder(lastOrder);
  else renderChoices();
}
function setLang(l){ lang=(l==='en')?'en':'zh'; try{ localStorage.setItem('voice_portal_lang', lang); }catch(e){} applyStatic(); }
function accessStorageKey(id){ return 'voice_order_access_'+String(id||''); }
function accessFor(id){
  if(id===orderId && currentAccessSecret) return currentAccessSecret;
  try{
    const stored=sessionStorage.getItem(accessStorageKey(id));
    if(stored) return stored;
  }catch(e){}
  return document.getElementById('lookupSecret').value.trim();
}
function rememberAccess(id, secret){
  if(!id||!secret) return;
  currentAccessSecret=secret;
  try{ sessionStorage.setItem(accessStorageKey(id),secret); }catch(e){}
  document.getElementById('lookup').value=id;
  document.getElementById('lookupSecret').value=secret;
}
function showCode(code, minutes){
  show(codeBlock(code, minutes), true); bindCopy();
  if(timer){ clearInterval(timer); timer=null; }
}
function renderOrder(o){
  if(!o) return;
  lastOrder=o; orderId=o.id;
  document.getElementById('oid').textContent=o.id;
  document.getElementById('labOid').textContent=o.pay_method==='x402'?t('x402OidLab'):t('oidLab');
  const secret=accessFor(o.id);
  currentAccessSecret=secret;
  document.getElementById('accessRow').style.display=secret?'block':'none';
  document.getElementById('accessValue').textContent=secret;
  const m=(CFG.pay_methods||[]).find(x=>x.id===o.pay_method);
  const isX402=o.pay_method==='x402';
  document.getElementById('qrImg').style.display=(!isX402&&m)?'block':'none';
  document.getElementById('qrHint').style.display=(!isX402&&m)?'block':'none';
  document.getElementById('btnPaid').style.display='none';
  document.getElementById('btnX402').style.display=isX402?'block':'none';
  if(m&&!isX402){
    document.getElementById('qrImg').src=BASE+'assets/'+encodeURIComponent(m.qr)+'?t='+Date.now();
    document.getElementById('qrHint').textContent=payHint(m);
  }
  document.getElementById('payPanel').classList.add('show');
  if(!isX402&&o.status==='created'){
    show(esc(t('legacyClosed')),false);
    if(timer){ clearInterval(timer); timer=null; }
    return;
  }
  if(!isX402&&o.status==='awaiting_review'){
    show(esc(t('legacyPending')),null);
    startPoll();
    return;
  }
  if(o.status==='approved'||o.status==='fulfilled'){
    show(esc(orderDiag(o)||t('confirmed'))+'<div class="hint">'+esc(t('pendingPoll'))+'</div>', null);
    if(secret) fetchOrderCode(o.id,secret).catch(e=>show(esc(String(e)),false));
  }else if(o.status==='settling'||o.status==='settled'){
    show(esc(orderDiag(o)||t('x402Pending')), null);
    startPoll();
  }else if(o.status==='awaiting_review'){
    show(esc(orderDiag(o)||t('awaiting'))+'<div class="hint">'+esc(t('orderLab')+o.id)+esc(t('pendingPoll'))+'</div>', null);
  }else if(o.status==='rejected'){
    show(esc(orderDiag(o)||t('rejected')), false);
    if(timer){ clearInterval(timer); timer=null; }
  }else{
    show(esc(isX402&&o.status==='created'?t('x402Pay'):(orderDiag(o)||t('payScan'))), null);
  }
}
async function api(path, body, accessSecret){
  const headers={};
  if(body) headers['Content-Type']='application/json';
  if(accessSecret) headers['X-Order-Access']=accessSecret;
  const opt=body?{method:'POST',headers,body:JSON.stringify(body)}:{headers};
  const r=await fetch(BASE+path.replace(/^\//,''), opt);
  return {response:r, data:await r.json()};
}
async function fetchOrderCode(id,secret){
  const result=await api('api/order/code?id='+encodeURIComponent(id),null,secret);
  if(result.data.ok) showCode(result.data.code,result.data.order.minutes);
}
document.getElementById('btnCreate').onclick=async()=>{
  if(!pkgId||!payId){ show(esc(t('needPick')), false); return; }
  const j=await api('api/order/create',{package_id:pkgId,pay_method:payId,note:document.getElementById('note').value||''});
  if(!j.data.ok){ show(esc(errText(j.data)), false); return; }
  rememberAccess(j.data.order.id,j.data.access_secret);
  renderOrder(j.data.order);
  if(payId==='x402') show(esc(orderDiag(j.data.order)||t('x402Pay')),null);
};
document.getElementById('btnPaid').onclick=async()=>{
  if(!orderId) return;
  const j=await api('api/order/paid',{order_id:orderId},accessFor(orderId));
  if(!j.data.ok){ show(esc(errText(j.data)), false); return; }
  renderOrder(j.data.order); startPoll();
};
async function poll(){
  if(!orderId) return;
  const j=await api('api/order?id='+encodeURIComponent(orderId),null,accessFor(orderId));
  if(j.data.ok) renderOrder(j.data.order);
}
document.getElementById('btnX402').onclick=async()=>{
  if(!orderId) return;
  const secret=accessFor(orderId);
  if(!window.SecureDMX402||typeof window.SecureDMX402.pay!=='function'){
    show(esc(t('x402Unavailable')),false); return;
  }
  const pkg=(CFG.packages||[]).find(x=>x.id===lastOrder.package_id);
  if(!pkg||!pkg.price_usdc){ show(esc(t('x402PriceMissing')),false); return; }
  const button=document.getElementById('btnX402');
  button.disabled=true;
  show(esc(t('x402Starting')),null);
  try{
    const response=await window.SecureDMX402.pay({
      url:BASE+'api/topup/orders/'+encodeURIComponent(orderId)+'/pay',
      accessSecret:secret,
      body:{},
      maxAmount:'$2.00'
    });
    const data=await response.json();
    if(!response.ok){ show(esc(errText(data)||t('x402Pending')),response.status<400?true:false); return; }
    await poll();
  }catch(e){ show(esc(String(e&&e.message||e)),false); }
  finally{ button.disabled=false; }
};
document.getElementById('btnPoll').onclick=poll;
document.getElementById('btnLookup').onclick=async()=>{
  orderId=(document.getElementById('lookup').value||'').trim().toUpperCase();
  if(!orderId){ show(esc(t('needOid')), false); return; }
  try{
    const secret=accessFor(orderId);
    const j=await api('api/order?id='+encodeURIComponent(orderId),null,secret);
    if(!j.data.ok){ show(esc((j.data.error||t('queryFail'))+' — '+errText(j.data)), false); return; }
    currentAccessSecret=secret;
    renderOrder(j.data.order);
    document.getElementById('payPanel').classList.add('show');
    if(j.data.order && ['awaiting_review','settling','settled'].includes(j.data.order.status)) startPoll();
  }catch(e){ show(esc(t('queryErr')+e), false); }
};
document.getElementById('copyAccess').onclick=()=>copyText(currentAccessSecret);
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
<p class="mut">新订单只接受 Base Sepolia x402 测试网付款，facilitator 结算成功后自动发码。已停用微信/支付宝新收款；历史订单只用于管理员收尾。</p>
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
  <div class="stat">自动发码控制</div>
  <div class="row" style="margin-top:8px">
  <label class="chk"><input type="checkbox" id="autoAppr" disabled> 传统订单自动发码已停用</label>
  <label class="mut">延迟 <input id="autoDelay" type="number" min="0" step="10" value="120" disabled style="width:88px;padding:6px;border:1px solid #d6d3d1;border-radius:8px"> 秒</label>
  <label class="mut">金额上限 ¥ <input id="autoMax" type="number" min="0" step="1" placeholder="不限" disabled style="width:88px;padding:6px;border:1px solid #d6d3d1;border-radius:8px"></label>
  <button type="button" id="saveAuto" disabled>自动发码不可用</button>
  </div>
<div class="msg mut" id="autoMsg">自动发码设置已停用。新 x402 订单以 facilitator 结算回执为准；历史订单由管理员人工核验。</div>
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
  autoApprEl.checked=false;
  autoDelayEl.value=String(a.delay_sec!=null?a.delay_sec:120);
  autoMaxEl.value=(a.max_price_cny==null||a.max_price_cny==='')?'':String(a.max_price_cny);
  autoMsgEl.textContent='自动发码已移除；传统转账需人工核验，x402 需结算成功。';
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
      const price=o.price_usdc?(esc(o.price_usdc)+' USDC'):('¥'+esc(o.price_cny));
      d.innerHTML='<div><b>'+esc(o.id)+'</b> · <span class="mut">'+esc(o.status)+'</span>'
        +' · <b>'+price+'</b> · '+esc(o.minutes)+' 分钟 · '+esc(o.pay_method)+esc(by)+'</div>'
        +'<div class="mut">备注: '+esc(o.note||'-')+' · '+paid+'</div>'
        +'<div class="row">'
        +'<button type="button" data-a="copy">复制订单号</button>'
        +(o.status==='awaiting_review'||o.status==='created'
          ?((o.pay_method==='x402'?'':'<button type="button" data-a="ok">确认发码</button>')
            +'<button type="button" class="sec" data-a="no">拒绝</button>')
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

    def _mcp_internal_authorized(self) -> bool:
        if not MCP_INTERNAL_TOKEN:
            return False
        try:
            peer = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        return peer.is_loopback and hmac.compare_digest(
            self.headers.get("X-Portal-Internal-Token", ""),
            MCP_INTERNAL_TOKEN,
        )

    def _client_ip(self) -> str:
        # 仅信任反代设置的头：优先 X-Real-IP；XFF 取最后一跳(nginx 已用 $remote_addr 覆盖)
        xri = (self.headers.get("X-Real-IP") or "").strip()
        if xri:
            return _normalize_ip(xri)
        xff = (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
        if xff:
            return _normalize_ip(xff)
        return _normalize_ip(self.client_address[0] if self.client_address else "?")

    def _json(
        self,
        obj: dict[str, Any],
        code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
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
        if path.startswith("/api/internal/x402-mcp/"):
            if not self._mcp_internal_authorized():
                return self._json({"ok": False, "error": "unauthorized"}, 403)
            if path == "/api/internal/x402-mcp/packages":
                if not voice_x402.enabled():
                    return self._json({"ok": False, "error": "x402_disabled"}, 503)
                packages = [
                    {
                        "id": str(package.get("id") or ""),
                        "label": str(package.get("label") or package.get("id") or ""),
                        "minutes": int(package.get("minutes") or 0),
                        "price_usdc": str(package.get("price_usdc") or ""),
                    }
                    for package in (load_cfg().get("packages") or [])
                    if isinstance(package, dict)
                    and _valid_usdc_price(package.get("price_usdc"))
                    and int(package.get("minutes") or 0) > 0
                ]
                return self._json({
                    "ok": True,
                    "network": voice_x402.NETWORK,
                    "asset": voice_x402.USDC_ASSET,
                    "packages": packages,
                })
            if path == "/api/internal/x402-mcp/order":
                order_id = (q.get("id") or [""])[0].strip().upper()
                if (q.get("code") or ["0"])[0] == "1":
                    return self._json(
                        get_order_code(order_id, self.headers.get("X-Order-Access", ""))
                    )
                return self._json(
                    get_order(order_id, self.headers.get("X-Order-Access", ""))
                )
            return self._json({"ok": False, "error": "not_found"}, 404)
        if path in ("/", "/index.html"):
            cfg = load_cfg()
            base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
            if not base.endswith("/"):
                base += "/"
            x402_enabled = voice_x402.enabled()
            x402_asset = _x402_client_asset_path() if x402_enabled else None
            x402_asset_version = str(x402_asset.stat().st_mtime_ns) if x402_asset else "missing"
            page = (
                _PAGE.replace("__BASE__", json.dumps(base))
                .replace(
                    "__X402_SCRIPT__",
                    f'<script src="{urllib.parse.quote(base, safe="/")}assets/voice_x402.js?v={x402_asset_version}" defer></script>'
                    if x402_enabled
                    else "",
                )
                .replace("__CFG__", json.dumps({
                    "title": "密信语音 · x402 测试网充值",
                    "title_en": "SecureDM Voice · x402 Testnet Top-Up",
                    "warning": _default_warning("zh"),
                    "warning_en": _default_warning("en"),
                    "promo_html": cfg.get("promo_html") or _default_promo_html("zh"),
                    "promo_html_en": cfg.get("promo_html_en") or _default_promo_html("en"),
                    "packages": cfg.get("packages") or [],
                    "pay_methods": [],
                    "x402_enabled": x402_enabled,
                    "auto_approve": get_auto_approve_settings(),
                }, ensure_ascii=False))
            )
            return self._html(page)
        if path == "/guide":
            base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
            if not base.endswith("/"):
                base += "/"
            guide_path = _HERE / "web_assets" / "voice_x402_guide.html"
            if not guide_path.is_file():
                return self._json({"ok": False, "error": "payment_guide_missing"}, 503)
            enabled = voice_x402.enabled()
            status_zh = (
                "x402 测试网付款开关已开启；仍须核对充值页和钱包请求"
                if enabled
                else "充值暂未开放，不能付款"
            )
            status_en = (
                "the x402 testnet payment switch is on; verify the top-up page and wallet request"
                if enabled
                else "top-ups are unavailable; payments cannot be made"
            )
            guide = (
                guide_path.read_text(encoding="utf-8")
                .replace("__BASE__", urllib.parse.quote(base, safe="/"))
                .replace("__PAYMENT_STATUS_ZH__", status_zh)
                .replace("__PAYMENT_STATUS_EN__", status_en)
            )
            return self._html(guide)
        if path == "/admin":
            base = os.environ.get("VOICE_PORTAL_PUBLIC_BASE", "/").strip() or "/"
            if not base.endswith("/"):
                base += "/"
            return self._html(_ADMIN.replace("__BASE__", json.dumps(base)))
        if path.startswith("/assets/"):
            name = Path(path[len("/assets/") :]).name
            if name == "voice_x402.js":
                if not voice_x402.enabled():
                    self.send_response(404)
                    self.end_headers()
                    return
                fp = _x402_client_asset_path()
                if fp is None:
                    return self._json({"ok": False, "error": "x402_client_asset_missing"}, 503)
                data = fp.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "public, max-age=3600")
                self.end_headers()
                self.wfile.write(data)
                return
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
            return self._json(get_order(oid, self.headers.get("X-Order-Access", "")))
        if path == "/api/order/code":
            if not _lookup_rate_ok(self._client_ip()):
                return self._json({"ok": False, "error": "rate_limited",
                                   "diagnosable": "查询过于频繁，请稍后再试"}, 429)
            oid = (q.get("id") or [""])[0].strip().upper()
            return self._json(get_order_code(oid, self.headers.get("X-Order-Access", "")))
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
        if path.startswith("/api/internal/x402-mcp/"):
            if not self._mcp_internal_authorized():
                return self._json({"ok": False, "error": "unauthorized"}, 403)
            body = self._read_json()
            if path == "/api/internal/x402-mcp/order":
                return self._json(
                    create_mcp_x402_order(
                        str(body.get("package_id") or ""),
                        body.get("payment") if isinstance(body.get("payment"), dict) else {},
                    )
                )
            if path == "/api/internal/x402-mcp/settle":
                return self._json(
                    finalize_mcp_x402_order(
                        str(body.get("order_id") or "").strip().upper(),
                        body.get("receipt") if isinstance(body.get("receipt"), dict) else {},
                    )
                )
            return self._json({"ok": False, "error": "not_found"}, 404)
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
            return self._json(
                mark_paid(
                    str(body.get("order_id") or "").strip().upper(),
                    self.headers.get("X-Order-Access", ""),
                )
            )
        x402_match = re.fullmatch(r"/api/topup/orders/([A-Z0-9]+)/pay", path)
        if x402_match:
            result, status, response_headers = x402_pay_order(
                x402_match.group(1),
                self.headers.get("X-Order-Access", ""),
                self.headers.get("PAYMENT-SIGNATURE", ""),
            )
            return self._json(result, status, response_headers)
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
    if _env_truthy("VOICE_X402_ENABLED"):
        print(f"Base Sepolia x402 enabled={voice_x402.enabled()} network={voice_x402.NETWORK}")
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"voice_code_portal http://{HOST}:{PORT}/  admin=/admin  assets={ASSETS}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        _AUTO_STOP.set()
        pass


if __name__ == "__main__":
    main()
