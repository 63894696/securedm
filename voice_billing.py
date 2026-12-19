"""voice_billing.py — 密信群语音频道最小套餐账本

产品口径(2026-11-22 早期活动):
  - 私信文字 / 1:1 P2P 通话:免费(不经本模块)
  - 群「语音频道」(信令 room 前缀 voice-):每月赠送 + 充值预付
  - 早期不做「充值按月清零」:预付时长可用至当年活动截止日(默认 2026-12-31 北京时间)
  - 每月赠送默认 120 分钟,**未用完可累积到下月**(不重置清零)
  - 兑换码人工发放;支付 webhook 以后再接

环境变量:
  VOICE_BILLING_ENABLED   默认 1;设 0 关闭门禁(紧急旁路)
  VOICE_TRIAL_MINUTES     每自然月赠送额度,默认 120
  VOICE_CAMPAIGN_END      预付余额截止日 YYYY-MM-DD(默认 2026-12-31,按北京时间 23:59:59)
  VOICE_BILLING_PATH      JSON 账本路径
  VOICE_BILLING_AUDIT     追加审计 jsonl(可异地拷);默认账本同目录

CLI:
  python voice_billing.py status <account>
  python voice_billing.py mint <minutes> [--count N] [--days D] [--note ...]
  python voice_billing.py grant <account> <minutes> [--note ...]
  python voice_billing.py simulate-pay <account> <minutes> [--days D] [--note ...]
      # 模拟「付款成功 webhook → 自动发码并兑入该账号」(内测用)

兑换码有效期:
  默认不过期(只用 used 一次性)。mint/simulate-pay 传 --days N 则从**发码时刻**起 N 个自然日(按秒: now+N*86400)后不可兑。
  活动期建议把码有效期对齐到 VOICE_CAMPAIGN_END(发码站 code_days)。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[misc, assignment]


def _default_store() -> Path:
    env = os.environ.get("VOICE_BILLING_PATH", "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".local" / "share" / "aureon" / "voice_billing.json"


def _default_audit() -> Path:
    env = os.environ.get("VOICE_BILLING_AUDIT", "").strip()
    if env:
        return Path(env).expanduser()
    return _default_store().with_name("voice_billing_audit.jsonl")


STORE_PATH = _default_store()
AUDIT_PATH = _default_audit()
_LOCK = threading.RLock()
_CN_TZ = ZoneInfo("Asia/Shanghai") if ZoneInfo is not None else timezone(timedelta(hours=8))


def billing_enabled() -> bool:
    v = os.environ.get("VOICE_BILLING_ENABLED", "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def trial_seconds() -> int:
    try:
        minutes = int(os.environ.get("VOICE_TRIAL_MINUTES", "120"))
    except ValueError:
        minutes = 120
    return max(0, minutes) * 60


def campaign_end_ts() -> float:
    """预付(充值)时长可用截止:北京时间当日 23:59:59。默认 2026-12-31。"""
    raw = (os.environ.get("VOICE_CAMPAIGN_END") or "2026-12-31").strip()
    try:
        y, m, d = [int(x) for x in raw.split("-", 2)]
        end = datetime(y, m, d, 23, 59, 59, tzinfo=_CN_TZ)
    except Exception:  # noqa: BLE001
        end = datetime(2026, 12, 31, 23, 59, 59, tzinfo=_CN_TZ)
    return end.timestamp()


def campaign_end_label() -> str:
    dt = datetime.fromtimestamp(campaign_end_ts(), tz=_CN_TZ)
    return dt.strftime("%Y-%m-%d")


def days_until_campaign_end() -> int:
    """发码站对齐活动截止的推荐有效天数(至少 1)。"""
    left = campaign_end_ts() - time.time()
    return max(1, int(left // 86400) + 1)


def _period_key(ts: float | None = None) -> str:
    # 按北京时间自然月切赠送,与用户日历一致
    dt = datetime.fromtimestamp(ts or time.time(), tz=_CN_TZ)
    return f"{dt.year:04d}-{dt.month:02d}"


def _empty() -> dict[str, Any]:
    return {"version": 1, "accounts": {}, "codes": {}, "updated_at": 0}


def _load() -> dict[str, Any]:
    path = STORE_PATH
    if not path.exists():
        return _empty()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return _empty()
        data.setdefault("accounts", {})
        data.setdefault("codes", {})
        return data
    except Exception:  # noqa: BLE001
        return _empty()


def _save(data: dict[str, Any]) -> None:
    path = STORE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = time.time()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _code_tag(code: str) -> str:
    """审计/备注里不落兑换码明文(仅不可逆短哈希,便于对账)。"""
    return hashlib.sha256(("voice-code:" + str(code or "")).encode("utf-8")).hexdigest()[:16]


def _audit(event: str, **fields: Any) -> None:
    try:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": time.time(), "event": event, **fields}
        with AUDIT_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass


def _stamp_balance_expiry(cur: dict[str, Any]) -> None:
    """预付余额统一对齐活动截止日(早期不做按月清零充值时长)。"""
    end = campaign_end_ts()
    prev = cur.get("balance_expires_at")
    try:
        prev_f = float(prev) if prev is not None else 0.0
    except (TypeError, ValueError):
        prev_f = 0.0
    # 取较晚者,避免运营延长活动时把已有余额截短
    cur["balance_expires_at"] = max(prev_f, end) if prev_f > 0 else end


def _effective_balance_sec(cur: dict[str, Any]) -> int:
    bal = int(cur.get("balance_sec") or 0)
    if bal <= 0:
        return 0
    exp = cur.get("balance_expires_at")
    if exp is None:
        # 旧账无截止字段:按当前活动截止补齐
        _stamp_balance_expiry(cur)
        exp = cur.get("balance_expires_at")
    try:
        if exp is not None and time.time() > float(exp):
            return 0
    except (TypeError, ValueError):
        pass
    return bal


def _ensure_account(data: dict[str, Any], account: str) -> dict[str, Any]:
    account = (account or "").strip()[:128] or "anon"
    accs = data["accounts"]
    period = _period_key()
    cur = accs.get(account)
    if not isinstance(cur, dict):
        quota = trial_seconds()
        cur = {
            "period": period,
            "included_quota_sec": quota,
            "included_remaining_sec": quota,
            "balance_sec": 0,
            "created_at": time.time(),
        }
        _stamp_balance_expiry(cur)
        accs[account] = cur
        _audit("account_created", account=account, included_quota_sec=quota, period=period)
        return cur
    if int(cur.get("balance_sec") or 0) > 0 and not cur.get("balance_expires_at"):
        _stamp_balance_expiry(cur)
    if cur.get("period") != period:
        # 早期活动:月赠未用完可累积(不清零);充值余额跨月保留至活动截止
        leftover = max(0, int(cur.get("included_remaining_sec") or 0))
        quota = trial_seconds()
        cur["period"] = period
        cur["included_quota_sec"] = quota
        cur["included_remaining_sec"] = leftover + quota
        _audit(
            "period_rollover",
            account=account,
            period=period,
            included_quota_sec=quota,
            carried_included_sec=leftover,
            gift_policy="accumulate",
        )
    return cur


def remaining_seconds(account: str) -> int:
    with _LOCK:
        data = _load()
        cur = _ensure_account(data, account)
        _save(data)
        return int(cur.get("included_remaining_sec") or 0) + _effective_balance_sec(cur)


def plan_snapshot(account: str) -> dict[str, Any]:
    with _LOCK:
        data = _load()
        cur = _ensure_account(data, account)
        _save(data)
        inc = int(cur.get("included_remaining_sec") or 0)
        bal_raw = int(cur.get("balance_sec") or 0)
        bal = _effective_balance_sec(cur)
        end_ts = float(cur.get("balance_expires_at") or campaign_end_ts())
        return {
            "enabled": billing_enabled(),
            "account": account,
            "period": cur.get("period"),
            "included_quota_sec": int(cur.get("included_quota_sec") or 0),
            "included_remaining_sec": inc,
            "balance_sec": bal,
            "balance_raw_sec": bal_raw,
            "balance_expires_at": end_ts,
            "campaign_end": campaign_end_label(),
            "gift_policy": "accumulate",
            "gift_minutes_per_month": int(trial_seconds() // 60),
            "remaining_sec": inc + bal,
            "remaining_minutes": round((inc + bal) / 60.0, 1),
        }


def can_join(account: str) -> tuple[bool, dict[str, Any]]:
    """进语音频道前门禁。关闭计费时永远允许。"""
    snap = plan_snapshot(account)
    if not snap["enabled"]:
        snap["ok"] = True
        snap["reason"] = "billing_disabled"
        return True, snap
    if snap["remaining_sec"] > 0:
        snap["ok"] = True
        snap["reason"] = "ok"
        return True, snap
    snap["ok"] = False
    snap["reason"] = "voice_quota_exhausted"
    return False, snap


def consume(account: str, seconds: int, *, room: str = "") -> tuple[bool, dict[str, Any]]:
    """扣减人·秒。先扣赠送 included,再扣未过期 balance。返回是否仍有剩余。"""
    seconds = max(0, int(seconds))
    with _LOCK:
        data = _load()
        cur = _ensure_account(data, account)
        if not billing_enabled():
            _save(data)
            return True, plan_snapshot(account)
        left = seconds
        inc = int(cur.get("included_remaining_sec") or 0)
        take = min(inc, left)
        cur["included_remaining_sec"] = inc - take
        left -= take
        if left:
            bal = _effective_balance_sec(cur)
            take2 = min(bal, left)
            # 过期余额视为不可用;只从有效余额扣
            if take2:
                cur["balance_sec"] = max(0, int(cur.get("balance_sec") or 0) - take2)
            left -= take2
        _save(data)
        rem = int(cur.get("included_remaining_sec") or 0) + _effective_balance_sec(cur)
        # 若本 tick 未扣完(额度在 tick 中耗尽),仍算消费成功但下一 tick 应踢出
        depleted = rem <= 0
        _audit(
            "consume",
            account=account,
            seconds=seconds,
            room=room,
            remaining=rem,
            depleted=depleted,
        )
        snap = {
            "ok": not depleted,
            "reason": "ok" if not depleted else "voice_quota_exhausted",
            "account": account,
            "remaining_sec": rem,
            "period": cur.get("period"),
            "campaign_end": campaign_end_label(),
        }
        return (not depleted), snap


def grant_seconds(account: str, seconds: int, *, note: str = "", source: str = "grant") -> dict[str, Any]:
    seconds = max(0, int(seconds))
    with _LOCK:
        data = _load()
        cur = _ensure_account(data, account)
        cur["balance_sec"] = int(cur.get("balance_sec") or 0) + seconds
        _stamp_balance_expiry(cur)
        _save(data)
        _audit("grant", account=account, seconds=seconds, note=note, source=source)
        return plan_snapshot(account)


def mint_codes(
    minutes: int,
    count: int = 1,
    *,
    note: str = "",
    days: int | None = None,
) -> list[str]:
    """发兑换码。days=None 不过期; days=N 从发码时刻起 N*86400 秒后失效。"""
    minutes = max(1, int(minutes))
    count = max(1, min(100, int(count)))
    expires_at = None
    if days is not None:
        days_i = max(1, int(days))
        expires_at = time.time() + days_i * 86400
    codes: list[str] = []
    with _LOCK:
        data = _load()
        for _ in range(count):
            code = "VX-" + secrets.token_hex(4).upper() + "-" + secrets.token_hex(2).upper()
            row: dict[str, Any] = {
                "seconds": minutes * 60,
                "minutes": minutes,
                "used": False,
                "note": note,
                "created_at": time.time(),
            }
            if expires_at is not None:
                row["expires_at"] = expires_at
                row["expires_days"] = int(days)  # type: ignore[arg-type]
            data["codes"][code] = row
            codes.append(code)
            _audit("mint", code_tag=_code_tag(code), minutes=minutes, note=note,
                   expires_at=expires_at)
        _save(data)
    return codes


def mint_code_once(
    minutes: int,
    grant_ref: str,
    *,
    note: str = "",
    days: int | None = None,
) -> str:
    """Mint or return the single redeem code associated with a stable grant reference."""
    minutes = max(1, int(minutes))
    grant_ref = str(grant_ref or "").strip()
    if not grant_ref:
        raise ValueError("grant_ref_required")
    expires_at = None
    if days is not None:
        days_i = max(1, int(days))
        expires_at = time.time() + days_i * 86400
    with _LOCK:
        data = _load()
        for code, row in data["codes"].items():
            if isinstance(row, dict) and row.get("grant_ref") == grant_ref:
                return code
        code = "VX-" + secrets.token_hex(4).upper() + "-" + secrets.token_hex(2).upper()
        row = {
            "seconds": minutes * 60,
            "minutes": minutes,
            "used": False,
            "note": note,
            "grant_ref": grant_ref,
            "created_at": time.time(),
        }
        if expires_at is not None:
            row["expires_at"] = expires_at
            row["expires_days"] = int(days)  # type: ignore[arg-type]
        data["codes"][code] = row
        _save(data)
        _audit(
            "mint",
            code_tag=_code_tag(code),
            minutes=minutes,
            note=note,
            grant_ref=grant_ref,
            expires_at=expires_at,
        )
        return code


def _take_code(data: dict[str, Any], code: str, *, used_by: str) -> tuple[bool, dict[str, Any]]:
    """从账本核销一枚码(标记 used),返回 seconds。不入账到账户。"""
    entry = data.get("codes", {}).get(code)
    if not isinstance(entry, dict):
        return False, {"ok": False, "error": "invalid_code", "diagnosable": "兑换码无效"}
    if entry.get("used"):
        return False, {"ok": False, "error": "code_used", "diagnosable": "兑换码已使用"}
    exp = entry.get("expires_at")
    if exp is not None:
        try:
            if time.time() > float(exp):
                return False, {
                    "ok": False,
                    "error": "code_expired",
                    "diagnosable": "兑换码已过期(从发码日起算的有效期已过)",
                }
        except (TypeError, ValueError):
            pass
    seconds = int(entry.get("seconds") or 0)
    if seconds <= 0:
        return False, {"ok": False, "error": "empty_code", "diagnosable": "兑换码额度为 0"}
    entry["used"] = True
    entry["used_by"] = used_by
    entry["used_at"] = time.time()
    return True, {"ok": True, "seconds": seconds, "minutes": round(seconds / 60.0, 1)}


def consume_code(code: str, *, used_by: str = "consume") -> tuple[bool, dict[str, Any]]:
    """仅核销兑换码并返回分钟数(供远程发码站→本机入账)。"""
    code = (code or "").strip().upper()
    if not code:
        return False, {"ok": False, "error": "need_code", "diagnosable": "需要兑换码"}
    with _LOCK:
        data = _load()
        ok, info = _take_code(data, code, used_by=used_by)
        if ok:
            _save(data)
            _audit("consume_code", code_tag=_code_tag(code), seconds=info.get("seconds"), used_by=used_by)
        return ok, info


def redeem(account: str, code: str) -> tuple[bool, dict[str, Any]]:
    account = (account or "").strip()[:128]
    code = (code or "").strip().upper()
    if not account or not code:
        return False, {"ok": False, "error": "need_account_and_code", "diagnosable": "需要账号与兑换码"}
    with _LOCK:
        data = _load()
        ok, info = _take_code(data, code, used_by=account)
        if not ok:
            return False, info
        seconds = int(info["seconds"])
        cur = _ensure_account(data, account)
        cur["balance_sec"] = int(cur.get("balance_sec") or 0) + seconds
        _stamp_balance_expiry(cur)
        _save(data)
        _audit("redeem", account=account, code_tag=_code_tag(code), seconds=seconds)
        snap = plan_snapshot(account)
        snap["ok"] = True
        snap["redeemed_sec"] = seconds
        snap["redeemed_minutes"] = round(seconds / 60.0, 1)
        return True, snap


def simulate_pay(
    account: str,
    minutes: int,
    *,
    days: int | None = 30,
    note: str = "simulate-pay",
) -> dict[str, Any]:
    """内测:模拟付款成功 → 自动发一枚码并立刻兑入 account(等同未来 webhook)。"""
    account = (account or "").strip()[:128]
    if not account:
        return {"ok": False, "error": "need_account", "diagnosable": "需要 account=密信 user_id"}
    before = plan_snapshot(account)
    codes = mint_codes(minutes, 1, note=note, days=days)
    code = codes[0]
    ok, snap = redeem(account, code)
    return {
        "ok": ok,
        "simulated": True,
        "code": code,
        "minutes": minutes,
        "expires_days": days,
        "before_remaining_sec": before.get("remaining_sec"),
        "after": snap if ok else None,
        "error": None if ok else snap.get("error"),
        "diagnosable": (
            f"已模拟付款并发码兑入 +{minutes} 分钟"
            if ok
            else str(snap.get("diagnosable") or snap.get("error") or "")
        ),
    }


def reconciliation_hint() -> dict[str, Any]:
    """运维粗对账:账户剩余合计 vs 未用兑换码。"""
    with _LOCK:
        data = _load()
        rem = 0
        for cur in data.get("accounts", {}).values():
            if isinstance(cur, dict):
                rem += int(cur.get("included_remaining_sec") or 0) + _effective_balance_sec(cur)
        unused = 0
        for entry in data.get("codes", {}).values():
            if isinstance(entry, dict) and not entry.get("used"):
                unused += int(entry.get("seconds") or 0)
        return {
            "accounts": len(data.get("accounts") or {}),
            "remaining_sec_sum": rem,
            "unused_code_sec_sum": unused,
            "store": str(STORE_PATH),
            "audit": str(AUDIT_PATH),
            "enabled": billing_enabled(),
        }


def _cli() -> None:
    p = argparse.ArgumentParser(description="SecureDM voice billing")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="show plan")
    s.add_argument("account")

    m = sub.add_parser("mint", help="mint redeem codes")
    m.add_argument("minutes", type=int)
    m.add_argument("--count", type=int, default=1)
    m.add_argument("--days", type=int, default=None, help="valid days from mint time; omit=never expire")
    m.add_argument("--note", default="")

    g = sub.add_parser("grant", help="grant prepaid seconds/minutes to account")
    g.add_argument("account")
    g.add_argument("minutes", type=int)
    g.add_argument("--note", default="")

    sp = sub.add_parser("simulate-pay", help="simulate paid webhook: mint+auto-redeem into account")
    sp.add_argument("account")
    sp.add_argument("minutes", type=int)
    sp.add_argument("--days", type=int, default=30, help="code TTL days from mint (default 30)")
    sp.add_argument("--note", default="simulate-pay")

    sub.add_parser("recon", help="print reconciliation hint")

    args = p.parse_args()
    if args.cmd == "status":
        print(json.dumps(plan_snapshot(args.account), ensure_ascii=False, indent=2))
    elif args.cmd == "mint":
        codes = mint_codes(args.minutes, args.count, note=args.note, days=args.days)
        print(json.dumps({
            "ok": True,
            "codes": codes,
            "minutes": args.minutes,
            "expires_days": args.days,
        }, ensure_ascii=False, indent=2))
    elif args.cmd == "grant":
        snap = grant_seconds(args.account, args.minutes * 60, note=args.note, source="cli")
        print(json.dumps(snap, ensure_ascii=False, indent=2))
    elif args.cmd == "simulate-pay":
        print(json.dumps(
            simulate_pay(args.account, args.minutes, days=args.days, note=args.note),
            ensure_ascii=False,
            indent=2,
        ))
    elif args.cmd == "recon":
        print(json.dumps(reconciliation_hint(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _cli()
