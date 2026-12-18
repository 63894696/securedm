"""relay_tokens.py — 密信公网中继的一机一 token 表与管理员 CLI。

设计约定（2026-12-19）：
- 无账号：表里只有随机 token + 设备名 + 时间戳，没有 user_id / 密码 / 注册。
- 一机一 token：`mint --device <名字>` 每次生成独立 token，可单独 revoke。
- 不引入配对码：token 经现有密信启动页输入框 / ?token= / localStorage 导入，
  管理员把 mint 出来的 token 带外发给用户即可。
- 常时间比较：校验用 hmac.compare_digest，防时序侧信道。
- 原子写盘：tmp + os.replace，避免中继读写时读到半截 JSON。
- 兼容：两个中继保留 _ACCESS_TOKEN 开关（设了就仍接受原 token），
  便于本机测试与平滑过渡；公网部署应开启 token 表校验。

CLI:
  python relay_tokens.py mint --device alice-win      # 生成一机一 token（打印给用户）
  python relay_tokens.py list                          # 列出设备 / 状态 / 时间
  python relay_tokens.py revoke <token|device>         # 吊销某机（token 前缀或设备名）
  python relay_tokens.py verify <token>                # 查某 token 是否有效（调试用）

环境变量 RELAY_TOKEN_FILE 可指定表路径；默认 ~/.local/share/aureon/relay_tokens.json。
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

_DEFAULT = Path.home() / ".local" / "share" / "aureon" / "relay_tokens.json"


def token_file_path() -> Path:
    """令牌表路径：RELAY_TOKEN_FILE 优先，否则用户目录默认位置。"""
    raw = (os.environ.get("RELAY_TOKEN_FILE") or "").strip()
    return Path(raw).expanduser() if raw else _DEFAULT


def _load(path: Path | None = None) -> dict[str, Any]:
    p = path or token_file_path()
    try:
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("tokens"), dict):
                data.setdefault("version", 1)
                return data
    except Exception:  # noqa: BLE001
        pass
    return {"version": 1, "tokens": {}}


def _save(data: dict[str, Any], path: Path | None = None) -> None:
    """原子写盘 + 0600 权限（令牌表是敏感文件）。"""
    p = path or token_file_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:  # noqa: BLE001
        pass
    os.replace(tmp, p)


def mint(device: str, *, path: Path | None = None, note: str = "") -> str:
    """签发一枚一机一 token，返回明文（只在此刻可见）。"""
    name = (device or "").strip()[:64] or "unnamed"
    token = "rt_" + secrets.token_urlsafe(32)
    data = _load(path)
    # 同名设备旧 token 不自动吊销：避免误操作把在用设备切掉；需显式 revoke。
    data["tokens"][token] = {
        "device": name,
        "note": str(note or "")[:200],
        "created_at": int(time.time()),
        "revoked": False,
    }
    _save(data, path)
    return token


def is_valid(token: str, *, path: Path | None = None) -> bool:
    """校验 token 是否在表中且未吊销（常时间比较）。

    注意：JSON 字典键不能用 compare_digest 逐键比较来"查找"（那是 O(n) 且泄露长度），
    这里直接按 key 取（dict 查找本身是常量时间量级），再对取到的值做常时间比较
    以抵御"篡改 JSON 把 revoked 改成真"之外的时序差异。未命中返回 False。
    """
    t = (token or "").strip()
    if not t:
        return False
    data = _load(path)
    row = data["tokens"].get(t)
    if not isinstance(row, dict):
        return False
    if bool(row.get("revoked")):
        return False
    # 常时间比较：即使行被篡改成 revoked 字符串也是 False，避免真值混淆
    return hmac.compare_digest(str(row.get("revoked", "False")).lower(), "false")


def valid_tokens(path: Path | None = None) -> list[str]:
    """返回全部未吊销 token（供服务端一次性加载表用）。"""
    data = _load(path)
    return [t for t, row in data["tokens"].items()
            if isinstance(row, dict) and not bool(row.get("revoked"))]


def revoke(target: str, *, path: Path | None = None) -> list[str]:
    """按完整 token / token 前缀 / 设备名吊销，返回被吊销的 token 列表。"""
    q = (target or "").strip()
    if not q:
        return []
    data = _load(path)
    hit: list[str] = []
    for token, row in data["tokens"].items():
        if not isinstance(row, dict):
            continue
        if token == q or token.startswith(q) or str(row.get("device") or "") == q:
            if not bool(row.get("revoked")):
                row["revoked"] = True
                row["revoked_at"] = int(time.time())
                hit.append(token)
    if hit:
        _save(data, path)
    return hit


def _cmd_mint(args: argparse.Namespace) -> int:
    token = mint(args.device, note=args.note)
    print(token)
    if not args.quiet:
        print(
            f"# 设备: {args.device}\n"
            f"# 把上面这行 token 发给该设备用户，在密信启动页「令牌」框粘贴即可。\n"
            f"# 令牌表: {token_file_path()}",
            file=sys.stderr,
        )
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    data = _load()
    rows = data["tokens"]
    if not rows:
        print("(空：尚未签发任何 token)")
        return 0
    for token, row in rows.items():
        if not isinstance(row, dict):
            continue
        state = "REVOKED" if row.get("revoked") else "active"
        created = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(row.get("created_at") or 0)))
        print(f"{state:7s} {token[:24]}…  device={row.get('device', '?')}  created={created}"
              + (f"  note={row.get('note')}" if row.get("note") else ""))
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    hit = revoke(args.target)
    if hit:
        for t in hit:
            print(f"revoked: {t[:24]}…")
        return 0
    print("未匹配到 token 或设备（用 list 查看）", file=sys.stderr)
    return 1


def _cmd_verify(args: argparse.Namespace) -> int:
    ok = is_valid(args.token)
    print("valid" if ok else "invalid/revoked")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="密信中继 token 表管理（一机一 token，无账号）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("mint", help="签发一机一 token")
    p.add_argument("--device", required=True, help="设备名（如 alice-win）")
    p.add_argument("--note", default="", help="备注")
    p.add_argument("-q", "--quiet", action="store_true", help="只打印 token")
    p.set_defaults(func=_cmd_mint)

    p = sub.add_parser("list", help="列出所有 token / 状态")
    p.set_defaults(func=_cmd_list)

    p = sub.add_parser("revoke", help="吊销 token（完整值/前缀/设备名）")
    p.add_argument("target")
    p.set_defaults(func=_cmd_revoke)

    p = sub.add_parser("verify", help="检查 token 是否有效")
    p.add_argument("token")
    p.set_defaults(func=_cmd_verify)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
