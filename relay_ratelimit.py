"""relay_ratelimit.py — 中继 per-IP 限流（方案1：取代用户级 token 的滥用防护）。

设计：
- 无账号 IM 无法"封号"，滥用防护落在 IP 层：join 频率 + 每 IP 并发连接数。
- 纯内存滑动窗口（进程重启即清零，可接受）；无外部依赖、线程安全由 asyncio 单循环保证。
- 环境变量可配：
    RELAY_JOIN_WINDOW_SEC  默认 60（join 统计窗口）
    RELAY_JOIN_MAX         默认 20（每窗口每 IP 最多 join 次数）
    RELAY_CONN_MAX_PER_IP  默认 30（每 IP 同时在线连接数上限）
- 用 ws.remote_address 取 IP；取不到时按 "unknown" 归一类（本地/异常连接）。
"""
from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from typing import Any


def _env_int(name: str, default: int, lo: int = 1, hi: int = 10000) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, "").strip() or default)))
    except (ValueError, TypeError):
        return default


JOIN_WINDOW = _env_int("RELAY_JOIN_WINDOW_SEC", 60)
JOIN_MAX = _env_int("RELAY_JOIN_MAX", 20)
CONN_MAX = _env_int("RELAY_CONN_MAX_PER_IP", 30)

# ip -> deque[timestamp]
_join_hits: dict[str, deque[float]] = defaultdict(deque)

# 信令速率（per-IP）；SDP/ICE 在群语音建连时瞬时较多，上限放宽到 200/10s
SIGNAL_WINDOW = _env_int("RELAY_SIGNAL_WINDOW_SEC", 10)
SIGNAL_MAX = _env_int("RELAY_SIGNAL_MAX", 200)
_signal_hits: dict[str, deque[float]] = defaultdict(deque)
# ip -> set[connection]  (弱引用语义：断开时由调用方 release)
_conns: dict[str, set[Any]] = defaultdict(set)


def peer_ip(ws: Any) -> str:
    """从 websockets 连接取对端 IP；失败回落 'unknown'。"""
    try:
        addr = ws.remote_address
        if addr:
            return str(addr[0])
    except Exception:  # noqa: BLE001
        pass
    return "unknown"


def allow_join(ws: Any) -> tuple[bool, str]:
    """检查 join 频率 + 并发连接数。返回 (是否放行, 拒绝原因)。"""
    ip = peer_ip(ws)
    now = time.time()
    hits = _join_hits[ip]
    while hits and hits[0] < now - JOIN_WINDOW:
        hits.popleft()
    if len(hits) >= JOIN_MAX:
        return False, f"来自该 IP 的加入请求过于频繁({JOIN_WINDOW}s 内上限 {JOIN_MAX})，请稍后再试。"
    if len(_conns.get(ip, ())) >= CONN_MAX:
        return False, f"来自该 IP 的连接数已达上限({CONN_MAX})，请关闭多余窗口。"
    hits.append(now)
    return True, ""


def acquire(ws: Any) -> None:
    """连接建立后登记（与 allow_join 配对调用）。"""
    _conns[peer_ip(ws)].add(ws)


def release(ws: Any) -> None:
    """连接断开时释放登记。"""
    ip = peer_ip(ws)
    s = _conns.get(ip)
    if s is not None:
        s.discard(ws)
        if not s:
            _conns.pop(ip, None)


def allow_signal(ws: Any) -> bool:
    """per-IP 信令速率限制（防灌水/DoS）。超过窗口上限返回 False。"""
    ip = peer_ip(ws)
    now = time.time()
    hits = _signal_hits[ip]
    while hits and hits[0] < now - SIGNAL_WINDOW:
        hits.popleft()
    if len(hits) >= SIGNAL_MAX:
        return False
    hits.append(now)
    return True


def stats() -> dict[str, Any]:
    """调试用：当前各 IP 的连接数。"""
    return {"join_window_sec": JOIN_WINDOW, "join_max": JOIN_MAX,
            "conn_max_per_ip": CONN_MAX,
            "signal_window_sec": SIGNAL_WINDOW, "signal_max": SIGNAL_MAX,
            "ips": {ip: len(s) for ip, s in _conns.items()}}
