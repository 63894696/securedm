#!/usr/bin/env python3
"""SecureDM 远端 Agent peer —— 长轮询开放 API，交产物。

用法（一次性，e2e）：
  python3 securedm_remote_peer.py \\
    --base http://100.x.x.x:18891 --token <L4> --seat worker-glm --room p3b2-xmachine

用法（常驻，B1）：
  python3 securedm_remote_peer.py --daemon \\
    --base http://100.x.x.x:18891 --token <L4> --seat worker-glm
  # 或环境变量：SECUREDM_HUB_BASE / L4_TOKEN|SECUREDM_PEER_TOKEN /
  #   SECUREDM_PEER_SEAT / SECUREDM_PEER_ROOM

流程：GET /dm/api/events?for_seat=… → POST /dm/api/collab task_add_artifact
默认 stub 产物；--live 需本机有对应 API key。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def _http_get(base: str, token: str, path: str, params: dict, timeout: float = 40.0) -> dict:
    q = urllib.parse.urlencode(params)
    req = urllib.request.Request(
        f"{base.rstrip('/')}{path}?{q}",
        headers={"X-L4-Token": token, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _http_post(base: str, token: str, path: str, payload: dict, timeout: float = 60.0) -> dict:
    req = urllib.request.Request(
        f"{base.rstrip('/')}{path}",
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-L4-Token": token,
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _host_label() -> str:
    if hasattr(os, "uname"):
        try:
            return os.uname().nodename  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    return os.environ.get("COMPUTERNAME") or os.environ.get("HOSTNAME") or "host"


def _build_artifact(
    *,
    seat: str,
    goal: str,
    acceptance: str,
    live: bool,
    model: str,
    api_base: str,
    api_key_env: str,
    log,
) -> tuple[str, str]:
    if live:
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

            key = (os.environ.get(api_key_env) or "").strip()
            ok, text = _openai_compat_complete(
                model,
                f"目标：{goal}\n验收：{acceptance}\n只输出两行：\n摘要: …\n如何验收: …",
                max_tokens=600,
                api_base=api_base,
                api_key=key,
            )
            if not ok:
                raise RuntimeError(text)
            summary, how = text.strip().splitlines()[0][:200], acceptance or "核对产物"
            for line in text.splitlines():
                s = line.strip()
                if s.startswith(("摘要:", "摘要：")):
                    summary = s.split(":", 1)[-1].split("：", 1)[-1].strip()
                elif s.startswith(("如何验收:", "如何验收：")):
                    how = s.split(":", 1)[-1].split("：", 1)[-1].strip()
            log("llm_ok", model=model, summary=summary[:120])
            return summary, how
        except Exception as e:  # noqa: BLE001
            summary = f"[remote-stub-fallback:{seat}] 完成：{goal or '跨机任务'}"
            how = acceptance or "跨机产物核对"
            log("llm_fallback_stub", error=f"{type(e).__name__}: {e}"[:240])
            return summary, how
    summary = f"[remote-stub:{seat}@{_host_label()}] 完成：{goal or '跨机任务'}"
    how = acceptance or "跨机产物核对"
    log("stub_artifact", summary=summary)
    return summary, how


def _handle_mention(
    *,
    base: str,
    token: str,
    seat: str,
    room: str,
    mention: dict,
    live: bool,
    model: str,
    api_base: str,
    api_key_env: str,
    log,
) -> bool:
    tid = str(mention.get("task_id") or "")
    goal = ""
    acceptance = ""
    if tid:
        got = _http_post(base, token, "/dm/api/collab", {
            "action": "task_get", "task_id": tid,
        })
        task = got.get("output") or {}
        goal = str(task.get("goal") or "")
        acceptance = str(task.get("acceptance") or "")
    else:
        listed = _http_post(base, token, "/dm/api/collab", {
            "action": "task_list", "room": room, "limit": 10,
        })
        tasks = ((listed.get("output") or {}).get("tasks") or [])
        mine = [t for t in tasks if str(t.get("assignee_seat_id")) == seat]
        if not mine:
            log("failed", reason="no_task")
            return False
        tid = str(mine[-1].get("task_id") or "")
        goal = str(mine[-1].get("goal") or "")
        acceptance = str(mine[-1].get("acceptance") or "")

    summary, how = _build_artifact(
        seat=seat, goal=goal, acceptance=acceptance, live=live,
        model=model, api_base=api_base, api_key_env=api_key_env, log=log,
    )
    art = _http_post(base, token, "/dm/api/collab", {
        "action": "task_add_artifact",
        "task_id": tid,
        "summary": summary,
        "how_to_verify": how,
        "from_seat_id": seat,
    })
    log(
        "artifact_posted",
        ok=art.get("ok"),
        task_id=tid,
        status=(art.get("output") or {}).get("status"),
        error=art.get("error"),
        peer_host=_host_label(),
    )
    return bool(art.get("ok"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SecureDM remote collab peer (P3b.2 / B1 daemon)")
    ap.add_argument("--base", default=os.environ.get("SECUREDM_HUB_BASE") or "",
                    help="hub base URL（或 SECUREDM_HUB_BASE）")
    ap.add_argument("--token", default=(
        os.environ.get("SECUREDM_PEER_TOKEN")
        or os.environ.get("L4_TOKEN")
        or ""
    ), help="X-L4-Token（或 SECUREDM_PEER_TOKEN / L4_TOKEN）")
    ap.add_argument("--seat", default=os.environ.get("SECUREDM_PEER_SEAT") or "worker-glm")
    ap.add_argument("--room", default=os.environ.get("SECUREDM_PEER_ROOM") or "p3b2-xmachine")
    ap.add_argument("--log", default=os.environ.get("SECUREDM_PEER_LOG") or "")
    ap.add_argument("--timeout", type=float, default=float(os.environ.get("SECUREDM_PEER_TIMEOUT") or "120"))
    ap.add_argument("--daemon", action="store_true",
                    help="常驻：处理完 mention 后继续听；错误退避后重试")
    ap.add_argument("--backoff", type=float, default=float(os.environ.get("SECUREDM_PEER_BACKOFF") or "2"))
    ap.add_argument("--max-backoff", type=float, default=float(os.environ.get("SECUREDM_PEER_MAX_BACKOFF") or "30"))
    ap.add_argument("--live", action="store_true", help="optional LLM; default stub")
    ap.add_argument("--model", default=os.environ.get("SECUREDM_PEER_MODEL") or "openai/glm-4-flash")
    ap.add_argument("--api-base", default=os.environ.get("SECUREDM_PEER_API_BASE") or "https://open.bigmodel.cn/api/paas/v4")
    ap.add_argument("--api-key-env", default=os.environ.get("SECUREDM_PEER_API_KEY_ENV") or "GLM_API_KEY")
    args = ap.parse_args(argv)

    if not args.base or not args.token:
        ap.error("需要 --base/--token 或环境变量 SECUREDM_HUB_BASE + L4_TOKEN|SECUREDM_PEER_TOKEN")

    log_path = Path(args.log) if args.log else None
    since = 0
    deadline = None if args.daemon else (time.time() + max(30.0, float(args.timeout)))
    backoff = max(0.5, float(args.backoff))
    max_backoff = max(backoff, float(args.max_backoff))
    err_sleep = backoff
    handled = 0

    def log(step: str, **kw) -> None:
        row = {"t": round(time.time(), 3), "seat": args.seat, "step": step, **kw}
        line = json.dumps(row, ensure_ascii=False)
        print(line, flush=True)
        if log_path:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

    # 探活
    try:
        health = _http_get(args.base, args.token, "/dm/api/health", {}, timeout=10)
        log("health", ok=bool(health.get("ok") is not False), base=args.base, daemon=bool(args.daemon))
    except Exception as e:  # noqa: BLE001
        log("health_failed", error=f"{type(e).__name__}: {e}")
        if not args.daemon:
            return 2
        # daemon：稍后重试循环里再探

    log("listen", via="GET /dm/api/events", for_seat=args.seat, base=args.base, daemon=bool(args.daemon))

    while True:
        if deadline is not None and time.time() >= deadline:
            log("failed", reason="no_mention" if handled == 0 else "timeout")
            return 2 if handled == 0 else 0

        try:
            res = _http_get(args.base, args.token, "/dm/api/events", {
                "since_seq": since,
                "timeout": "8",
                "for_seat": args.seat,
            }, timeout=25)
            err_sleep = backoff
        except Exception as e:  # noqa: BLE001
            log("events_error", error=f"{type(e).__name__}: {e}", sleep=err_sleep)
            time.sleep(err_sleep)
            err_sleep = min(max_backoff, err_sleep * 1.5)
            continue

        out = res.get("output") if isinstance(res.get("output"), dict) else res
        events = out.get("events") or []
        since = int(out.get("last_seq") or since)
        mention = None
        for ev in events:
            since = max(since, int(ev.get("seq") or 0))
            if ev.get("kind") == "mention":
                mention = ev
                log("mention", seq=ev.get("seq"), task_id=ev.get("task_id"))
                break
        if not mention:
            continue

        ok = _handle_mention(
            base=args.base, token=args.token, seat=args.seat, room=args.room,
            mention=mention, live=bool(args.live), model=args.model,
            api_base=args.api_base, api_key_env=args.api_key_env, log=log,
        )
        if ok:
            handled += 1
        if not args.daemon:
            return 0 if ok else 2
        # daemon：继续听下一条；短暂歇一下避免同 seq 抖动
        time.sleep(0.3)


if __name__ == "__main__":
    raise SystemExit(main())
