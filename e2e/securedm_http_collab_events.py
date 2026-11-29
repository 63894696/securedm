"""P3b.1：本机 HTTP `/dm/api/collab` + `/dm/api/events` 长轮询协作。

与 P3b.0（JSONL 文件事件）不同：本脚本启隔离 securedm_web，走真实 HTTP API。

席位（按量主路径，见 securedm_seat_presets）：
  lead-ds      总管  DeepSeek
  advisor-qwen 顾问  云百炼 Qwen
  worker-glm   专家  GLM

流程：
  1) HTTP seat_upsert + mention_policy
  2) worker 进程：GET /dm/api/events?for_seat=worker-glm 长轮询
  3) lead：POST /dm/api/collab emit_mention
  4) worker：交产物 POST task_add_artifact
  5) lead：POST task_review accept

用法：
  python e2e/securedm_http_collab_events.py              # stub 产物（不调 LLM）
  python e2e/securedm_http_collab_events.py --live       # GLM 专家真调
  python e2e/securedm_http_collab_events.py --live --with-advisor  # 再加百炼顾问
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_baseline import E2E, REPO, Instance  # noqa: E402
from securedm_seat_presets import production_seats  # noqa: E402

ROOM = "p3b1-http"


def _load_user_keys() -> None:
    wanted = [
        "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY2", "DEEPSEEK_BASE_URL",
        "GLM_API_KEY", "ZAI_API_KEY", "ZHIPU_API_KEY",
        "BAILIAN_API_KEY", "DASHSCOPE_API_KEY", "BAILIAN_BASE_URL",
    ]
    for k in wanted:
        if os.environ.get(k):
            continue
        try:
            import winreg  # noqa: PLC0415

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment") as key:
                val, _ = winreg.QueryValueEx(key, k)
                if val:
                    os.environ[k] = str(val)
        except OSError:
            pass


def api_get(inst: Instance, path: str, params: dict | None = None, timeout: float = 90.0) -> dict:
    q = urllib.parse.urlencode({k: v for k, v in (params or {}).items() if v is not None})
    url = f"{inst.base}{path}" + (f"?{q}" if q else "")
    req = urllib.request.Request(
        url,
        headers={"X-L4-Token": inst.token, "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def collab(inst: Instance, payload: dict, timeout: float = 60.0) -> dict:
    return inst.api_post("/dm/api/collab", payload, timeout=timeout)


def _upsert_presets(inst: Instance, *, tier: str) -> list[dict]:
    seats = production_seats(tier=tier)
    for s in seats:
        r = collab(inst, {
            "action": "seat_upsert",
            "seat_id": s["seat_id"],
            "display_name": s["display_name"],
            "slot": s["slot"],
            "kind": s["kind"],
            "vendor": s["vendor"],
            "aliases": s["aliases"],
            "endpoint": s["endpoint"],
        })
        assert r.get("ok"), r
    r = collab(inst, {
        "action": "mention_policy",
        "room": ROOM,
        "closer_seat_id": "lead-ds",
        "lead_only_agent_dispatch": True,
        "allow_agent_mention_agent": True,
    })
    assert r.get("ok"), r
    return seats


def _llm_artifact(*, model: str, api_base: str, api_key_env: str, goal: str, acceptance: str) -> tuple[str, str]:
    from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

    key = (os.environ.get(api_key_env) or "").strip()
    if not key and api_key_env == "DEEPSEEK_API_KEY2":
        key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
    if not key and api_key_env == "BAILIAN_API_KEY":
        key = (os.environ.get("DASHSCOPE_API_KEY") or "").strip()
    if not key and api_key_env == "GLM_API_KEY":
        key = (os.environ.get("ZAI_API_KEY") or os.environ.get("ZHIPU_API_KEY") or "").strip()
    prompt = (
        f"目标：{goal}\n验收：{acceptance}\n\n"
        "只输出两行中文：\n摘要: …\n如何验收: …"
    )
    ok, text = _openai_compat_complete(
        model, prompt, max_tokens=800, api_base=api_base, api_key=key,
    )
    if not ok:
        raise RuntimeError(text)
    summary, how = "", ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("摘要:", "摘要：")):
            summary = s.split(":", 1)[-1].split("：", 1)[-1].strip()
        elif s.startswith(("如何验收:", "如何验收：")):
            how = s.split(":", 1)[-1].split("：", 1)[-1].strip()
    if not summary:
        summary = (text.strip().splitlines() or ["(空)"])[0][:200]
    if not how:
        how = acceptance or "按 acceptance 核对"
    return summary, how


def _run_worker_peer(
    *,
    base: str,
    token: str,
    seat_id: str,
    live: bool,
    model: str,
    api_base: str,
    api_key_env: str,
    log_path: Path,
) -> int:
    """独立进程：HTTP events 长轮询 → 产物。"""
    _load_user_keys()
    since = 0
    deadline = time.time() + 120
    log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(step: str, **kw) -> None:
        row = {"t": round(time.time(), 3), "seat": seat_id, "step": step, **kw}
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False), flush=True)

    def http_get(path: str, params: dict, timeout: float = 40.0) -> dict:
        q = urllib.parse.urlencode(params)
        req = urllib.request.Request(
            f"{base}{path}?{q}",
            headers={"X-L4-Token": token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))

    def http_post(path: str, payload: dict, timeout: float = 60.0) -> dict:
        req = urllib.request.Request(
            f"{base}{path}",
            data=json.dumps(payload, ensure_ascii=False).encode(),
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "X-L4-Token": token,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))

    log("worker_listen", via="GET /dm/api/events", for_seat=seat_id)
    mention = None
    while time.time() < deadline:
        try:
            res = http_get("/dm/api/events", {
                "since_seq": since,
                "timeout": "8",
                "for_seat": seat_id,
            }, timeout=20)
        except Exception as e:  # noqa: BLE001
            log("events_error", error=f"{type(e).__name__}: {e}")
            time.sleep(0.8)
            continue
        out = res.get("output") if isinstance(res.get("output"), dict) else res
        events = out.get("events") or []
        since = int(out.get("last_seq") or since)
        for ev in events:
            since = max(since, int(ev.get("seq") or 0))
            if ev.get("kind") == "mention":
                mention = ev
                log("mention", seq=ev.get("seq"), task_id=ev.get("task_id"))
                break
        if mention:
            break

    if not mention:
        log("failed", reason="no_mention")
        return 2

    tid = str(mention.get("task_id") or "")
    if not tid:
        # 回落：list tasks
        listed = http_post("/dm/api/collab", {"action": "task_list", "room": ROOM, "limit": 10})
        tasks = ((listed.get("output") or {}).get("tasks") or [])
        mine = [t for t in tasks if str(t.get("assignee_seat_id")) == seat_id]
        if not mine:
            log("failed", reason="no_task")
            return 2
        tid = str(mine[-1].get("task_id") or "")
        goal = str(mine[-1].get("goal") or "")
        acceptance = str(mine[-1].get("acceptance") or "")
    else:
        got = http_post("/dm/api/collab", {"action": "task_get", "task_id": tid})
        task = got.get("output") or {}
        goal = str(task.get("goal") or "")
        acceptance = str(task.get("acceptance") or "")

    if live:
        try:
            summary, how = _llm_artifact(
                model=model, api_base=api_base, api_key_env=api_key_env,
                goal=goal, acceptance=acceptance,
            )
            log("llm_ok", model=model, summary=summary[:120])
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"
            # 百炼「仅免费额度」耗尽等计费闸：协议冒烟回落 stub，不挡 P3b.1 HTTP 链
            soft = any(x in err for x in (
                "FreeTierOnly", "Free quota", "insufficient", "Arrearage",
                "401", "403", "429",
            ))
            if soft:
                summary = f"[stub-fallback:{seat_id}] 完成：{goal or '任务'}"
                how = acceptance or "打开产物核对"
                log("llm_fallback_stub", error=err[:240], summary=summary)
            else:
                log("llm_failed", error=err[:300])
                return 2
    else:
        summary = f"[stub:{seat_id}] 完成：{goal or '任务'}"
        how = acceptance or "打开产物核对"
        log("stub_artifact", summary=summary)

    art = http_post("/dm/api/collab", {
        "action": "task_add_artifact",
        "task_id": tid,
        "summary": summary,
        "how_to_verify": how,
        "from_seat_id": seat_id,
    })
    log("artifact_posted", ok=art.get("ok"), status=(art.get("output") or {}).get("status"),
        error=art.get("error"))
    return 0 if art.get("ok") else 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="P3b.1 HTTP collab + events long-poll")
    ap.add_argument("--live", action="store_true", help="专家用 GLM 真调（按量/免费档按 --tier）")
    ap.add_argument("--with-advisor", action="store_true", help="同时派顾问席（百炼）")
    ap.add_argument("--tier", default="smoke", choices=["smoke", "quality"],
                    help="smoke=便宜档；quality=按量质量档")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)

    _load_user_keys()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"p3b1-http-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"p3b1-{stamp}-{os.getpid()}"
    inst = Instance(root, token)
    report: dict = {
        "stamp": stamp,
        "room": ROOM,
        "mode": "live" if args.live else "stub",
        "tier": args.tier,
        "path": "HTTP /dm/api/collab + /dm/api/events",
        "steps": [],
    }
    t0 = time.time()

    def step(name: str, **kw) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **kw}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    peers: list[subprocess.Popen] = []
    try:
        inst.start()
        if not inst.wait_ready():
            report["result"] = "FAIL: instance not ready"
            raise SystemExit(2)
        step("instance_ready", base=inst.base)

        seats = _upsert_presets(inst, tier=args.tier)
        step("seats", seats=[{
            "seat_id": s["seat_id"], "slot": s["slot"],
            "model": s["endpoint"]["model"], "api_key_env": s["endpoint"]["api_key_env"],
        } for s in seats])

        by_id = {s["seat_id"]: s for s in seats}
        targets = ["worker-glm"]
        if args.with_advisor:
            targets.append("advisor-qwen")

        for sid in targets:
            s = by_id[sid]
            ep = s["endpoint"]
            peers.append(subprocess.Popen(
                [
                    sys.executable, __file__, "--peer", sid,
                    "--base", inst.base, "--token", token,
                    "--model", ep["model"], "--api-base", ep["api_base"],
                    "--api-key-env", ep["api_key_env"],
                    "--log", str(root / f"{sid}.jsonl"),
                ] + (["--live"] if args.live else []),
                cwd=str(REPO),
                env={**inst.env(), **{k: os.environ[k] for k in (
                    "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY2", "GLM_API_KEY", "ZAI_API_KEY",
                    "BAILIAN_API_KEY", "DASHSCOPE_API_KEY",
                ) if os.environ.get(k)}},
            ))
        step("peers_started", pids=[p.pid for p in peers], targets=targets)
        time.sleep(1.2)

        # 各席单独 emit：open_task_from_mention 只认 primary assignee，双 @ 会并成一卡
        dispatch_plan = [
            ("worker-glm", (
                "@专家 目标: P3b.1 HTTP 长轮询冒烟——写登录入口检查说明\n"
                "范围: 只输出文字产物，不改仓库文件\n"
                "验收: 产物摘要含「登录」或「入口」\n"
                "禁止: 调用 OpenRouter/AIHubMix"
            )),
        ]
        if args.with_advisor:
            dispatch_plan.append(("advisor-qwen", (
                "@顾问 目标: P3b.1 评审上述专家验收是否可操作\n"
                "范围: 只输出文字评审，不改仓库文件\n"
                "验收: 至少 2 条具体意见\n"
                "禁止: 调用 OpenRouter/AIHubMix"
            )))

        emit_ok = True
        last_out: dict = {}
        for _sid, text in dispatch_plan:
            em = collab(inst, {
                "action": "emit_mention",
                "room": ROOM,
                "text": text,
                "sender_seat_id": "lead-ds",
                "sender_name": "总管-DS",
            })
            out = em.get("output") if isinstance(em.get("output"), dict) else {}
            last_out = out
            step("emit_mention", target=_sid, ok=em.get("ok"), seq=out.get("seq"),
                 task=(out.get("task") or {}).get("task_id"),
                 mentions=[m.get("seat_id") for m in (out.get("mentions") or [])],
                 diag=str(em.get("diagnosable") or "")[:120])
            if not (em.get("ok") and out.get("emitted")):
                emit_ok = False
        assert emit_ok, last_out

        rcs = [p.wait(timeout=150) for p in peers]
        step("peers_done", rcs=rcs)
        assert all(rc == 0 for rc in rcs), rcs

        # closer 验收（协议层；总管 DeepSeek 可后续接 LLM 审，本切片不强制）
        listed = collab(inst, {"action": "task_list", "room": ROOM, "limit": 10})
        tasks = (listed.get("output") or {}).get("tasks") or []
        accepted = []
        for t in tasks:
            if str(t.get("status")) != "awaiting_review":
                continue
            tid = str(t.get("task_id") or "")
            rev = collab(inst, {
                "action": "task_review",
                "task_id": tid,
                "decision": "accept",
                "actor_seat_id": "lead-ds",
                "note": "P3b.1 HTTP 产物已齐，验收通过",
            })
            accepted.append({
                "task_id": tid,
                "ok": rev.get("ok"),
                "status": (rev.get("output") or {}).get("status"),
            })
        step("reviews", accepted=accepted)

        status = collab(inst, {"action": "room_status", "room": ROOM})
        snap = status.get("output") or {}
        detail = [{
            "task_id": t.get("task_id"),
            "assignee": t.get("assignee_seat_id"),
            "status": t.get("status"),
            "artifacts": len(t.get("artifacts") or []),
        } for t in ((collab(inst, {"action": "task_list", "room": ROOM, "limit": 10}).get("output") or {}).get("tasks") or [])]
        need = len(targets)
        verdicts = {
            "mention_emitted": emit_ok,
            "peers_ok": all(rc == 0 for rc in rcs),
            "tasks_accepted": sum(1 for d in detail if d["status"] == "accepted") >= need,
            "all_artifacts": sum(1 for d in detail if d["artifacts"] >= 1) >= need,
            "active_cleared": int(snap.get("active_count") or 0) == 0,
        }
        report["verdicts"] = verdicts
        report["tasks"] = detail
        report["result"] = "PASS" if all(verdicts.values()) else "FAIL"
        step("verdict", **verdicts, result=report["result"], active_count=snap.get("active_count"))
    finally:
        if not args.keep:
            for p in peers:
                if p.poll() is None:
                    p.kill()
            inst.stop()
        (root / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nreport: {root / 'report.json'}")
    return 0 if report.get("result") == "PASS" else 2


def _peer_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--peer", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--api-base", required=True)
    ap.add_argument("--api-key-env", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--live", action="store_true")
    args = ap.parse_args(argv)
    return _run_worker_peer(
        base=args.base,
        token=args.token,
        seat_id=args.peer,
        live=args.live,
        model=args.model,
        api_base=args.api_base,
        api_key_env=args.api_key_env,
        log_path=Path(args.log),
    )


if __name__ == "__main__":
    if "--peer" in sys.argv:
        raise SystemExit(_peer_main(sys.argv[1:]))
    raise SystemExit(main())
