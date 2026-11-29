"""三宿主 E2E：三个厂商各一席，两轮任务，closer 连续验收。

席位与厂商：
  advisor-qwen  顾问   qwen4-max     （百炼，免费额度）
  worker-ds     专家   deepseek-chat （DeepSeek 按量 KEY2）
  lead-glm      领队   glm-4-flash   （GLM 免费档）+ closer 验收

传输腿：advisor/worker 走裸 /dm/rpc，closer 走 MCP stdio（保证两条腿都在场）。

用法：python e2e/run_three.py [--keep]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_baseline import E2E, REPO, Instance  # noqa: E402

ROOM = "e2e3-room"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--room", default=ROOM)
    args = ap.parse_args(argv[1:])

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"three-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    inst = Instance(root, f"e2e3-{stamp}-{os.getpid()}")
    report: dict = {
        "stamp": stamp,
        "room": args.room,
        "seats": {
            "advisor-qwen": {"slot": "advisor", "provider": "bailian", "model": "qwen4-max", "transport": "rpc"},
            "worker-ds": {"slot": "worker", "provider": "deepseek", "model": "deepseek-chat", "transport": "rpc"},
            "lead-glm": {"slot": "lead+closer", "provider": "zhipu", "model": "glm-5.3", "transport": "mcp"},
        },
        "steps": [],
    }
    t0 = time.time()

    def step(name: str, **kw) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **kw}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False))

    hosts: list[subprocess.Popen] = []
    try:
        inst.start()
        if not inst.wait_ready():
            report["result"] = "FAIL: instance not ready"
            raise SystemExit(2)
        step("instance_ready", port=inst.port, chat_port=inst.chat_port)

        inst.rpc("seat_upsert", {"seat_id": "advisor-qwen", "display_name": "顾问", "slot": "advisor",
                                 "kind": "agent", "vendor": "bailian", "aliases": ["顾问", "advisor"]})
        inst.rpc("seat_upsert", {"seat_id": "worker-ds", "display_name": "专家", "slot": "worker",
                                 "kind": "agent", "vendor": "deepseek", "aliases": ["专家", "worker"]})
        inst.rpc("seat_upsert", {"seat_id": "lead-glm", "display_name": "领队", "slot": "lead",
                                 "kind": "agent", "vendor": "glm", "aliases": ["领队", "lead"]})
        inst.rpc("mention_policy", {"room": args.room, "closer_seat_id": "lead-glm", "reviewer_seat_id": ""})
        step("seats_ready", count=len((inst.rpc("seats").get("output") or {}).get("seats") or []))

        env = inst.env()
        common = ["--base", inst.base, "--token", inst.token, "--room", args.room]
        hosts.append(subprocess.Popen(
            [sys.executable, str(E2E / "host.py"), "worker", "--transport", "rpc",
             "--provider", "bailian", "--model", "qwen4-max", "--slot", "advisor",
             "--seat", "advisor-qwen", "--log", str(root / "advisor-qwen.jsonl")] + common,
            cwd=str(REPO), env=env,
        ))
        hosts.append(subprocess.Popen(
            [sys.executable, str(E2E / "host.py"), "worker", "--transport", "rpc",
             "--provider", "deepseek", "--model", "deepseek-chat", "--slot", "worker",
             "--seat", "worker-ds", "--log", str(root / "worker-ds.jsonl")] + common,
            cwd=str(REPO), env=env,
        ))
        hosts.append(subprocess.Popen(
            [sys.executable, str(E2E / "host.py"), "closer", "--transport", "mcp",
             "--provider", "zhipu", "--model", "glm-5.3", "--max-accepts", "2",
             "--seat", "lead-glm", "--log", str(root / "lead-glm.jsonl"), "--timeout", "300"] + common,
            cwd=str(REPO), env=env,
        ))
        step("hosts_started", pids=[h.pid for h in hosts])
        time.sleep(5.0)

        texts = {
            "advisor": (
                "@顾问 目标: 评审 e2e 基线「产物登记 + closer 验收」契约有没有漏洞\n"
                "范围: 只评审，不改任何文件\n"
                "验收: 至少列出 2 条具体漏洞，每条必须带字段名或接口名\n"
                "禁止: 修改主程序、不要泛泛而谈"
            ),
            "worker": (
                "@专家 目标: 为 e2e 基线写一份上线前检查清单\n"
                "范围: 只输出文字，不改任何文件\n"
                "验收: 至少 5 条，每条含「检查项 + 判定标准」\n"
                "禁止: 修改 securedm_web.py、不要只写标题"
            ),
        }
        for tag, text in texts.items():
            # 优先走 group_send（真群聊那一跳：中继 join → 定序 → 广播 → 回落 collab）。
            # 失败才退回 emit_mention，并在报告里标明降级 —— 不能静默跳过未覆盖的链路。
            gs = inst.rpc("group_send", {"room": args.room, "text": text, "name": "e2e-human", "invite": ""})
            if gs.get("ok"):
                step("dispatch", target=tag, via="group_send", ok=True, seq=gs.get("seq"))
                continue
            em = inst.api_post("/dm/api/collab", {
                "action": "emit_mention", "room": args.room, "text": text, "sender_name": "e2e-human",
            })
            out = em.get("output") if isinstance(em.get("output"), dict) else {}
            step("dispatch", target=tag, via="emit_mention", ok=em.get("ok"), seq=out.get("seq"),
                 task=(out.get("task") or {}).get("task_id"),
                 group_send_error=gs.get("error"), group_send_diag=str(gs.get("diagnosable"))[:120],
                 diag=str(em.get("diagnosable"))[:100])

        rcs = [h.wait(timeout=300) for h in hosts]
        step("hosts_done", advisor_rc=rcs[0], worker_rc=rcs[1], closer_rc=rcs[2])

        tasks = inst.rpc("tasks", {"room": args.room, "limit": 10}).get("output", {}).get("tasks") or []
        detail = [{
            "task_id": t.get("task_id"),
            "assignee": t.get("assignee_seat_id"),
            "slot": t.get("assignee_slot"),
            "status": t.get("status"),
            "artifacts": len(t.get("artifacts") or []),
            "reviews": len(t.get("reviews") or []),
            "goal": t.get("goal"),
        } for t in tasks]
        step("final", tasks=detail)

        verdicts = {
            "two_tasks": len(tasks) >= 2,
            "advisor_accepted": any(d["assignee"] == "advisor-qwen" and d["status"] == "accepted" for d in detail),
            "worker_accepted": any(d["assignee"] == "worker-ds" and d["status"] == "accepted" for d in detail),
            "all_have_artifact": all(d["artifacts"] >= 1 for d in detail) if detail else False,
            "all_have_review": all(d["reviews"] >= 1 for d in detail) if detail else False,
            "host_exits_ok": all(rc == 0 for rc in rcs),
        }
        report["verdicts"] = verdicts
        report["tasks"] = detail
        reviews: list[dict] = []
        lp = root / "lead-glm.jsonl"
        if lp.is_file():
            for line in lp.read_text(encoding="utf-8").splitlines():
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("step") == "llm_review":
                    reviews.append({"decision": row.get("decision"), "note": row.get("note")})
                elif row.get("step") == "review_posted" and reviews:
                    reviews[-1]["status"] = row.get("status")
                    reviews[-1]["ok"] = row.get("ok")
        report["reviews"] = reviews
        report["result"] = "PASS" if all(verdicts.values()) else "FAIL"
        step("verdict", **verdicts, result=report["result"])
    finally:
        if not args.keep:
            for p in hosts:
                if p.poll() is None:
                    p.kill()
            inst.stop()
        (root / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nreport: {root / 'report.json'}")
    return 0 if report.get("result") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
