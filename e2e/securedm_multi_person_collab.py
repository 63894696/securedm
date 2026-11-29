"""P3b.3：多人同房 — 人席 + Agent 席，lead_only 派活闸。

证明：
  1) human 席 wake=false、不可被派活开专家卡
  2) 人（Alice）可 @专家 派活（lead_only 不挡人）
  3) 非 lead Agent @专家 → mention_denied
  4) lead Agent @专家 → 允许
  5) worker 经 events 交产物；人 closer（Alice）验收；Bob 验收被拒

用法：
  python e2e/securedm_multi_person_collab.py
  python e2e/securedm_multi_person_collab.py --live
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_baseline import E2E, REPO, Instance  # noqa: E402
from securedm_seat_presets import human_seats, production_seats  # noqa: E402

ROOM = "p3b3-multi"
HTTP_PEER = Path(__file__).resolve().parent / "securedm_http_collab_events.py"


def _load_user_keys() -> None:
    for k in (
        "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY2", "GLM_API_KEY", "ZAI_API_KEY",
        "BAILIAN_API_KEY", "DASHSCOPE_API_KEY",
    ):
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


def _http(inst: Instance, method: str, path: str, payload: dict | None = None, timeout: float = 60.0) -> dict:
    headers = {"X-L4-Token": inst.token, "Accept": "application/json"}
    data = None
    url = f"{inst.local_base}{path}" if hasattr(inst, "local_base") else f"{inst.base}{path}"
    # P3b.1 Instance always has base on 127.0.0.1; local_base exists after P3b.2
    if not hasattr(inst, "local_base"):
        url = f"{inst.base}{path}"
    else:
        url = f"{inst.local_base}{path}"
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def collab(inst: Instance, payload: dict) -> dict:
    return _http(inst, "POST", "/dm/api/collab", payload)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="P3b.3 multi-person human+agent room")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--tier", default="smoke", choices=["smoke", "quality"])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)
    _load_user_keys()

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"p3b3-multi-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"p3b3-{stamp}-{os.getpid()}"
    inst = Instance(root, token)
    report: dict = {
        "stamp": stamp,
        "room": ROOM,
        "path": "multi-person human+agent + lead_only",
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

        # 人席 + Agent 席
        for s in human_seats() + production_seats(tier=args.tier):
            body = {
                "action": "seat_upsert",
                "seat_id": s["seat_id"],
                "display_name": s["display_name"],
                "slot": s.get("slot") or "",
                "kind": s["kind"],
                "vendor": s.get("vendor") or "",
                "aliases": s.get("aliases") or [],
            }
            if s.get("endpoint"):
                body["endpoint"] = s["endpoint"]
            r = collab(inst, body)
            assert r.get("ok"), r

        # 人 closer：Alice 验收；lead_only 仍约束 Agent@Agent
        r = collab(inst, {
            "action": "mention_policy",
            "room": ROOM,
            "closer_seat_id": "human-alice",
            "lead_only_agent_dispatch": True,
            "allow_agent_mention_agent": True,
        })
        assert r.get("ok"), r

        snap = _http(inst, "GET", f"/dm/api/collab?room={urllib.parse.quote(ROOM)}")
        out_snap = snap.get("output") or snap
        seat_rows = out_snap.get("seats") or []
        by_id = {s.get("seat_id"): s for s in seat_rows}
        alice = by_id.get("human-alice") or {}
        bob = by_id.get("human-bob") or {}
        worker = by_id.get("worker-glm") or {}
        wake_a = alice.get("wake") or {}
        closer = out_snap.get("room_closer") or {}
        step("seats_check",
             alice_kind=alice.get("kind"),
             alice_wake_events=wake_a.get("events"),
             alice_can_dispatch=alice.get("can_receive_dispatch"),
             bob_kind=bob.get("kind"),
             worker_can_dispatch=worker.get("can_receive_dispatch"),
             closer=closer.get("seat_id"))

        assert alice.get("kind") == "human"
        assert wake_a.get("events") is False
        assert alice.get("can_receive_dispatch") is False
        assert worker.get("can_receive_dispatch") is True

        # 启动 worker peer（复用 P3b.1 peer 入口）
        ep = (production_seats(tier=args.tier)[2]["endpoint"])
        peer_cmd = [
            sys.executable, str(HTTP_PEER), "--peer", "worker-glm",
            "--base", inst.base, "--token", token,
            "--model", ep["model"], "--api-base", ep["api_base"],
            "--api-key-env", ep["api_key_env"],
            "--log", str(root / "worker-glm.jsonl"),
        ]
        if args.live:
            peer_cmd.append("--live")
        env = {**inst.env(), **{k: os.environ[k] for k in (
            "GLM_API_KEY", "ZAI_API_KEY", "BAILIAN_API_KEY", "DEEPSEEK_API_KEY2",
        ) if os.environ.get(k)}}
        # HTTP_PEER --peer uses ROOM from its module (p3b1-http) only for task_list fallback;
        # mention carries task_id so OK. Override by patching: set env not needed.
        peers.append(subprocess.Popen(peer_cmd, cwd=str(REPO), env=env))
        step("worker_peer_started", pid=peers[0].pid)
        time.sleep(1.0)

        # 3) 非 lead Agent 派活 → 拒绝
        denied = collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": (
                "@顾问 目标: 不该由专家派\n"
                "范围: 无\n验收: 无\n禁止: 无"
            ),
            "sender_seat_id": "worker-glm",
            "sender_name": "专家-GLM",
        })
        step("agent_non_lead_denied", ok=denied.get("ok"), error=denied.get("error"),
             diag=str(denied.get("diagnosable") or "")[:120])
        assert denied.get("ok") is False and denied.get("error") == "mention_denied", denied

        # 4) 人 Alice 派活 → 允许
        text = (
            "@专家 目标: P3b.3 多人同房——人派 Agent 写登录检查说明\n"
            "范围: 只交文字产物\n"
            "验收: 产物摘要含「登录」或「多人」\n"
            "禁止: 非 lead Agent 互派"
        )
        em = collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": text,
            "sender_seat_id": "human-alice",
            "sender_name": "Alice",
        })
        out = em.get("output") if isinstance(em.get("output"), dict) else {}
        step("human_dispatch", ok=em.get("ok"), seq=out.get("seq"),
             task=(out.get("task") or {}).get("task_id"),
             emitted=out.get("emitted"))
        assert em.get("ok") and out.get("emitted"), em
        task_id = str((out.get("task") or {}).get("task_id") or "")

        w_rc = peers[0].wait(timeout=150)
        step("worker_done", rc=w_rc)
        assert w_rc == 0, w_rc

        # 5) Bob（非 closer）验收 → role_denied
        if not task_id:
            listed_t = collab(inst, {"action": "task_list", "room": ROOM, "limit": 5})
            tasks = (listed_t.get("output") or {}).get("tasks") or []
            task_id = str((tasks[0] or {}).get("task_id") or "") if tasks else ""
        bob_rev = collab(inst, {
            "action": "task_review",
            "task_id": task_id,
            "decision": "accept",
            "actor_seat_id": "human-bob",
            "note": "Bob 不该能验收",
        })
        step("bob_review_denied", ok=bob_rev.get("ok"), error=bob_rev.get("error"),
             diag=str(bob_rev.get("diagnosable") or "")[:120])
        assert bob_rev.get("ok") is False and bob_rev.get("error") == "role_denied", bob_rev

        # 6) Alice closer 验收 → OK
        alice_rev = collab(inst, {
            "action": "task_review",
            "task_id": task_id,
            "decision": "accept",
            "actor_seat_id": "human-alice",
            "note": "P3b.3 人验收通过",
        })
        step("alice_review", ok=alice_rev.get("ok"),
             status=(alice_rev.get("output") or {}).get("status"))
        assert alice_rev.get("ok"), alice_rev

        # 7) lead Agent 仍可派顾问（lead_only 放行 lead）
        lead_em = collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": (
                "@顾问 目标: 评审多人派活闸是否完整\n"
                "范围: 只输出文字\n"
                "验收: 至少 1 条意见\n"
                "禁止: 无"
            ),
            "sender_seat_id": "lead-ds",
            "sender_name": "总管-DS",
        })
        lead_out = lead_em.get("output") if isinstance(lead_em.get("output"), dict) else {}
        step("lead_agent_dispatch", ok=lead_em.get("ok"), emitted=lead_out.get("emitted"),
             task=(lead_out.get("task") or {}).get("task_id"))
        assert lead_em.get("ok") and lead_out.get("emitted"), lead_em
        # 协议层记一条顾问产物，避免再拉 peer（本切片重点在人闸）
        adv_tid = str((lead_out.get("task") or {}).get("task_id") or "")
        art = collab(inst, {
            "action": "task_add_artifact",
            "task_id": adv_tid,
            "summary": "[advisor-protocol] 多人闸：人可派、非 lead Agent 不可互派、人 closer 可验收",
            "how_to_verify": "看 e2e 步骤 agent_non_lead_denied / human_dispatch / alice_review",
            "from_seat_id": "advisor-qwen",
        })
        assert art.get("ok"), art
        adv_rev = collab(inst, {
            "action": "task_review",
            "task_id": adv_tid,
            "decision": "accept",
            "actor_seat_id": "human-alice",
            "note": "顾问卡协议验收",
        })
        assert adv_rev.get("ok"), adv_rev
        step("lead_path_closed", advisor_task=adv_tid, accepted=True)

        status = collab(inst, {"action": "room_status", "room": ROOM})
        snap_out = status.get("output") or {}
        tasks = (collab(inst, {"action": "task_list", "room": ROOM, "limit": 10}).get("output") or {}).get("tasks") or []
        detail = [{
            "task_id": t.get("task_id"),
            "assignee": t.get("assignee_seat_id"),
            "status": t.get("status"),
            "artifacts": len(t.get("artifacts") or []),
        } for t in tasks]

        verdicts = {
            "human_no_wake": wake_a.get("events") is False,
            "human_not_dispatch_target": alice.get("can_receive_dispatch") is False,
            "non_lead_denied": True,
            "human_dispatch_ok": bool(out.get("emitted")),
            "bob_blocked": bob_rev.get("error") == "role_denied",
            "alice_accepted": (alice_rev.get("output") or {}).get("status") == "accepted",
            "lead_agent_can_dispatch": bool(lead_out.get("emitted")),
            "active_cleared": int(snap_out.get("active_count") or 0) == 0,
            "two_accepted": sum(1 for d in detail if d["status"] == "accepted") >= 2,
        }
        report["verdicts"] = verdicts
        report["tasks"] = detail
        report["result"] = "PASS" if all(verdicts.values()) else "FAIL"
        step("verdict", **verdicts, result=report["result"], active_count=snap_out.get("active_count"))
    finally:
        if not args.keep:
            for p in peers:
                if p.poll() is None:
                    p.kill()
            inst.stop()
        (root / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nreport: {root / 'report.json'}")
    return 0 if report.get("result") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
