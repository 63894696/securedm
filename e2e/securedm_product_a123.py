"""产品化 A1–A3 冒烟：一键席位 → 人派活/验收 actor → DeepSeek LLM 审。

证明：
  1) seat_apply_presets 写入生产 Agent + 人席，并设房间 closer
  2) 人席 sender 派活；验收带 actor_seat_id（Bob 拒 / Alice 过）
  3) task_llm_review：lead-ds 写结论后落库（--live 真调 DeepSeek；默认 stub note 路径用产物+强制）

用法：
  python e2e/securedm_product_a123.py
  python e2e/securedm_product_a123.py --live
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_baseline import E2E, Instance  # noqa: E402

ROOM = "a123-product"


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


def _http(inst: Instance, method: str, path: str, payload: dict | None = None, timeout: float = 90.0) -> dict:
    headers = {"X-L4-Token": inst.token, "Accept": "application/json"}
    data = None
    url = f"{inst.base}{path}"
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def collab(inst: Instance, payload: dict) -> dict:
    return _http(inst, "POST", "/dm/api/collab", payload)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Product A1–A3 smoke")
    ap.add_argument("--live", action="store_true", help="真调 DeepSeek 做 task_llm_review")
    ap.add_argument("--tier", default="smoke", choices=["smoke", "quality"])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)
    _load_user_keys()

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"a123-product-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"a123-{stamp}-{os.getpid()}"
    inst = Instance(root, token)
    report: dict = {"stamp": stamp, "room": ROOM, "live": args.live, "steps": []}
    t0 = time.time()

    def step(name: str, **kw) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **kw}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    try:
        inst.start()
        if not inst.wait_ready():
            report["result"] = "FAIL: instance not ready"
            raise SystemExit(2)
        step("instance_ready", base=inst.base)

        # —— A1：一键预设 ——
        r = collab(inst, {
            "action": "seat_apply_presets",
            "tier": args.tier,
            "include_humans": True,
            "room": ROOM,
            "closer_seat_id": "human-alice",
        })
        out = r.get("output") if isinstance(r.get("output"), dict) else {}
        step("a1_apply_presets", ok=r.get("ok"), count=out.get("count"),
             closer=out.get("closer_seat_id"), applied=out.get("applied"))
        assert r.get("ok") and int(out.get("count") or 0) >= 5, r

        snap = _http(inst, "GET", f"/dm/api/collab?room={urllib.parse.quote(ROOM)}")
        so = snap.get("output") or snap
        by_id = {s.get("seat_id"): s for s in (so.get("seats") or [])}
        assert "lead-ds" in by_id and "human-alice" in by_id, by_id.keys()
        lead_ep = (by_id["lead-ds"].get("endpoint") or {})
        assert lead_ep.get("api_key_env") and lead_ep.get("api_base"), lead_ep
        closer = (so.get("room_closer") or {}).get("seat_id") or ""
        assert closer == "human-alice", so.get("room_closer")
        step("a1_verified", lead_model=lead_ep.get("model"), closer=closer)

        # —— A2：人派活 + actor 门禁 ——
        em = collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": (
                "@专家 目标: A123 产品验收冒烟——写一句登录检查\n"
                "范围: 只交文字\n"
                "验收: 产物摘要含「登录」或「A123」\n"
                "禁止: 无"
            ),
            "sender_seat_id": "human-alice",
            "sender_name": "Alice",
        })
        eo = em.get("output") if isinstance(em.get("output"), dict) else {}
        task = eo.get("task") or {}
        task_id = str(task.get("task_id") or "")
        step("a2_human_dispatch", ok=em.get("ok"), task_id=task_id, emitted=eo.get("emitted"))
        assert em.get("ok") and task_id, em

        art = collab(inst, {
            "action": "task_add_artifact",
            "task_id": task_id,
            "summary": "A123 登录检查说明已写好",
            "how_to_verify": "打开摘要核对含登录/A123",
            "from_seat_id": "worker-glm",
        })
        assert art.get("ok"), art
        step("a2_artifact", ok=True)

        bob = collab(inst, {
            "action": "task_review",
            "room": ROOM,
            "task_id": task_id,
            "decision": "accept",
            "actor_seat_id": "human-bob",
            "note": "Bob 不应能验收",
        })
        step("a2_bob_denied", ok=bob.get("ok"), error=bob.get("error"))
        assert bob.get("ok") is False and bob.get("error") == "role_denied", bob

        # 另开一任务给 A3（避免 A2 Alice 验收后状态冲突）
        # A2 先用 Alice 直接验收本任务
        acc = collab(inst, {
            "action": "task_review",
            "room": ROOM,
            "task_id": task_id,
            "decision": "accept",
            "actor_seat_id": "human-alice",
            "note": "人席 closer 手工验收通过",
        })
        step("a2_alice_accept", ok=acc.get("ok"), error=acc.get("error"),
             diag=str(acc.get("diagnosable") or "")[:120])
        assert acc.get("ok"), acc

        # —— A3：LLM 审 ——
        em2 = collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": (
                "@专家 目标: A123 DeepSeek 真审冒烟\n"
                "范围: 文字产物\n"
                "验收: 产物摘要含「DS审」或「登录」\n"
                "禁止: 无"
            ),
            "sender_seat_id": "human-alice",
            "sender_name": "Alice",
        })
        eo2 = em2.get("output") if isinstance(em2.get("output"), dict) else {}
        tid2 = str((eo2.get("task") or {}).get("task_id") or "")
        assert em2.get("ok") and tid2, em2
        art2 = collab(inst, {
            "action": "task_add_artifact",
            "task_id": tid2,
            "summary": "DS审：登录入口与会话态检查完成",
            "how_to_verify": "摘要含 DS审/登录",
            "from_seat_id": "worker-glm",
        })
        assert art2.get("ok"), art2

        if args.live:
            if not (os.environ.get("DEEPSEEK_API_KEY2") or os.environ.get("DEEPSEEK_API_KEY")):
                report["result"] = "FAIL: --live 需要 DEEPSEEK_API_KEY2"
                raise SystemExit(3)
            # 把进程 env 注入到 hub 子进程已由 Instance 启动时继承；
            # hub 内 _env_api_key 还会读 User 环境。再经 open API 调一次确保。
            llm = collab(inst, {
                "action": "task_llm_review",
                "room": ROOM,
                "task_id": tid2,
                "decision": "accept",
                "reviewer_seat_id": "lead-ds",
                "actor_seat_id": "human-alice",
            })
            lo = llm.get("output") if isinstance(llm.get("output"), dict) else {}
            step("a3_llm_review", ok=llm.get("ok"), error=llm.get("error"),
                 decision=lo.get("decision") or llm.get("decision"),
                 llm_note=str(lo.get("llm_note") or llm.get("llm_note") or "")[:200],
                 diag=str(llm.get("diagnosable") or "")[:160])
            assert llm.get("ok"), llm
        else:
            # 无 live：验证 action 路由存在（缺 key 时返回 llm_review_failed，非 unknown_action）
            llm = collab(inst, {
                "action": "task_llm_review",
                "room": ROOM,
                "task_id": tid2,
                "decision": "accept",
                "reviewer_seat_id": "lead-ds",
                "actor_seat_id": "human-alice",
            })
            err = str(llm.get("error") or "")
            step("a3_llm_route", ok=llm.get("ok"), error=err,
                 diag=str(llm.get("diagnosable") or "")[:160])
            if llm.get("ok"):
                pass  # 本机已有 key 也会绿
            else:
                assert err in ("llm_review_failed", "missing_key", "role_denied") or "API" in str(
                    llm.get("diagnosable") or ""
                ) or "环境变量" in str(llm.get("diagnosable") or "") or "empty" in str(
                    llm.get("diagnosable") or ""
                ), llm
                # 回落：手工验收证明任务仍可收口
                fallback = collab(inst, {
                    "action": "task_review",
                    "room": ROOM,
                    "task_id": tid2,
                    "decision": "accept",
                    "actor_seat_id": "human-alice",
                    "note": "无 live key：手工验收代替 LLM",
                })
                assert fallback.get("ok"), fallback
                step("a3_fallback_accept", ok=True)

        report["result"] = "PASS"
        step("done", result="PASS")
        return 0
    except SystemExit as e:
        if "result" not in report:
            report["result"] = f"FAIL exit {e.code}"
        raise
    except Exception as e:  # noqa: BLE001
        report["result"] = f"FAIL: {e}"
        step("error", error=str(e))
        raise
    finally:
        (root / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        if not args.keep:
            try:
                inst.stop()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit as e:
        raise SystemExit(int(e.code or 0))
