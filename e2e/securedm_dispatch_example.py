"""SecureDM 举例：@ 派活 → 任务卡 → 记产物 → closer 验收（不启 HTTP）。

演示产品主线三件在数据层的闭环，打印会话任务卡会展示的字段。

跑法：
  python e2e/securedm_dispatch_example.py
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import securedm_collab_bus as cb  # noqa: E402


ROOM = "demo-pay"


def _isolate() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="securedm_dispatch_ex_"))
    cb._SEATS_PATH = tmp / "securedm_seats.json"
    cb._ROOM_POLICY_PATH = tmp / "securedm_room_policy.json"
    cb._TASKS_PATH = tmp / "securedm_tasks.json"
    return tmp


def _card_view(task: dict) -> dict:
    """会话 #taskRail /「任务已开」卡会用到的字段。"""
    return {
        "task_id": task.get("task_id"),
        "status": task.get("status"),
        "status_label": {
            "open": "待开始",
            "in_progress": "进行中",
            "awaiting_review": "待验收",
            "accepted": "已验收",
            "blocked": "阻塞",
        }.get(str(task.get("status") or ""), task.get("status")),
        "goal": task.get("goal"),
        "assignee": task.get("assignee_seat_id") or task.get("assignee_slot") or "未指派",
        "artifacts": len(task.get("artifacts") or []),
        "blockers": len(task.get("blockers") or []),
        "acceptance": task.get("acceptance") or "",
    }


def main() -> int:
    tmp = _isolate()
    print("== SecureDM @派活举例 ==")
    print(f"隔离目录: {tmp}")

    # 1) 席位：lead 收口 + worker 可派；Agent 默认 wake=events+for_seat
    lead = cb.upsert_seat("lead-1", display_name="领队", slot="lead", kind="agent", aliases=["领队"])
    worker = cb.upsert_seat("worker-1", display_name="专家", slot="worker", kind="agent", aliases=["专家", "codex"])
    assert lead.get("ok") and worker.get("ok"), (lead, worker)
    wake = (worker.get("output") or {}).get("wake") or {}
    print("\n[1] 席位登记")
    print(f"  worker wake: events={wake.get('events')} for_seat={wake.get('for_seat')}")
    print(f"  poll_hint: {wake.get('poll_hint')}")

    cb.save_mention_policy(
        room=ROOM,
        lead_only_agent_dispatch=True,
        closer_seat_id="lead-1",
        allow_agent_mention_agent=True,
    )
    closer = cb.resolve_room_closer(ROOM).get("output") or {}
    print(f"  room closer: {closer.get('seat_id')} (source={closer.get('source')})")

    # 2) lead_only：worker 不能互相派；closer/lead 可以
    denied = cb.check_mention_allowed(
        {"seat_id": "worker-1", "slot": "worker", "kind": "agent"},
        [{"seat_id": "lead-1", "slot": "lead", "kind": "agent"}],
        room=ROOM,
    )
    allowed = cb.check_mention_allowed(
        {"seat_id": "lead-1", "slot": "lead", "kind": "agent"},
        [{"seat_id": "worker-1", "slot": "worker", "kind": "agent"}],
        room=ROOM,
    )
    print("\n[2] lead_only 派活闸")
    print(f"  worker→lead: {'拒绝' if not denied.get('ok') else '意外放行'}")
    print(f"  lead→worker: {'允许' if allowed.get('ok') else '意外拒绝'}")
    assert not denied.get("ok") and allowed.get("ok")

    # 3) 人在群里 @专家 派活（带 brief）→ 开任务线程
    text = (
        "@专家 目标: 修支付回调漏单\n"
        "范围: 只改 webhook 幂等\n"
        "验收: 三笔沙箱单全部到账且无重复入账\n"
        "禁止: 动线上配置"
    )
    parsed = cb.parse_mentions(text, room=ROOM)
    mentions = (parsed.get("output") or {}).get("resolved") or []
    task_r = cb.open_task_from_mention(
        room=ROOM,
        text=text,
        mentions=mentions,
        sender_seat_id="lead-1",
        sender_name="领队",
    )
    assert task_r.get("ok"), task_r
    task = task_r["output"]
    print("\n[3] @派活 → 任务卡（开线程）")
    print(json.dumps(_card_view(task), ensure_ascii=False, indent=2))

    # 4) worker 记产物 → awaiting_review；会话条应显示待验收
    art = cb.add_task_artifact(
        task["task_id"],
        summary="webhook 按 order_id 幂等；补了重放用例",
        how_to_verify="跑 tests/test_webhook_idempotent.py",
        from_seat_id="worker-1",
    )
    assert art.get("ok"), art
    task = art["output"]
    print("\n[4] 记产物后")
    print(json.dumps(_card_view(task), ensure_ascii=False, indent=2))
    assert task.get("status") == "awaiting_review"

    # 5) closer 验收
    done = cb.review_task(
        task["task_id"],
        "accept",
        actor_seat_id="lead-1",
        note="沙箱三笔到账，无重复",
    )
    assert done.get("ok"), done
    task = done["output"]
    print("\n[5] closer 验收后")
    print(json.dumps(_card_view(task), ensure_ascii=False, indent=2))
    assert task.get("status") == "accepted"

    snap = cb.room_collab_status(ROOM).get("output") or {}
    print("\n[6] 房间快照（任务条应隐藏：无活跃）")
    print(f"  active_count={snap.get('active_count')} awaiting_review={snap.get('awaiting_review_count')}")
    assert snap.get("active_count") == 0

    print("\nOK — 举例闭环：登记 → @派活开卡 → 产物 → 验收 → 条消失")
    print("UI 对照：群聊顶栏 #taskRail；派活后消息流「任务已开」；成员抽屉角色芯片。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
