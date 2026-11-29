"""P3b.0：同机双进程协作（共享 seats/tasks + JSONL 事件日志）。

进程 A（worker peer）：bind worker，poll event_log，交产物
进程 B（lead peer）：bind lead，dispatch(invoke_handlers=False)，验收

跑法：
  python e2e/securedm_cross_process_collab.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

ROOM = "cross-proc-ep"


def _isolate(store: Path) -> None:
    import securedm_collab_bus as cb

    cb._SEATS_PATH = store / "securedm_seats.json"
    cb._ROOM_POLICY_PATH = store / "securedm_room_policy.json"
    cb._TASKS_PATH = store / "securedm_tasks.json"


def _run_worker(store: Path, work: Path, event_log: Path, ready: Path, done: Path) -> int:
    import securedm_collab_bus as cb
    from securedm_local_collab import LocalCollabRuntime, stub_worker_handler

    _isolate(store)
    rt = LocalCollabRuntime(room=ROOM, workdir=work, event_log=event_log)
    rt.bind_endpoint(
        "worker-peer",
        slot="worker",
        model="stub:cross-worker",
        display_name="跨进程专家",
        aliases=["专家", "peer"],
        handler=stub_worker_handler,
    )
    ready.write_text("1", encoding="utf-8")
    since = 0
    deadline = time.time() + 30
    while time.time() < deadline:
        out = rt.handle_file_mentions("worker-peer", since_seq=since, sender_seat_id="lead-peer")
        since = int(out.get("max_seq") or since)
        if any(r.get("artifact_ok") for r in (out.get("results") or [])):
            done.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
            return 0
        time.sleep(0.15)
    done.write_text(json.dumps({"ok": False, "error": "timeout"}, ensure_ascii=False), encoding="utf-8")
    return 2


def _run_lead(store: Path, work: Path, event_log: Path, ready: Path, done: Path) -> int:
    import securedm_collab_bus as cb
    from securedm_local_collab import LocalCollabRuntime

    _isolate(store)
    # 等 worker 席位登记
    deadline = time.time() + 15
    while time.time() < deadline and not ready.is_file():
        time.sleep(0.05)
    if not ready.is_file():
        print("lead: worker ready timeout", file=sys.stderr)
        return 2

    rt = LocalCollabRuntime(room=ROOM, workdir=work, event_log=event_log)
    rt.bind_endpoint(
        "lead-peer",
        slot="lead",
        model="stub:cross-lead",
        display_name="跨进程领队",
        aliases=["领队"],
        is_closer=True,
    )
    # worker 已由另一进程登记；此处只派活、不本地 invoke
    text = (
        "@专家 目标: 跨进程交付登录修复说明\n"
        "范围: 只写工作区 out_worker-peer.md\n"
        "验收: 产物存在\n"
        "禁止: 本进程直接调 worker handler"
    )
    out = rt.dispatch(text, sender_seat_id="lead-peer", sender_name="跨进程领队", invoke_handlers=False)
    assert out.get("ok"), out
    task = (out.get("output") or {}).get("task") or {}
    print("[lead] queued", json.dumps({
        "task_id": task.get("task_id"),
        "status": task.get("status"),
        "results": (out.get("output") or {}).get("results"),
    }, ensure_ascii=False))

    deadline = time.time() + 30
    while time.time() < deadline and not done.is_file():
        time.sleep(0.1)
    if not done.is_file():
        print("lead: worker done timeout", file=sys.stderr)
        return 2
    worker_out = json.loads(done.read_text(encoding="utf-8"))
    assert worker_out.get("results"), worker_out
    assert any(r.get("artifact_ok") for r in worker_out["results"]), worker_out

    # 重新读任务卡验收
    tid = str(task.get("task_id") or "")
    got = cb.get_task(tid)
    assert got.get("ok"), got
    assert (got.get("output") or {}).get("status") == "awaiting_review", got
    acc = rt.accept(tid, note="跨进程产物已齐")
    assert acc.get("ok"), acc
    snap = cb.room_collab_status(ROOM).get("output") or {}
    assert snap.get("active_count") == 0, snap
    print("[lead] accepted", tid, "active_count=0")
    return 0


def main() -> int:
    role = ""
    if len(sys.argv) > 1 and sys.argv[1] in ("--worker", "--lead"):
        role = sys.argv[1]
        store = Path(sys.argv[2])
        work = Path(sys.argv[3])
        event_log = Path(sys.argv[4])
        ready = Path(sys.argv[5])
        done = Path(sys.argv[6])
        if role == "--worker":
            return _run_worker(store, work, event_log, ready, done)
        return _run_lead(store, work, event_log, ready, done)

    tmp = Path(tempfile.mkdtemp(prefix="securedm_xproc_"))
    store = tmp / "store"
    work = tmp / "work"
    store.mkdir()
    work.mkdir()
    event_log = store / "events.jsonl"
    ready = store / "worker.ready"
    done = store / "worker.done"
    py = sys.executable
    script = str(Path(__file__).resolve())
    print("== 同机跨进程协作 P3b.0 ==")
    print(f"隔离: {tmp}")

    worker = subprocess.Popen(
        [py, script, "--worker", str(store), str(work), str(event_log), str(ready), str(done)],
        cwd=str(_ROOT),
        env={**os.environ, "PRISIRAGENT_AUTONOMOUS": "1"},
    )
    lead = subprocess.Popen(
        [py, script, "--lead", str(store), str(work), str(event_log), str(ready), str(done)],
        cwd=str(_ROOT),
        env={**os.environ, "PRISIRAGENT_AUTONOMOUS": "1"},
    )
    lead_rc = lead.wait(timeout=60)
    worker.wait(timeout=10)
    print(f"lead_rc={lead_rc} worker_rc={worker.returncode}")
    if lead_rc != 0:
        return lead_rc
    print("OK — 双进程：lead 派活(queued) → worker poll 产物 → closer 验收")
    print("下一步：P3b.1 经 /dm/api/collab + events HTTP")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
