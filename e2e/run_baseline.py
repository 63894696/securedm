"""双宿主 E2E 基线：隔离实例 + 两个独立宿主 + 一次完整「派活→产物→验收」。

为什么用两个自建宿主而不是 Cursor/Claude Desktop：
  本机没有外部宿主额度。这里验证的是**协议与机制**（席位 / @ / Pack / 任务 / 验收钩子，
  以及 MCP 壳与裸 RPC 两条腿），**不**证明第三方宿主兼容性 —— 那个缺口会在报告里显式标出。

用法：
  python e2e/run_baseline.py            # 默认 worker=rpc/glm，closer=mcp/openrouter
  python e2e/run_baseline.py --keep     # 跑完不杀进程，便于手工查看
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
E2E = REPO / "e2e"


def free_port(start: int) -> int:
    for p in range(start, start + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no free port")


class Instance:
    def __init__(
        self,
        root: Path,
        token: str,
        *,
        bind_host: str = "127.0.0.1",
        advertise_host: str = "",
        port: int | None = None,
    ):
        self.root = root
        self.home = root / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.token = token
        self.bind_host = (bind_host or "127.0.0.1").strip()
        self.advertise_host = (advertise_host or self.bind_host).strip()
        # 跨机绑 0.0.0.0 时，客户端应打 advertise_host（如 Tailscale IP），本机 lead 可用 local_base
        self.port = int(port) if port else free_port(18831)
        self.chat_port = free_port(18851)
        self.base = f"http://{self.advertise_host}:{self.port}"
        self.local_base = f"http://127.0.0.1:{self.port}"
        self.procs: list[subprocess.Popen] = []

    def env(self) -> dict[str, str]:
        env = dict(os.environ)
        # 必须清掉部署期覆盖，否则「隔离实例」会悄悄连到生产中继 / 生产端口。
        # 曾经 CHATROOM_PUBLIC_HOST=wss://.../chat 泄漏进来，导致 e2e 打到线上中继
        # 并返回 unauthorized —— 测试看似隔离，实际在摸生产。
        for leak in (
            "CHATROOM_PUBLIC_HOST",
            "SECUREDM_PUBLIC_BASE",
            "SECUREDM_HOSTED",
            "L4_TOKEN",
        ):
            env.pop(leak, None)
        env.update({
            "USERPROFILE": str(self.home),
            "HOME": str(self.home),
            "PYTHONPATH": os.pathsep.join([str(REPO), str(REPO / "mcp_prisiragent_server")]),
            "PYTHONUNBUFFERED": "1",
            "L4_TOKEN": self.token,
            "SECUREDM_OPEN_API": "1",
            "DM_HOST": self.bind_host,
            "DM_PORT": str(self.port),
            "DM_IDENTITY": "e2e",
            "DM_DB_PREFIX": str(self.home / "db" / "e2e"),
            "CHATROOM_HOST": "127.0.0.1",
            "CHATROOM_PORT": str(self.chat_port),
            "CHATROOM_STATE": "off",
            "SECUREDM_INSTANCE": "e2e",
            "SECUREDM_ALLOW_FILES": "0",
            "SECUREDM_KILL_BACKEND": "0",
        })
        return env

    def start(self) -> None:
        logs = self.root / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        relay_env = self.env()
        relay_env.pop("L4_TOKEN", None)  # 中继保持无 token，避免 e2e 客户端未带 token 被拒
        relay = subprocess.Popen(
            [sys.executable, str(REPO / "chatroom_relay.py")],
            cwd=str(REPO), env=relay_env,
            stdout=(logs / "relay.out").open("wb"), stderr=subprocess.STDOUT,
        )
        self.procs.append(relay)
        time.sleep(1.5)
        dm = subprocess.Popen(
            [sys.executable, str(REPO / "securedm_web.py"), str(self.port), "e2e", str(self.home / "db" / "e2e")],
            cwd=str(REPO), env=self.env(),
            stdout=(logs / "dm.out").open("wb"), stderr=subprocess.STDOUT,
        )
        self.procs.append(dm)

    def stop(self) -> None:
        for p in reversed(self.procs):
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
        for p in reversed(self.procs):
            try:
                p.wait(timeout=8)
            except Exception:  # noqa: BLE001
                try:
                    p.kill()
                except Exception:  # noqa: BLE001
                    pass

    def rpc(self, method: str, params: dict | None = None, timeout: float = 60.0) -> dict:
        body = json.dumps({"method": method, "params": params or {}, "id": 1}, ensure_ascii=False).encode()
        req = urllib.request.Request(
            f"{self.base}/dm/rpc", data=body,
            headers={"Content-Type": "application/json; charset=utf-8", "X-L4-Token": self.token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))

    def api_post(self, path: str, payload: dict, timeout: float = 90.0) -> dict:
        req = urllib.request.Request(
            f"{self.base}{path}", data=json.dumps(payload, ensure_ascii=False).encode(),
            headers={"Content-Type": "application/json; charset=utf-8", "X-L4-Token": self.token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))

    def wait_ready(self, timeout: float = 40.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                req = urllib.request.Request(
                    f"{self.base}/dm/api/health", headers={"X-L4-Token": self.token}
                )
                with urllib.request.urlopen(req, timeout=3) as r:
                    if r.status == 200:
                        return True
            except (urllib.error.URLError, urllib.error.HTTPError, OSError):
                time.sleep(0.6)
        return False


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--worker-transport", default="rpc", choices=["rpc", "mcp"])
    ap.add_argument("--worker-provider", default="glm")
    ap.add_argument("--closer-transport", default="mcp", choices=["rpc", "mcp"])
    ap.add_argument("--closer-provider", default="openrouter")
    ap.add_argument("--room", default="e2e-room")
    args = ap.parse_args(argv[1:])

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"baseline-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"e2e-{stamp}-{os.getpid()}"
    inst = Instance(root, token)
    report: dict = {
        "stamp": stamp,
        "room": args.room,
        "hosts": {
            "worker": {"transport": args.worker_transport, "provider": args.worker_provider},
            "closer": {"transport": args.closer_transport, "provider": args.closer_provider},
        },
        "base": inst.base,
        "steps": [],
        "limitations": [
            "两个宿主均为本仓自建（一 MCP 一 RPC），不是 Cursor / Claude Desktop，"
            "因此只证明协议与两种传输腿可用，不证明第三方宿主兼容性。",
        ],
    }

    def step(name: str, **extra) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **extra}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False))

    t0 = time.time()
    hosts: list[subprocess.Popen] = []
    try:
        inst.start()
        ok = inst.wait_ready()
        step("instance_ready", ok=ok, port=inst.port, chat_port=inst.chat_port)
        if not ok:
            report["result"] = "FAIL: instance not ready"
            raise SystemExit(2)

        step("seat_lead", **inst.rpc("seat_upsert", {
            "seat_id": "lead-closer", "display_name": "领队", "slot": "lead",
            "kind": "agent", "vendor": args.closer_provider, "aliases": ["领队", "lead"],
        }))
        step("seat_worker", **inst.rpc("seat_upsert", {
            "seat_id": "worker-glm", "display_name": "专家", "slot": "worker",
            "kind": "agent", "vendor": args.worker_provider, "aliases": ["专家", "worker"],
        }))
        step("pack", ok=inst.rpc("packs").get("ok"), active=inst.rpc("seats").get("output", {}).get("active_pack_id"))
        step("room_roles", **inst.rpc("mention_policy", {
            "room": args.room, "closer_seat_id": "lead-closer", "reviewer_seat_id": "",
        }))

        log_w = root / "worker.jsonl"
        log_c = root / "closer.jsonl"
        hosts.append(subprocess.Popen(
            [sys.executable, str(E2E / "host.py"), "worker",
             "--transport", args.worker_transport, "--provider", args.worker_provider,
             "--seat", "worker-glm", "--room", args.room,
             "--base", inst.base, "--token", token, "--log", str(log_w)],
            cwd=str(REPO), env=inst.env(),
        ))
        hosts.append(subprocess.Popen(
            [sys.executable, str(E2E / "host.py"), "closer",
             "--transport", args.closer_transport, "--provider", args.closer_provider,
             "--seat", "lead-closer", "--room", args.room,
             "--base", inst.base, "--token", token, "--log", str(log_c)],
            cwd=str(REPO), env=inst.env(),
        ))
        step("hosts_started", worker_pid=hosts[0].pid, closer_pid=hosts[1].pid)
        time.sleep(5.0)

        dispatch_text = (
            f"@专家 目标: 给 e2e 探针补一条健康检查\n"
            f"范围: 只改 e2e/probe_models.py，不动主程序\n"
            f"验收: 跑 `python e2e/probe_models.py glm` 返回 ok=true\n"
            f"禁止: 修改 securedm_web.py"
        )
        gs = inst.rpc("group_send", {
            "room": args.room, "text": dispatch_text, "name": "e2e-human", "invite": "",
        })
        # group_send 可能「已派活但中继回包失败」，所以以「是否开了任务」为准再决定是否补发。
        pre = inst.rpc("tasks", {"room": args.room, "limit": 5}).get("output", {}).get("tasks") or []
        em_out: dict = {}
        via = "group_send"
        if not pre:
            em = inst.api_post("/dm/api/collab", {
                "action": "emit_mention", "room": args.room,
                "text": dispatch_text, "sender_name": "e2e-human",
            })
            em_out = em.get("output") if isinstance(em.get("output"), dict) else {}
            via = "emit_mention"
        step("dispatch", via=via, ok=(bool(pre) or bool(em_out)),
             group_send_ok=gs.get("ok"), group_send_error=gs.get("error"),
             group_send_diag=str(gs.get("diagnosable"))[:120],
             seq=em_out.get("seq"),
             task=(em_out.get("task") or {}).get("task_id") or ((pre[0] or {}).get("task_id") if pre else None),
             mentions=[m.get("seat_id") for m in (em_out.get("mentions") or [])])

        w_rc = hosts[0].wait(timeout=220)
        c_rc = hosts[1].wait(timeout=240)
        step("hosts_done", worker_rc=w_rc, closer_rc=c_rc)

        status = inst.rpc("room_status", {"room": args.room})
        out = status.get("output") or {}
        tasks = inst.rpc("tasks", {"room": args.room, "limit": 5}).get("output", {}).get("tasks") or []
        task = tasks[0] if tasks else {}
        step("final_task", task_id=task.get("task_id"), status=task.get("status"),
             artifacts=len(task.get("artifacts") or []), reviews=len(task.get("reviews") or []),
             counts=out.get("counts"))

        verdicts = {
            "task_created": bool(task.get("task_id")),
            "artifact_posted": bool(task.get("artifacts")),
            "accepted": str(task.get("status")) == "accepted",
            "has_review": bool(task.get("reviews")),
            "worker_ok": w_rc == 0,
            "closer_ok": c_rc == 0,
        }
        report["verdicts"] = verdicts
        report["task"] = {
            "task_id": task.get("task_id"),
            "status": task.get("status"),
            "goal": task.get("goal"),
            "acceptance": task.get("acceptance"),
            "artifacts": task.get("artifacts"),
            "reviews": task.get("reviews"),
        }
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
