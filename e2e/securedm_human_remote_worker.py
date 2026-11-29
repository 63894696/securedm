"""B3：人 UI 机 + 远端/常驻 worker peer。

本机（人侧 hub）：一键席位 + closer=human-alice；人派活；人验收。
Worker：常驻 peer（--daemon）或已装 systemd/schtasks 的远端（--assume-peer-running）。

默认同机起 daemon 子进程模拟「另一台上的常驻 peer」（证 B1 路径）；
真跨机：--advertise + --assume-peer-running（peer 已指 SECUREDM_HUB_BASE）。

用法：
  python e2e/securedm_human_remote_worker.py
  python e2e/securedm_human_remote_worker.py --assume-peer-running --hub-wait 90
  python e2e/securedm_human_remote_worker.py --advertise 100.x.x.x
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from run_baseline import E2E, Instance  # noqa: E402

ROOM = "b3-human-remote"
PEER_SCRIPT = Path(__file__).resolve().parent / "securedm_remote_peer.py"


def _tailscale_ipv4() -> str:
    try:
        out = subprocess.check_output(
            ["tailscale", "ip", "-4"], text=True, timeout=8, stderr=subprocess.DEVNULL,
        ).strip()
        for line in out.splitlines():
            ip = line.strip()
            if re.match(r"^100\.\d+\.\d+\.\d+$", ip):
                return ip
    except Exception:  # noqa: BLE001
        pass
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith("100."):
                return ip
    except Exception:  # noqa: BLE001
        pass
    return ""


def _http(url: str, token: str, method: str = "GET", payload: dict | None = None, timeout: float = 60.0) -> dict:
    data = None
    headers = {"X-L4-Token": token, "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _collab(inst: Instance, payload: dict, *, local: bool = True) -> dict:
    base = inst.local_base if local else inst.base
    return _http(f"{base}/dm/api/collab", inst.token, method="POST", payload=payload)


def _allow_firewall(port: int) -> None:
    if os.name != "nt":
        return
    name = f"SecureDM B3 e2e {port}"
    try:
        subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                f"New-NetFirewallRule -DisplayName '{name}' -Direction Inbound "
                f"-Protocol TCP -LocalPort {port} -Action Allow -Profile Any "
                f"-ErrorAction SilentlyContinue | Out-Null",
            ],
            check=False, timeout=20,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001
        pass


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="B3 human UI + remote/daemon worker peer")
    ap.add_argument("--advertise", default="", help="hub 对外主机（默认 127.0.0.1；跨机填 Tailscale 100.x）")
    ap.add_argument("--bind", default="", help="默认：有 advertise 则 0.0.0.0，否则 127.0.0.1")
    ap.add_argument("--assume-peer-running", action="store_true",
                    help="不拉起 peer；假定远端常驻服务已指向本 hub")
    ap.add_argument("--hub-wait", type=float, default=90.0, help="等产物秒数")
    ap.add_argument("--tier", default="smoke", choices=["smoke", "quality"])
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)

    advertise = (args.advertise or "").strip()
    if not advertise and not args.assume_peer_running:
        advertise = "127.0.0.1"
    if args.assume_peer_running and not advertise:
        advertise = _tailscale_ipv4() or "127.0.0.1"
    bind = (args.bind or ("0.0.0.0" if advertise not in ("", "127.0.0.1") else "127.0.0.1")).strip()

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"b3-human-remote-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"b3-{stamp}-{os.getpid()}"
    inst = Instance(root, token, bind_host=bind, advertise_host=advertise)
    report: dict = {
        "stamp": stamp, "room": ROOM, "advertise": advertise, "bind": bind,
        "assume_peer": bool(args.assume_peer_running), "steps": [],
    }
    t0 = time.time()
    peer_proc: subprocess.Popen | None = None

    def step(name: str, **kw) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **kw}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    try:
        if bind == "0.0.0.0":
            _allow_firewall(inst.port)
        inst.start()
        ready = inst.wait_ready()
        if not ready:
            # advertise 不可达时回落 local
            try:
                _http(f"{inst.local_base}/dm/api/health", inst.token, timeout=3)
                ready = True
            except Exception:  # noqa: BLE001
                ready = False
        if not ready:
            report["result"] = "FAIL: hub not ready"
            raise SystemExit(2)
        step("hub_ready", local=inst.local_base, base=inst.base)

        # A1 一键席位 + 人 closer
        r = _collab(inst, {
            "action": "seat_apply_presets",
            "tier": args.tier,
            "include_humans": True,
            "room": ROOM,
            "closer_seat_id": "human-alice",
        })
        assert r.get("ok"), r
        step("seats_applied", count=(r.get("output") or {}).get("count"))

        peer_base = inst.base if advertise not in ("", "127.0.0.1") else inst.local_base
        if not args.assume_peer_running:
            logf = root / "daemon-peer.jsonl"
            cmd = [
                sys.executable, str(PEER_SCRIPT), "--daemon",
                "--base", peer_base, "--token", token,
                "--seat", "worker-glm", "--room", ROOM,
                "--log", str(logf),
            ]
            if args.live:
                cmd.append("--live")
            peer_proc = subprocess.Popen(
                cmd, cwd=str(Path(__file__).resolve().parents[1]),
                env=dict(os.environ),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            step("daemon_peer_started", pid=peer_proc.pid, base=peer_base)
            time.sleep(0.8)
        else:
            step("assume_peer_running", tip="远端应已 SECUREDM_HUB_BASE=" + peer_base)

        # 人 Alice 派活
        text = (
            "@专家 目标: B3 人机+常驻 peer——写一句跨端登录检查\n"
            "范围: 只经开放 API 交产物\n"
            "验收: 产物摘要含「登录」或 remote-stub 或 B3\n"
            "禁止: 无"
        )
        em = _collab(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": text,
            "sender_seat_id": "human-alice",
            "sender_name": "Alice",
        })
        out = em.get("output") if isinstance(em.get("output"), dict) else {}
        task_id = str((out.get("task") or {}).get("task_id") or "")
        step("human_dispatch", ok=em.get("ok"), task_id=task_id, emitted=out.get("emitted"))
        assert em.get("ok") and task_id, em

        # 等 peer 交产物
        deadline = time.time() + max(15.0, float(args.hub_wait))
        got_art = False
        last_status = ""
        while time.time() < deadline:
            tg = _collab(inst, {"action": "task_get", "task_id": task_id})
            task = tg.get("output") or {}
            last_status = str(task.get("status") or "")
            arts = task.get("artifacts") if isinstance(task.get("artifacts"), list) else []
            if arts:
                got_art = True
                step("artifact_seen", n=len(arts),
                     summary=str((arts[-1] or {}).get("summary") or "")[:160],
                     status=last_status)
                break
            if peer_proc is not None and peer_proc.poll() is not None:
                step("peer_exited_early", rc=peer_proc.returncode)
                break
            time.sleep(0.6)
        assert got_art, f"timeout waiting artifact status={last_status}"

        # Bob 拒 / Alice 收
        bob = _collab(inst, {
            "action": "task_review", "room": ROOM, "task_id": task_id,
            "decision": "accept", "actor_seat_id": "human-bob", "note": "no",
        })
        assert bob.get("ok") is False and bob.get("error") == "role_denied", bob
        step("bob_denied", error=bob.get("error"))

        acc = _collab(inst, {
            "action": "task_review", "room": ROOM, "task_id": task_id,
            "decision": "accept", "actor_seat_id": "human-alice",
            "note": "B3 人 closer 验收常驻 peer 产物",
        })
        assert acc.get("ok"), acc
        step("alice_accept", ok=True)

        # 顺带探一下限流路由存在（不打满）
        h = _http(f"{inst.local_base}/dm/api/health", inst.token, timeout=5)
        step("health_ok", ok=h.get("ok") is not False)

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
        if peer_proc is not None and peer_proc.poll() is None:
            try:
                peer_proc.terminate()
                peer_proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    peer_proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        (root / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        if not args.keep:
            try:
                inst.stop()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    raise SystemExit(main())
