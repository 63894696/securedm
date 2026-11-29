"""P3b.2：真跨机协作（开放 API + L4 + 远端 events 长轮询）。

本机（Win）：启隔离 securedm_web，绑 0.0.0.0，经 Tailscale 公布
远端（默认 VPS aihot-vps-ts2）：跑 securedm_remote_peer.py，经 TS IP 打回本机 hub

席位仍用生产预设：lead=DeepSeek / advisor=百炼 / worker=GLM（远端默认 stub 证协议；
本机 lead 验收。可选 --live 在远端调 GLM，需把 key 注入远端环境）。

用法：
  python e2e/securedm_cross_machine_collab.py
  python e2e/securedm_cross_machine_collab.py --ssh-host aihot-vps-ts2
  python e2e/securedm_cross_machine_collab.py --advertise 100.x.x.x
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

from run_baseline import E2E, REPO, Instance  # noqa: E402
from securedm_seat_presets import production_seats  # noqa: E402

ROOM = "p3b2-xmachine"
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
    # fallback: parse ipconfig / hostname -I style
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith("100."):
                return ip
    except Exception:  # noqa: BLE001
        pass
    return ""


def _http_json(url: str, token: str, method: str = "GET", payload: dict | None = None, timeout: float = 30.0) -> dict:
    data = None
    headers = {"X-L4-Token": token, "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _collab_local(inst: Instance, payload: dict) -> dict:
    return _http_json(f"{inst.local_base}/dm/api/collab", inst.token, method="POST", payload=payload)


def _allow_firewall(port: int) -> None:
    if os.name != "nt":
        return
    name = f"SecureDM P3b2 e2e {port}"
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


def _ssh(host: str, remote_cmd: str, *, timeout: float = 180.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12", host, remote_cmd],
        capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace",
    )


def _scp(local: Path, host: str, remote: str) -> None:
    subprocess.check_call(
        ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12", str(local), f"{host}:{remote}"],
        timeout=60,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="P3b.2 true cross-machine collab")
    ap.add_argument("--ssh-host", default="aihot-vps-ts2", help="远端 SSH Host（~/.ssh/config）")
    ap.add_argument("--advertise", default="", help="本机对外 IP（默认 Tailscale 100.x）")
    ap.add_argument("--tier", default="smoke", choices=["smoke", "quality"])
    ap.add_argument("--live", action="store_true", help="远端 peer 尝试真调 LLM（需远端有 key）")
    ap.add_argument("--assume-peer-running", action="store_true",
                    help="B1：不 SCP/SSH 拉起 peer；假定远端常驻服务已在听")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)

    advertise = (args.advertise or _tailscale_ipv4()).strip()
    if not advertise:
        print("FAIL: 无法解析 Tailscale IPv4，请传 --advertise 100.x.x.x", file=sys.stderr)
        return 2

    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = E2E / "out" / f"p3b2-xmachine-{stamp}"
    root.mkdir(parents=True, exist_ok=True)
    token = f"p3b2-{stamp}-{os.getpid()}"
    inst = Instance(
        root, token,
        bind_host="0.0.0.0",
        advertise_host=advertise,
    )
    report: dict = {
        "stamp": stamp,
        "room": ROOM,
        "path": "cross-machine Tailscale HTTP open-api + L4 + events",
        "advertise": advertise,
        "ssh_host": args.ssh_host,
        "hub_port": inst.port,
        "steps": [],
    }
    t0 = time.time()

    def step(name: str, **kw) -> None:
        row = {"t": round(time.time() - t0, 2), "step": name, **kw}
        report["steps"].append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    remote_log = root / "remote-peer.log"
    try:
        _allow_firewall(inst.port)
        inst.start()
        if not inst.wait_ready():
            # wait_ready 打的是 advertise base；若防火墙未开可能失败——改打 local
            ok_local = False
            deadline = time.time() + 25
            while time.time() < deadline:
                try:
                    _http_json(f"{inst.local_base}/dm/api/health", inst.token, timeout=3)
                    ok_local = True
                    break
                except Exception:  # noqa: BLE001
                    time.sleep(0.5)
            if not ok_local:
                report["result"] = "FAIL: hub not ready"
                raise SystemExit(2)
        step("hub_ready", local=inst.local_base, advertise=inst.base, open_api=True)

        # 席位
        for s in production_seats(tier=args.tier):
            r = _collab_local(inst, {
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
        r = _collab_local(inst, {
            "action": "mention_policy",
            "room": ROOM,
            "closer_seat_id": "lead-ds",
            "lead_only_agent_dispatch": True,
            "allow_agent_mention_agent": True,
        })
        assert r.get("ok"), r
        step("seats_ready", closer="lead-ds", worker="worker-glm")

        remote_pid = ""
        remote_out = f"/tmp/securedm_remote_peer_{stamp}.log"
        if not args.assume_peer_running:
            # 远端可达性探针
            probe = _ssh(
                args.ssh_host,
                f"curl -sS -m 8 -o /dev/null -w '%{{http_code}}' "
                f"-H 'X-L4-Token: {token}' '{inst.base}/dm/api/health'",
                timeout=30,
            )
            step("remote_probe", ssh_rc=probe.returncode, http=probe.stdout.strip(),
                 err=(probe.stderr or "")[:160])
            if probe.returncode != 0 or probe.stdout.strip() not in ("200",):
                report["result"] = "FAIL: remote cannot reach hub over Tailscale"
                raise SystemExit(2)

            # 上传并启动远端 peer（后台）
            remote_py = f"/tmp/securedm_remote_peer_{stamp}.py"
            _scp(PEER_SCRIPT, args.ssh_host, remote_py)
            live_flag = " --live" if args.live else ""
            # nohup：orchestrator 随后 emit，peer 已在听
            start = _ssh(
                args.ssh_host,
                f"rm -f {remote_out}; nohup python3 {remote_py} --base '{inst.base}' "
                f"--token '{token}' --seat worker-glm --room '{ROOM}' "
                f"--log {remote_out} --timeout 120{live_flag} "
                f"> {remote_out}.stdio 2>&1 & echo $!",
                timeout=30,
            )
            remote_pid = (start.stdout or "").strip().splitlines()[-1] if start.stdout else ""
            step("remote_peer_started", pid=remote_pid, script=remote_py)
            time.sleep(1.5)
        else:
            step("assume_peer_running", hub=inst.base,
                 tip="远端 systemd/schtasks peer 须已配置 SECUREDM_HUB_BASE+" + "L4")
            time.sleep(0.5)

        text = (
            "@专家 目标: P3b.2 真跨机冒烟——远端 peer 经 Tailscale 交产物\n"
            "范围: 只经开放 API 写任务产物，不改仓库\n"
            "验收: 产物摘要含「跨机」或 remote-stub\n"
            "禁止: 依赖 127.0.0.1（必须走 advertise 主机）"
        )
        em = _collab_local(inst, {
            "action": "emit_mention",
            "room": ROOM,
            "text": text,
            "sender_seat_id": "lead-ds",
            "sender_name": "总管-DS",
        })
        out = em.get("output") if isinstance(em.get("output"), dict) else {}
        step("emit_mention", ok=em.get("ok"), seq=out.get("seq"),
             task=(out.get("task") or {}).get("task_id"),
             diag=str(em.get("diagnosable") or "")[:120])
        assert em.get("ok") and out.get("emitted"), em

        # 等远端交产物
        remote_rc = 2
        deadline = time.time() + 130
        if args.assume_peer_running:
            task_id = str((out.get("task") or {}).get("task_id") or "")
            while time.time() < deadline:
                if task_id:
                    tg = _collab_local(inst, {"action": "task_get", "task_id": task_id})
                    arts = ((tg.get("output") or {}).get("artifacts") or [])
                    if arts:
                        remote_rc = 0
                        step("remote_artifact_via_hub", n=len(arts),
                             summary=str((arts[-1] or {}).get("summary") or "")[:140])
                        break
                time.sleep(1.5)
            else:
                report["result"] = "FAIL: assume-peer timeout (no artifact on hub)"
                raise SystemExit(2)
        else:
            if not remote_pid.isdigit():
                step("remote_pid_bad", raw=remote_pid)
                report["result"] = "FAIL: remote peer pid missing"
                raise SystemExit(2)

            while time.time() < deadline:
                chk = _ssh(
                    args.ssh_host,
                    f"if kill -0 {remote_pid} 2>/dev/null; then echo RUNNING; else "
                    f"echo DONE; echo '---log---'; cat {remote_out} 2>/dev/null; "
                    f"echo '---stdio---'; cat {remote_out}.stdio 2>/dev/null; fi",
                    timeout=30,
                )
                body = chk.stdout or ""
                first = (body.splitlines() or [""])[0].strip()
                if first == "RUNNING":
                    time.sleep(2.0)
                    continue
                remote_log.write_text(body, encoding="utf-8")
                compact = body.replace(" ", "")
                if "\"step\":\"artifact_posted\"" in compact and "\"ok\":true" in compact:
                    remote_rc = 0
                step("remote_done", rc=remote_rc, preview=body[-500:])
                break
            else:
                _ssh(args.ssh_host, f"kill {remote_pid} 2>/dev/null || true", timeout=15)
                fetch = _ssh(
                    args.ssh_host,
                    f"cat {remote_out} 2>/dev/null; echo; cat {remote_out}.stdio 2>/dev/null",
                    timeout=20,
                )
                remote_log.write_text(fetch.stdout or fetch.stderr or "", encoding="utf-8")
                step("remote_timeout", log=str(remote_log))
                report["result"] = "FAIL: remote peer timeout"
                raise SystemExit(2)

        if remote_rc != 0:
            report["result"] = "FAIL: remote peer did not post artifact"
            raise SystemExit(2)

        # 本机 lead 验收
        listed = _collab_local(inst, {"action": "task_list", "room": ROOM, "limit": 10})
        tasks = (listed.get("output") or {}).get("tasks") or []
        accepted = []
        for t in tasks:
            if str(t.get("status")) != "awaiting_review":
                continue
            tid = str(t.get("task_id") or "")
            rev = _collab_local(inst, {
                "action": "task_review",
                "task_id": tid,
                "decision": "accept",
                "actor_seat_id": "lead-ds",
                "note": "P3b.2 远端产物已齐",
            })
            accepted.append({
                "task_id": tid,
                "ok": rev.get("ok"),
                "status": (rev.get("output") or {}).get("status"),
            })
        step("reviews", accepted=accepted)

        status = _collab_local(inst, {"action": "room_status", "room": ROOM})
        snap = status.get("output") or {}
        detail = [{
            "task_id": t.get("task_id"),
            "assignee": t.get("assignee_seat_id"),
            "status": t.get("status"),
            "artifacts": len(t.get("artifacts") or []),
            "summary": ((t.get("artifacts") or [{}])[-1].get("summary") if t.get("artifacts") else "")[:120],
        } for t in (( _collab_local(inst, {"action": "task_list", "room": ROOM, "limit": 10}).get("output") or {}).get("tasks") or [])]

        verdicts = {
            "remote_reachable": True,
            "mention_emitted": bool(out.get("emitted")),
            "remote_artifact": any(d.get("artifacts", 0) >= 1 for d in detail),
            "accepted": any(d.get("status") == "accepted" for d in detail),
            "active_cleared": int(snap.get("active_count") or 0) == 0,
            "not_loopback_advertise": not advertise.startswith("127."),
        }
        report["verdicts"] = verdicts
        report["tasks"] = detail
        report["result"] = "PASS" if all(verdicts.values()) else "FAIL"
        step("verdict", **verdicts, result=report["result"], active_count=snap.get("active_count"))
    finally:
        if not args.keep:
            inst.stop()
        (root / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nreport: {root / 'report.json'}")
    return 0 if report.get("result") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
