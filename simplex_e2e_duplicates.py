"""双身份 E2E：两个客户端（alice/bob）发送多条连续重复文本，验证不丢消息。

用法（两个终端/进程，共享同一目录）：
  python simplex_e2e_duplicates.py alice <shared_dir> [socks_host:port]
  python simplex_e2e_duplicates.py bob   <shared_dir> [socks_host:port]

依赖：libsimplex 可加载（SIMPLEX_LIBS_DIR），且能连上 SMP 服务器（{DEFAULT_SMP_SERVER}）。
socks 参数可选，用于本机外网受限时走 SSH SOCKS 代理。
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "dist" / "securedm-win" / "vendor"))
os.environ.setdefault("SIMPLEX_LIBS_DIR", str(REPO / "dist" / "securedm-win" / "libs"))

import simplex_tools as st  # noqa: E402

# 连续重复消息：故意夹多条完全相同的正文，检验不丢
MSGS = [
    "重复消息", "重复消息", "重复消息",
    "唯一消息-1",
    "重复消息",
    "唯一消息-2", "唯一消息-2",
    "重复消息",
]
EXPECTED = MSGS[:]  # 共 8 条


def _setup(share: Path, name: str, socks: str) -> bool:
    r = st.call_tool("simplex_setup", {
        "display_name": name, "db_prefix": str(share / (name + "_db")),
        "socks_proxy": socks,
    })
    print(f"[{name}] setup ->", r.get("ok"), str(r.get("error") or "")[:120], flush=True)
    return bool(r.get("ok"))


def run_alice(share: Path, socks: str) -> int:
    if not _setup(share, "alice-dup", socks):
        return 1
    r = st.call_tool("simplex_create_invitation", {})
    if not r["ok"]:
        print("[alice] create_invitation FAILED", r); return 1
    (share / "invitation.txt").write_text(r["link"], encoding="utf-8")
    print("[alice] invitation written", flush=True)

    deadline = time.time() + 150
    contact = None
    while time.time() < deadline:
        lc = st.call_tool("simplex_list_contacts", {})
        act = [c for c in (lc.get("output") or []) if c.get("active")]
        if act:
            contact = act[0]
            break
        time.sleep(2)
    if not contact:
        print("[alice] TIMEOUT waiting for bob"); return 1
    cid = str(contact["contact_id"])
    print("[alice] bob connected:", cid, flush=True)
    time.sleep(5)  # 等连接握手稳定（刚 active 时首条 send 可能报错）
    sent, errors = [], []
    for i, text in enumerate(MSGS):
        ok = False
        last_err = ""
        for attempt in range(3):
            rr = st.call_tool("simplex_send_message", {"contact": cid, "text": text})
            if rr.get("ok"):
                ok = True
                break
            last_err = str(rr.get("diagnosable") or rr.get("error") or "")[:200]
            print(f"[alice] send#{i} attempt{attempt} FAILED: {last_err}", flush=True)
            time.sleep(2)
        sent.append(ok)
        if not ok:
            errors.append({"i": i, "text": text, "err": last_err})
        print(f"[alice] send#{i} text={text!r} ok={ok}", flush=True)
        time.sleep(0.3)
    print("[alice] sent results:", sent, flush=True)
    (share / "alice_sent.json").write_text(
        json.dumps({"sent": sent, "errors": errors}, ensure_ascii=False), encoding="utf-8")
    time.sleep(25)  # 等 bob 收完
    return 0 if all(sent) else 1


def run_bob(share: Path, socks: str) -> int:
    if not _setup(share, "bob-dup", socks):
        return 1
    link_file = share / "invitation.txt"
    deadline = time.time() + 90
    while not link_file.exists() and time.time() < deadline:
        time.sleep(1)
    if not link_file.exists():
        print("[bob] TIMEOUT waiting invitation"); return 1
    link = link_file.read_text(encoding="utf-8").strip()
    r = st.call_tool("simplex_accept_invitation", {"link": link, "timeout": 120})
    print("[bob] accept ->", r.get("ok"), str(r.get("error") or "")[:120], flush=True)
    if not r["ok"]:
        return 1
    print("[bob] connected:", r.get("output"), flush=True)

    got: list[str] = []
    deadline = time.time() + 90
    while time.time() < deadline:
        rr = st.call_tool("simplex_read_messages", {"pop": True, "limit": 100})
        for it in (rr.get("output") or []):
            got.append(str(it.get("text", "")))
        if len(got) >= len(EXPECTED):
            break
        time.sleep(1.5)

    print(f"[bob] received {len(got)} messages: {got}", flush=True)
    (share / "bob_received.json").write_text(
        json.dumps({"count": len(got), "texts": got}, ensure_ascii=False), encoding="utf-8")
    ok = Counter(got) == Counter(EXPECTED)
    print(f"[bob] EXPECTED {len(EXPECTED)} got {len(got)} exact_multiset_match={ok}", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    role = sys.argv[1]
    share = Path(sys.argv[2])
    socks = sys.argv[3] if len(sys.argv) > 3 else ""
    share.mkdir(parents=True, exist_ok=True)
    sys.exit(run_alice(share, socks) if role == "alice" else run_bob(share, socks))
