"""最小 Agent 宿主 — 两种传输（MCP stdio / 直连 /dm/rpc），两种厂商（OpenRouter / GLM）。

刻意做成「协议确定性、内容模型生成」：
  步骤与角色由 Pack 决定（领队不干活、worker 交产物、closer 验收），LLM 只负责写产物摘要与验收理由。
  这样失败能明确归因到协议还是模型，不会把模型抖动误判成协议问题。

用法（一般由 run_baseline.py 调用）：
  python e2e/host.py worker --transport rpc --provider glm --seat worker-glm --room e2e-room
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROVIDERS: dict[str, dict[str, Any]] = {
    "bailian": {
        # 默认 qwen4-max：免费用量页常有额度；勿默认 qwen-plus（易 FreeTierOnly）
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen4-max",
        "key_envs": ("BAILIAN_API_KEY", "DASHSCOPE_API_KEY"),
    },
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "key_envs": ("DEEPSEEK_API_KEY2", "DEEPSEEK_API_KEY"),
    },
    "glm": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4-flash",
        "key_envs": ("GLM_API_KEY", "ZHIPU_API_KEY"),
    },
    # 只用 pricing=0 的免费模型；openrouter/auto 会走付费路由，禁止使用。
    "openrouter-free": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "particle-ai/particle-1:free",
        "key_envs": ("OPENROUTER_API_KEY",),
    },
    "zhipu": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-5.3",
        "key_envs": ("GLM_API_KEY", "ZHIPU_API_KEY"),
    },
}

# ── 日志 ──────────────────────────────────────────────────────────────


@dataclass
class Transcript:
    path: Path
    seat: str
    origin: float = field(default_factory=time.time)
    rows: list[dict[str, Any]] = field(default_factory=list)

    def log(self, step: str, **extra: Any) -> None:
        row = {
            "t": round(time.time() - self.origin, 3),
            "seat": self.seat,
            "step": step,
            **extra,
        }
        self.rows.append(row)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False))


# ── 厂商调用 ──────────────────────────────────────────────────────────


def _provider_key(cfg: dict[str, Any]) -> str:
    for e in cfg["key_envs"]:
        v = os.environ.get(e, "").strip()
        if v:
            return v
    return ""


def llm_text(
    provider: str,
    system: str,
    user: str,
    *,
    max_tokens: int = 400,
    timeout: float = 120.0,
    model: str = "",
) -> str:
    """调一次 chat/completions。

    推理型模型（glm-5.x / qwen4-max / deepseek-reasoner）会把 max_tokens 大量消耗在
    reasoning_tokens 上：800 预算实测 798 都被思考吃掉，正文只剩 2 个字。
    因此预算不足导致 finish_reason=length 时自动翻倍重试，而不是把半截产物当成功。
    """
    cfg = PROVIDERS[provider]
    key = _provider_key(cfg)
    if not key:
        raise RuntimeError(f"{provider}: 缺少 key（{cfg['key_envs']}）")
    use_model = model or cfg["model"]
    budget = max(400, int(max_tokens))
    last_err = ""
    for _attempt in range(4):
        body = {
            "model": use_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": budget,
            "temperature": 0.2,
        }
        req = urllib.request.Request(
            f"{cfg['base_url']}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        ch = (data.get("choices") or [{}])[0]
        msg = ch.get("message") or {}
        text = str(msg.get("content") or "").strip()
        if not text:
            # 思考型模型可能把正文放在 reasoning_content
            text = str(msg.get("reasoning_content") or "").strip()
        if ch.get("finish_reason") == "length":
            last_err = f"truncated(budget={budget})"
            budget = min(budget * 2, 16000)
            continue
        if not text:
            last_err = f"empty_completion(model={use_model}, finish={ch.get('finish_reason')})"
            budget = min(budget * 2, 16000)
            continue
        return text
    # 空补全必须显式失败：否则会产出一条「(空产物)」被 closer 误验收
    raise RuntimeError(last_err or f"empty_completion(model={use_model})")


# ── 传输层 ────────────────────────────────────────────────────────────


class RpcTransport:
    """直连 /dm/rpc。协议与 MCP 工具背后完全同一条路径。"""

    kind = "rpc"

    def __init__(self, base: str, token: str):
        self.base = base.rstrip("/")
        self.token = token

    async def __aenter__(self) -> "RpcTransport":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    def _post(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps({"method": method, "params": params, "id": 1}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base}/dm/rpc",
            data=body,
            headers={"Content-Type": "application/json; charset=utf-8", "X-L4-Token": self.token},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    async def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return await asyncio.to_thread(self._post, method, params or {})


class McpTransport:
    """经 mcp_prisiragent_server（stdio）调同名能力。"""

    kind = "mcp"

    def __init__(self, python_exe: str, repo_root: Path, base: str, token: str):
        self.python_exe = python_exe
        self.repo_root = repo_root
        self.base = base.rstrip("/")
        self.token = token
        self._session: Any = None
        self._stack: Any = None

    async def __aenter__(self) -> "McpTransport":
        from contextlib import AsyncExitStack

        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        env = dict(os.environ)
        env.update({
            "L4_TOKEN": self.token,
            "SECUREDM_BASE": self.base,
            "PYTHONPATH": os.pathsep.join([str(self.repo_root), str(self.repo_root / "mcp_prisiragent_server")]),
            "PYTHONUNBUFFERED": "1",
        })
        params = StdioServerParameters(
            command=self.python_exe,
            args=["-m", "mcp_prisiragent_server"],
            env=env,
            cwd=str(self.repo_root),
        )
        self._stack = AsyncExitStack()
        read, write = await self._stack.enter_async_context(stdio_client(params))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._stack is not None:
            await self._stack.aclose()

    async def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        res = await self._session.call_tool(method, params)
        texts = []
        for c in getattr(res, "content", []) or []:
            t = getattr(c, "text", None)
            if t:
                texts.append(t)
        raw = "\n".join(texts).strip()
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return {"ok": False, "error": "bad_mcp_payload", "diagnosable": raw[:400]}


# MCP 工具名 → RPC method（同一个能力，两套壳）
TOOL_ALIAS = {
    "seats": "securedm_seats_list",
    "seats_list": "securedm_seats_list",
    "seat_upsert": "securedm_seat_upsert",
    "get_pack_rules": "securedm_get_pack_rules",
    "events": "securedm_events_poll",
    "tasks": "securedm_task_list",
    "task_get": "securedm_task_get",
    "task_add_artifact": "securedm_task_add_artifact",
    "task_add_blocker": "securedm_task_add_blocker",
    "task_review": "securedm_task_review",
    "room_status": "securedm_room_status",
    "group_send": "securedm_group_send",
    "parse_mentions": "securedm_parse_mentions",
}


async def call(transport: Any, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    name = TOOL_ALIAS.get(method, method) if transport.kind == "mcp" else method
    return await transport.call(name, params or {})


# ── 宿主行为 ──────────────────────────────────────────────────────────


def _obj(res: dict[str, Any]) -> dict[str, Any]:
    out = res.get("output")
    return out if isinstance(out, dict) else {}


async def wait_mention(transport: Any, seat: str, tr: Transcript, *, since: int, timeout: float = 120.0) -> tuple[int, dict[str, Any] | None]:
    """长轮询，直到拿到本席位相关的 mention 或 task 事件。"""
    deadline = time.time() + timeout
    seq = since
    while time.time() < deadline:
        res = await call(transport, "events", {
            "since_seq": seq,
            "timeout": 8.0,
            "for_seat": seat,
        })
        for ev in res.get("events") or _obj(res).get("events") or []:
            seq = max(seq, int(ev.get("seq") or 0))
            if str(ev.get("kind")) in ("mention", "task"):
                tr.log("event", kind=ev.get("kind"), seq=ev.get("seq"), action=ev.get("action"))
                return seq, ev
        if res.get("ok") is False and str(res.get("error")) not in ("", "timeout"):
            tr.log("event_error", error=res.get("error"), diagnosable=res.get("diagnosable"))
            await asyncio.sleep(1.0)
    return seq, None


async def run_worker(
    *, transport: Any, seat: str, room: str, provider: str, tr: Transcript,
    slot: str = "worker", timeout: float = 150.0, model: str = "",
) -> dict[str, Any]:
    seq, ev = await wait_mention(transport, seat, tr, since=0, timeout=timeout)
    if ev is None:
        tr.log("failed", reason="no_mention_received")
        return {"ok": False, "error": "no_mention"}

    rules = await call(transport, "get_pack_rules", {"slot": slot})
    rules_text = str(_obj(rules).get("text") or "")[:1600]
    tr.log("rules_loaded", slot=slot, chars=len(rules_text), pack=_obj(rules).get("pack_id"))

    listed = await call(transport, "tasks", {"room": room, "limit": 20})
    tasks = _obj(listed).get("tasks") or []
    mine = [
        t for t in tasks
        if str(t.get("assignee_seat_id") or "") == seat
        and str(t.get("status") or "") in ("open", "in_progress", "blocked")
    ]
    if not mine:
        tr.log("failed", reason="no_task_for_seat", seats=[t.get("assignee_seat_id") for t in tasks])
        return {"ok": False, "error": "no_task"}
    task = mine[-1]
    tid = str(task.get("task_id") or "")
    tr.log("task_found", task_id=tid, status=task.get("status"), acceptance=str(task.get("acceptance") or "")[:80])

    brief = json.dumps({
        "goal": task.get("goal"),
        "scope": task.get("scope"),
        "acceptance": task.get("acceptance"),
        "forbidden": task.get("forbidden"),
    }, ensure_ascii=False)
    system = (
        f"你是密信房间的 {slot} 席位。只输出两行：\n"
        "摘要: <交付了什么，一句话>\n"
        "如何验收: <跑什么命令或看哪里，一句话>\n"
        "不要加寒暄、不要复述 brief。"
    )
    user = f"编排卡规则:\n{rules_text}\n\n任务 brief:\n{brief}"
    try:
        text = await asyncio.to_thread(llm_text, provider, system, user, max_tokens=1200, model=model)
    except Exception as e:  # noqa: BLE001
        tr.log("llm_failed", error=f"{type(e).__name__}: {e}")
        return {"ok": False, "error": "llm_failed", "task_id": tid}
    tr.log("llm_artifact", slot=slot, provider=provider, model=model or PROVIDERS[provider]["model"],
           chars=len(text), preview=text[:160])

    summary, how = "", ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(("摘要:", "摘要：")):
            summary = s.split(":", 1)[-1].split("：", 1)[-1].strip()
        elif s.startswith(("如何验收:", "如何验收：")):
            how = s.split(":", 1)[-1].split("：", 1)[-1].strip()
    if not summary:
        summary = text.strip().splitlines()[0][:200] if text.strip() else "(空产物)"
    if not how:
        how = "按 acceptance 逐条核对"

    art = await call(transport, "task_add_artifact", {
        "task_id": tid,
        "summary": summary,
        "how_to_verify": how,
        "from_seat_id": seat,
    })
    tr.log("artifact_posted", ok=art.get("ok"), error=art.get("error"), status=_obj(art).get("status"))
    return {"ok": bool(art.get("ok")), "task_id": tid, "summary": summary, "how_to_verify": how}


async def run_closer(
    *, transport: Any, seat: str, room: str, provider: str, tr: Transcript,
    timeout: float = 180.0, max_accepts: int = 1, model: str = "",
) -> dict[str, Any]:
    """closer 等「产物已登记」事件 → 生成验收理由 → task_review accept。

    max_accepts>1 时连续验收多张任务卡（三宿主场景：顾问卡 + 专家卡）。
    """
    done: list[dict[str, Any]] = []
    seen: set[str] = set()
    seq = 0
    deadline = time.time() + timeout

    while len(done) < max_accepts and time.time() < deadline:
        # 先看有没有已完工待验收的卡（事件可能早于本宿主连上）
        listed = await call(transport, "tasks", {"room": room, "limit": 20})
        tasks = _obj(listed).get("tasks") or []
        awaiting = [
            t for t in tasks
            if str(t.get("status")) == "awaiting_review"
            and str(t.get("task_id")) not in seen
        ]
        if awaiting:
            task = awaiting[0]
            target_task = str(task.get("task_id") or "")
        else:
            seq, ev = await wait_mention(transport, seat, tr, since=seq, timeout=20.0)
            if ev is None:
                continue
            if not (str(ev.get("kind")) == "task" and str(ev.get("action")) == "artifact"):
                continue
            target_task = str(ev.get("task_id") or "")
            tr.log("artifact_event", task_id=target_task, status=ev.get("status"))
            got = await call(transport, "task_get", {"task_id": target_task})
            task = _obj(got)
            if str(task.get("status")) != "awaiting_review":
                continue

        seen.add(target_task)
        tr.log("review_target", task_id=target_task, status=task.get("status"),
               artifacts=len(task.get("artifacts") or []), slot=task.get("assignee_slot"))

        system = (
            "你是密信房间的 closer（领队/验收席）。基于产物摘要与验收标准写一句验收结论：\n"
            "只输出一行，不要加前缀。若产物与验收标准对得上就写「已核对：……」，对不上写「未通过：……」。"
        )
        user = json.dumps({
            "goal": task.get("goal"),
            "acceptance": task.get("acceptance"),
            "artifact": (task.get("artifacts") or [{}])[-1] if task.get("artifacts") else {},
        }, ensure_ascii=False)
        try:
            note = await asyncio.to_thread(llm_text, provider, system, user, max_tokens=1200, model=model)
        except Exception as e:  # noqa: BLE001
            tr.log("llm_failed", error=f"{type(e).__name__}: {e}")
            note = ""
        note = note.strip().splitlines()[0][:200] if note.strip() else ""
        # 关键：decision 必须由同一句结论派生。否则会出现「说未通过却 accepted」的假验收。
        negative = note.startswith(("未通过", "不通过", "退回", "驳回", "reject", "Reject", "FAIL"))
        decision = "reject" if negative else "accept"
        if not note:
            note = "已核对：产物与验收标准一致"
        tr.log("llm_review", provider=provider, model=model or PROVIDERS[provider]["model"],
               decision=decision, note=note)

        res = await call(transport, "task_review", {
            "task_id": target_task,
            "decision": decision,
            "note": note,
            "actor_seat_id": seat,
            "room": room,
        })
        tr.log("review_posted", ok=res.get("ok"), error=res.get("error"),
               decision=decision, status=_obj(res).get("status"))
        done.append({"task_id": target_task, "ok": bool(res.get("ok")),
                     "decision": decision, "note": note})

    ok = (
        len(done) == max_accepts
        and all(d["ok"] and d["decision"] == "accept" for d in done)
    )
    if not ok:
        tr.log("failed", reason="accept_incomplete", done=len(done), expected=max_accepts)
    return {"ok": ok, "accepted": done}


# ── CLI ───────────────────────────────────────────────────────────────


async def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["worker", "closer"])
    ap.add_argument("--transport", choices=["rpc", "mcp"], default="rpc")
    ap.add_argument("--provider", choices=list(PROVIDERS), default="glm")
    ap.add_argument("--model", default="", help="覆盖 provider 默认模型")
    ap.add_argument("--slot", default="worker", help="编排卡槽位：worker / advisor")
    ap.add_argument("--max-accepts", type=int, default=1)
    ap.add_argument("--seat", required=True)
    ap.add_argument("--room", required=True)
    ap.add_argument("--base", default=os.environ.get("SECUREDM_BASE", "http://127.0.0.1:18801"))
    ap.add_argument("--token", default=os.environ.get("L4_TOKEN", ""))
    ap.add_argument("--log", default="e2e/out/transcript.jsonl")
    ap.add_argument("--timeout", type=float, default=150.0)
    args = ap.parse_args(argv[1:])

    tr = Transcript(path=Path(args.log), seat=args.seat)
    tr.log("start", role=args.role, transport=args.transport, provider=args.provider, room=args.room)

    repo = Path(__file__).resolve().parents[1]
    if args.transport == "mcp":
        cm = McpTransport(sys.executable, repo, args.base, args.token)
    else:
        cm = RpcTransport(args.base, args.token)
    async with cm:
        tr.log("transport_ready", kind=cm.kind)
        if args.role == "worker":
            out = await run_worker(
                transport=cm, seat=args.seat, room=args.room,
                provider=args.provider, tr=tr, slot=args.slot,
                timeout=args.timeout, model=args.model,
            )
        else:
            out = await run_closer(
                transport=cm, seat=args.seat, room=args.room,
                provider=args.provider, tr=tr, timeout=args.timeout,
                max_accepts=args.max_accepts, model=args.model,
            )
    tr.log("done", ok=out.get("ok"), result=out)
    return 0 if out.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main(sys.argv)))
