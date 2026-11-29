"""本地多模型端点任务协作运行时（单机、先于多人跨机交互）。

把 Seat 绑到本机模型端点别名（keyring 别名 / stub:*），用 in-process 收件箱
模拟 events+for_seat 唤醒，跑完「派活 → 产物 → closer 验收」。

设计对齐 T3 可借鉴点（本地阶段）：
- 显式目标：每个席位声明 model/endpoint，不假装模型可移植
- 委托 ≠ 顶层线程：派活开的是房间任务线程，不是新聊天
- 唤醒驱动：mention/task 进席位收件箱，由 handler 消费（默认不忙等轮询）

用法见 e2e/securedm_local_multi_endpoint.py。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import securedm_collab_bus as cb

HandlerFn = Callable[["DispatchContext"], dict[str, Any]]


@dataclass
class DispatchContext:
    room: str
    seat_id: str
    slot: str
    model: str
    label: str
    text: str
    mention: dict[str, Any]
    task: dict[str, Any]
    workdir: Path
    # 席位级托管（不存明文 key；api_key_env 为环境变量名）
    api_base: str = ""
    api_key_env: str = ""


@dataclass
class LocalCollabRuntime:
    """单机多端点协作：登记席位 → 派活 → 端点 handler → 验收。

    event_log：可选 JSONL 事件文件，供同机跨进程 peer 共享唤醒（P3b.0）。
    """

    room: str
    workdir: Path = field(default_factory=lambda: Path("."))
    closer_seat_id: str = ""
    event_log: Path | None = None
    _handlers: dict[str, HandlerFn] = field(default_factory=dict)
    _inbox: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    _seq: int = 0
    log: list[str] = field(default_factory=list)

    def _note(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self.log.append(line)

    def bind_endpoint(
        self,
        seat_id: str,
        *,
        slot: str,
        model: str,
        display_name: str = "",
        aliases: list[str] | None = None,
        vendor: str = "",
        handler: Optional[HandlerFn] = None,
        is_closer: bool = False,
        api_base: str = "",
        api_key_env: str = "",
    ) -> dict[str, Any]:
        """登记席位并绑定本机模型端点；可选注册 mention handler。

        api_base / api_key_env：席位级 OpenAI 兼容托管（多平台同房；不写明文 key）。
        """
        label = model if model.startswith("stub:") else (display_name or model)
        ep: dict[str, Any] = {"model": model, "label": label}
        if api_base:
            ep["api_base"] = api_base.rstrip("/")
        if api_key_env:
            ep["api_key_env"] = api_key_env
        r = cb.upsert_seat(
            seat_id,
            display_name=display_name or seat_id,
            slot=slot,
            kind="agent",
            vendor=vendor or (model.split(":", 1)[0] if ":" in model else model),
            aliases=aliases,
            endpoint=ep,
        )
        if not r.get("ok"):
            return r
        if handler is not None:
            self._handlers[seat_id] = handler
        if is_closer or slot == "lead":
            self.closer_seat_id = seat_id
            cb.save_mention_policy(
                room=self.room,
                closer_seat_id=seat_id,
                lead_only_agent_dispatch=True,
                allow_agent_mention_agent=True,
            )
        self._note(f"bind {seat_id} slot={slot} model={model}")
        return r

    def _push(self, seat_id: str, kind: str, **payload: Any) -> int:
        self._seq += 1
        ev = {"seq": self._seq, "ts": time.time(), "kind": kind, "seat_id": seat_id, **payload}
        self._inbox.setdefault(seat_id, []).append(ev)
        if self.event_log is not None:
            self.event_log.parent.mkdir(parents=True, exist_ok=True)
            with self.event_log.open("a", encoding="utf-8") as f:
                f.write(__import__("json").dumps(ev, ensure_ascii=False) + "\n")
        return self._seq

    def drain(self, seat_id: str) -> list[dict[str, Any]]:
        items = self._inbox.get(seat_id) or []
        self._inbox[seat_id] = []
        return items

    def poll_event_log(self, seat_id: str, *, since_seq: int = 0) -> list[dict[str, Any]]:
        """读共享 JSONL 中发给该席位的新事件（跨进程 peer 用）。"""
        if self.event_log is None or not self.event_log.is_file():
            return []
        out: list[dict[str, Any]] = []
        import json

        for line in self.event_log.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if int(ev.get("seq") or 0) <= since_seq:
                continue
            if str(ev.get("seat_id") or "") != seat_id and seat_id not in (ev.get("for_seats") or []):
                continue
            out.append(ev)
        return out

    def _invoke_mention(
        self,
        *,
        sid: str,
        seat: dict[str, Any],
        m: dict[str, Any],
        text: str,
        task: dict[str, Any],
        sender_seat_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """跑席位 handler 并记产物；返回 (result_row, updated_task)。"""
        ep = seat.get("endpoint") if isinstance(seat.get("endpoint"), dict) else {}
        model = str(ep.get("model") or "")
        label = str(ep.get("label") or model or sid)
        api_base = str(ep.get("api_base") or "")
        api_key_env = str(ep.get("api_key_env") or "")
        handler = self._handlers.get(sid)
        if handler is None:
            return {"seat_id": sid, "handled": False, "reason": "no_handler"}, task
        ctx = DispatchContext(
            room=self.room,
            seat_id=sid,
            slot=str(seat.get("slot") or m.get("slot") or ""),
            model=model,
            label=label,
            text=text,
            mention=m,
            task=dict(task),
            workdir=self.workdir,
            api_base=api_base,
            api_key_env=api_key_env,
        )
        try:
            out = handler(ctx) or {}
        except Exception as e:  # noqa: BLE001
            return {"seat_id": sid, "handled": False, "error": f"{type(e).__name__}: {e}"}, task
        summary = str(out.get("summary") or "").strip()
        how = str(out.get("how_to_verify") or out.get("how") or "").strip()
        art_path = str(out.get("path") or "")
        if not summary:
            return {
                "seat_id": sid, "handled": True, "model": model,
                "artifact_ok": False, "reason": "empty_summary",
            }, task
        art = cb.add_task_artifact(
            str(task.get("task_id") or ""),
            summary=summary,
            how_to_verify=how,
            from_seat_id=sid,
            path=art_path,
        )
        if art.get("ok"):
            task = art["output"]
            self._push(sender_seat_id, "task", action="artifact", task_id=task.get("task_id"))
            self._note(f"artifact from {sid}: {summary[:80]}")
        return {
            "seat_id": sid,
            "handled": True,
            "model": model,
            "artifact_ok": bool(art.get("ok")),
            "live_ok": bool(out.get("live_ok", True)),
            "rc": out.get("rc"),
            "task_status": task.get("status"),
            "summary": summary[:200],
        }, task

    def handle_file_mentions(
        self,
        seat_id: str,
        *,
        since_seq: int = 0,
        sender_seat_id: str = "",
    ) -> dict[str, Any]:
        """跨进程 worker：消费 event_log 里发给本席的 mention。"""
        events = self.poll_event_log(seat_id, since_seq=since_seq)
        seats = {(s.get("seat_id")): s for s in (cb.list_seats().get("output") or {}).get("seats") or []}
        seat = seats.get(seat_id) or {}
        results: list[dict[str, Any]] = []
        max_seq = since_seq
        task: dict[str, Any] = {}
        for ev in events:
            max_seq = max(max_seq, int(ev.get("seq") or 0))
            if ev.get("kind") != "mention":
                continue
            mentions = ev.get("mentions") or []
            m = mentions[0] if mentions else {"seat_id": seat_id}
            tid = str(ev.get("task_id") or "")
            if tid:
                got = cb.get_task(tid)
                task = (got.get("output") or {}) if got.get("ok") else {}
            row, task = self._invoke_mention(
                sid=seat_id,
                seat=seat,
                m=m,
                text=str(ev.get("text") or ""),
                task=task or {"task_id": tid, "goal": ""},
                sender_seat_id=sender_seat_id or str(ev.get("from_seat_id") or "lead-local"),
            )
            results.append(row)
        return {"ok": True, "since_seq": since_seq, "max_seq": max_seq, "results": results, "task": task}

    def dispatch(
        self,
        text: str,
        *,
        sender_seat_id: str,
        sender_name: str = "",
        invoke_handlers: bool = True,
    ) -> dict[str, Any]:
        """lead/closer @ 派活：开任务线程，唤醒目标端点 handler，收集产物。

        invoke_handlers=False：只写任务卡 + 事件（跨进程 lead peer；worker 自行 poll）。
        """
        parsed = cb.parse_mentions(text, room=self.room)
        mentions = (parsed.get("output") or {}).get("resolved") or []
        if not mentions:
            return cb._err("no_mentions", "正文无已登记 @")  # type: ignore[attr-defined]

        seats = {(s.get("seat_id")): s for s in (cb.list_seats().get("output") or {}).get("seats") or []}
        sender = dict(seats.get(sender_seat_id) or {})
        sender["seat_id"] = sender_seat_id
        allowed = cb.check_mention_allowed(sender, mentions, room=self.room)
        if not allowed.get("ok"):
            return allowed

        task_r = cb.open_task_from_mention(
            room=self.room,
            text=text,
            mentions=mentions,
            sender_seat_id=sender_seat_id,
            sender_name=sender_name or str(sender.get("display_name") or sender_seat_id),
        )
        if not task_r.get("ok"):
            return task_r
        task = task_r["output"]
        self._note(f"task opened {task.get('task_id')} status={task.get('status')}")

        results: list[dict[str, Any]] = []
        for m in mentions:
            sid = str(m.get("seat_id") or "")
            if not sid or sid == sender_seat_id:
                continue
            seat = seats.get(sid) or {}
            ep = seat.get("endpoint") if isinstance(seat.get("endpoint"), dict) else {}
            model = str(ep.get("model") or "")
            seq = self._push(
                sid, "mention",
                room=self.room, text=text, mentions=[m],
                for_seats=[sid], task_id=task.get("task_id"),
                from_seat_id=sender_seat_id,
            )
            self._note(f"wake {sid} seq={seq} model={model or '—'}")
            if not invoke_handlers:
                results.append({"seat_id": sid, "handled": False, "queued": True, "seq": seq, "model": model})
                continue
            row, task = self._invoke_mention(
                sid=sid, seat=seat, m=m, text=text, task=task, sender_seat_id=sender_seat_id,
            )
            results.append(row)

        return cb._ok({  # type: ignore[attr-defined]
            "task": task,
            "results": results,
            "room_status": (cb.room_collab_status(self.room).get("output") or {}),
        })

    def accept(self, task_id: str, *, actor_seat_id: str = "", note: str = "") -> dict[str, Any]:
        actor = actor_seat_id or self.closer_seat_id
        res = cb.review_task(task_id, "accept", actor_seat_id=actor, note=note)
        if res.get("ok"):
            self._note(f"accepted {task_id} by {actor}")
        return res


def stub_worker_handler(ctx: DispatchContext) -> dict[str, Any]:
    """确定性 stub 端点：不调 LLM，按 brief 交产物（本地联调用）。"""
    goal = str(ctx.task.get("goal") or "")[:120]
    acc = str(ctx.task.get("acceptance") or "")[:120]
    out_file = ctx.workdir / f"out_{ctx.seat_id}.md"
    body = (
        f"# 交付 · {ctx.label}\n\n"
        f"- seat: `{ctx.seat_id}`\n"
        f"- model: `{ctx.model}`\n"
        f"- goal: {goal}\n"
        f"- acceptance: {acc}\n\n"
        f"stub 端点已按验收标准生成占位实现说明。\n"
    )
    ctx.workdir.mkdir(parents=True, exist_ok=True)
    out_file.write_text(body, encoding="utf-8")
    return {
        "summary": f"[{ctx.model}] 完成：{goal or '（无目标）'}",
        "how_to_verify": f"打开 {out_file.name} 核对 goal/acceptance",
        "path": str(out_file),
    }


def _openai_compat_complete(
    model: str,
    prompt: str,
    *,
    max_tokens: int = 1200,
    api_base: str = "",
    api_key: str = "",
) -> tuple[bool, str]:
    """直连 OpenAI 兼容 /chat/completions（免费托管冒烟，不经 run_agent 全工具环）。

    席位可传 api_base/api_key；否则回落 OPENAI_API_*。
    尊重 HTTPS_PROXY/HTTP_PROXY（OpenRouter/AIHubMix 在本机常须本地代理）。
    """
    import json
    import os
    import urllib.error
    import urllib.request

    key = (api_key or os.environ.get("OPENAI_API_KEY") or "").strip()
    base = (
        api_base
        or os.environ.get("OPENAI_API_BASE")
        or os.environ.get("OPENAI_BASE_URL")
        or ""
    ).rstrip("/")
    if not key or not base:
        return False, "missing OPENAI_API_KEY/OPENAI_API_BASE（或席位 api_base/api_key_env）"
    # litellm 串：openai/openrouter/free → openrouter/free；openai/particle-1-free → particle-1-free
    upstream_model = model
    if upstream_model.startswith("openai/"):
        upstream_model = upstream_model[len("openai/"):]
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json; charset=utf-8",
    }
    # OpenRouter 建议带头，避免部分免费路由拒识
    if "openrouter.ai" in base:
        headers.setdefault("HTTP-Referer", "https://localhost/securedm")
        headers.setdefault("X-Title", "SecureDM-local-collab")
    # Kimi/Moonshot 新模型常强制 temperature=1；其它兼容端点 1 也可用
    temp = 1.0 if (
        "moonshot" in base
        or "kimi" in upstream_model.lower()
        or "moonshot" in upstream_model.lower()
    ) else 0.2
    body = json.dumps({
        "model": upstream_model,
        "messages": [
            {"role": "system", "content": "你是协作席位工人。只输出 Markdown 正文，不要工具调用。"},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
        "temperature": temp,
    }, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        base + "/chat/completions",
        data=body,
        headers=headers,
        method="POST",
    )
    proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or ""
    ).strip()
    if proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=90) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        msg = ((data.get("choices") or [{}])[0].get("message") or {})
        txt = (msg.get("content") or "").strip()
        # openrouter/free 常路由到 reasoning 模型：content=null，正文在 reasoning
        if not txt:
            txt = (msg.get("reasoning") or "").strip()
        if not txt:
            details = msg.get("reasoning_details") or []
            if isinstance(details, list):
                parts = [
                    str(d.get("text") or "").strip()
                    for d in details
                    if isinstance(d, dict) and d.get("text")
                ]
                txt = "\n".join(parts).strip()
        if not txt:
            return False, "empty completion"
        return True, txt
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace") if e.fp else str(e)
        return False, f"http_{e.code}: {raw[:300]}"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def make_live_handler(max_turns: int = 8, *, lite: bool = True) -> HandlerFn:
    """用席位绑定的 model 做 live 交付。

    默认 lite=True：直连 OpenAI 兼容托管（适合免费 glm-4-flash 冒烟）。
    lite=False：走 prisiragent run_agent 全工具环（较慢）。
    """

    def _live(ctx: DispatchContext) -> dict[str, Any]:
        model = ctx.model
        if not model or model.startswith("stub:"):
            return stub_worker_handler(ctx)
        out_name = f"out_{ctx.seat_id}.md"
        out_path = ctx.workdir / out_name
        prompt = (
            f"席位 {ctx.seat_id}（{ctx.slot}）模型 {model}\n"
            f"目标：{ctx.task.get('goal')}\n"
            f"范围：{ctx.task.get('scope')}\n"
            f"验收：{ctx.task.get('acceptance')}\n"
            f"禁止：{ctx.task.get('forbidden')}\n"
            f"派活原文：\n{ctx.text}\n\n"
            f"请直接写一份简短中文 Markdown 交付说明（含目标与如何验收），不要提工具。"
        )
        ctx.workdir.mkdir(parents=True, exist_ok=True)

        if lite:
            import os

            key = ""
            if ctx.api_key_env:
                key = (os.environ.get(ctx.api_key_env) or "").strip()
            ok, text = _openai_compat_complete(
                model, prompt, api_base=ctx.api_base, api_key=key,
            )
            out_path.write_text(
                text if ok else f"# live error · {ctx.seat_id}\n\nmodel: `{model}`\n\n{text}\n",
                encoding="utf-8",
            )
            return {
                "summary": f"[{model}] {(text[:400] if ok else 'llm_error: ' + text[:300])}",
                "how_to_verify": ctx.task.get("acceptance") or f"检查 {out_name}",
                "path": str(out_path),
                "live_ok": ok,
                "rc": 0 if ok else 2,
            }

        try:
            import prisiragent_cli as cli  # noqa: PLC0415
        except Exception as e:  # noqa: BLE001
            return {
                "summary": f"live 不可用({type(e).__name__})，回退 stub：{ctx.task.get('goal')}",
                "how_to_verify": "检查 prisiragent_cli / keys.db",
                "live_ok": False,
                "rc": 2,
            }
        agent_prompt = prompt + f"\n只写文件 {out_name}，完成后输出 DONE。"
        res = cli.run_agent(agent_prompt, model, str(ctx.workdir), max_turns)
        raw = str(res.get("out") or res.get("out_tail") or res.get("final") or "")
        rc = int(res.get("rc") or 0)
        live_ok = rc == 0 and "[llm error]" not in raw
        summary = (raw[:400] if raw else f"run_agent rc={rc}")
        if not out_path.is_file():
            out_path.write_text(
                f"# live {'ok' if live_ok else 'error'} · {ctx.seat_id}\n\n"
                f"model: `{model}`\nrc: {rc}\n\n{summary}\n",
                encoding="utf-8",
            )
        return {
            "summary": f"[{model}] {summary}",
            "how_to_verify": ctx.task.get("acceptance") or f"检查 {out_name}",
            "path": str(out_path),
            "live_ok": live_ok,
            "rc": rc,
        }

    return _live
