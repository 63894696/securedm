"""领队工具环 + 拍板闸门（两次交互）。

人对 @领队 说需求 → 领队多步编排（说群话 / @专家 / 请求拍板）→ 人拍板或改意见 → 领队继续。
手动 @ 专家路径仍保留；本环只在领队席被唤醒时启用。
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable

import securedm_collab_bus as cb

_ACTION_RE = re.compile(r"\{[\s\S]*\}")

_LEAD_SYSTEM = """你是密信房间的领队（closer）。人对你说需求与拍板；你对下拆解、派活、用人话汇报。
主路径仍灵活：小活自己说清楚即可；大方案才 @参谋 独立出一份（只给人原话+必要背景，不给自己草稿），合成后必须请求人拍板。
成块后端才 @专家，并写清验收标准。

你每轮只能输出一个 JSON 对象（不要用 markdown 代码围栏，不要额外解释），action 之一：
{"action":"say","text":"在群里说的话"}
{"action":"dispatch","alias":"参谋或专家或审查","text":"完整派活正文，必须含 @别名 与 验收: …"}
{"action":"request_gate","summary":"给人看的方案/取舍摘要","question":"请拍板：同意或说明要改什么"}
{"action":"suggest_coding","text":"对人说：方案已定，请到活跃任务点「开编码」把 brief 交给编码壳"}
{"action":"done","text":"收工时对人说的话"}

纪律：
- 大方案：先 say 自己的要点，再 dispatch @参谋（独立），收到参谋结果或超时后合成，再 request_gate。
- 人未拍板前不要 @专家 开工。拍板通过后才能 dispatch 专家、suggest_coding，或宣布自己在密信侧收口。
- 真改仓库 / 跑 harness / 开 PR：用 suggest_coding（人点「开编码」进 T3）；密信席位没有完整 coding harness。
- 小需求直接 say + done，不必派活、不必拍板。
- 一次只做一个 action。
"""


def _parse_action(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if not text:
        return None
    # 剥代码围栏
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text).strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and obj.get("action"):
            return obj
    except Exception:  # noqa: BLE001
        pass
    m = _ACTION_RE.search(text)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        if isinstance(obj, dict) and obj.get("action"):
            return obj
    except Exception:  # noqa: BLE001
        return None
    return None


def _alias_to_handle(alias: str) -> str:
    a = str(alias or "").strip().lstrip("@")
    return a or "参谋"


def _ensure_at(text: str, alias: str) -> str:
    t = str(text or "").strip()
    handle = _alias_to_handle(alias)
    if f"@{handle}" not in t and "@" not in t[:20]:
        t = f"@{handle} {t}"
    if "验收" not in t and "acceptance" not in t.lower():
        t = t.rstrip() + "\n验收: 对照派活目标可核对即可"
    return t


def _wait_expert_artifact(task_id: str, *, before_n: int, timeout_sec: float = 55.0) -> dict[str, Any] | None:
    """轮询任务产物条数增加（专家回帖后 hub 会记产物）。"""
    tid = str(task_id or "").strip()
    if not tid:
        return None
    deadline = time.time() + max(8.0, float(timeout_sec or 55))
    while time.time() < deadline:
        time.sleep(2.0)
        got = cb.get_task(tid)
        if not got.get("ok"):
            continue
        row = got.get("output") or {}
        arts = row.get("artifacts") if isinstance(row.get("artifacts"), list) else []
        if len(arts) > before_n:
            return arts[-1] if isinstance(arts[-1], dict) else {"summary": str(arts[-1])}
    return None


def run_lead_orchestrator(
    *,
    room: str,
    seat_id: str,
    display_name: str,
    model: str,
    api_base: str,
    api_key: str,
    trigger_text: str,
    task_id: str = "",
    human_decision: str = "",
    human_note: str = "",
    group_post: Callable[[str, str], dict[str, Any]],
    emit_dispatch: Callable[[str], dict[str, Any]],
    transcript: str = "",
    max_steps: int = 8,
    complete_fn: Callable[..., tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """跑领队多步环。group_post(room_display_name, text)；emit_dispatch(full_text)。"""
    from securedm_local_collab import _openai_compat_complete  # noqa: PLC0415

    complete = complete_fn or _openai_compat_complete
    room = str(room or "").strip()
    seat_id = str(seat_id or "").strip()
    display = str(display_name or seat_id or "领队")
    tid = str(task_id or "").strip()
    steps: list[dict[str, Any]] = []

    if not tid:
        opened = cb.open_lead_orchestration_task(
            room=room,
            text=trigger_text,
            lead_seat_id=seat_id,
            sender_name="human",
        )
        if opened.get("ok") and isinstance(opened.get("output"), dict):
            tid = str(opened["output"].get("task_id") or "")

    task_snap = (cb.get_task(tid).get("output") or {}) if tid else {}
    gate = task_snap.get("human_gate") if isinstance(task_snap.get("human_gate"), dict) else {}

    user_parts = [
        f"房间任务 id={tid or '（尚未开卡）'} goal={task_snap.get('goal') or ''}",
        f"验收标准={task_snap.get('acceptance') or '（未写）'}",
    ]
    if transcript:
        user_parts.append(f"群近期对话：\n{transcript}")
    if human_decision:
        user_parts.append(
            f"人已拍板结果：decision={human_decision}\n意见：{human_note or '（无补充）'}\n"
            f"此前请求拍板摘要：{(gate or {}).get('summary') or ''}\n"
            "请按人的决定继续（同意则进入执行/派专家；要修改则按意见改方案，必要时再次 request_gate）。"
        )
    else:
        user_parts.append(f"当前触发（人对你说的需求）：\n{trigger_text[:2000]}")
        user_parts.append("请开始编排。记住：大方案合成后必须 request_gate，等人拍板后再派专家。")

    messages: list[dict[str, str]] = [
        {"role": "system", "content": _LEAD_SYSTEM},
        {"role": "user", "content": "\n\n".join(user_parts)},
    ]

    stopped_for_gate = False
    final_text = ""

    for i in range(max(1, int(max_steps or 8))):
        # 多轮：把对话压成单 prompt（兼容现有 complete）
        prompt_bits = [messages[0]["content"], ""]
        for m in messages[1:]:
            role = m.get("role") or "user"
            prompt_bits.append(f"[{role}]\n{m.get('content') or ''}\n")
        prompt_bits.append("[assistant]\n请只输出一个 JSON action。")
        prompt = "\n".join(prompt_bits)
        ok, raw = complete(
            model, prompt, max_tokens=1400, api_base=api_base, api_key=api_key,
        )
        if not ok:
            err = f"[{display}] 领队编排调用失败：{(raw or '')[:240]}"
            try:
                group_post(display, err)
            except Exception:  # noqa: BLE001
                pass
            return {"ok": False, "error": raw, "steps": steps, "task_id": tid}

        action = _parse_action(raw)
        if not action:
            # 模型没按 JSON：当群聊说出来并结束，避免死循环
            say = (raw or "").strip()[:2000] or f"[{display}] 已收到需求。"
            group_post(display, say)
            steps.append({"action": "say_fallback", "text": say})
            final_text = say
            break

        act = str(action.get("action") or "").strip().lower()
        steps.append({"action": act, "raw": action})

        if act == "say":
            text = str(action.get("text") or "").strip() or "…"
            group_post(display, text[:3500])
            messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
            messages.append({"role": "user", "content": "已发到群。若还需派活或请求拍板，继续输出下一个 JSON；否则 done。"})
            final_text = text
            continue

        if act == "dispatch":
            alias = str(action.get("alias") or action.get("target") or "参谋")
            text = _ensure_at(str(action.get("text") or ""), alias)
            # 先发群，再 emit（与人手动 @ 同路径）
            group_post(display, text[:3500])
            before_n = 0
            if tid:
                row = (cb.get_task(tid).get("output") or {})
                arts = row.get("artifacts") if isinstance(row.get("artifacts"), list) else []
                before_n = len(arts)
            emit_r = emit_dispatch(text)
            expert_task = ""
            if isinstance(emit_r, dict):
                tout = (emit_r.get("output") or {}).get("task") or emit_r.get("task") or {}
                if isinstance(tout, dict):
                    expert_task = str(tout.get("task_id") or "")
            wait_tid = expert_task or tid
            art = _wait_expert_artifact(wait_tid, before_n=before_n, timeout_sec=55.0) if wait_tid else None
            messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
            if art:
                messages.append({
                    "role": "user",
                    "content": (
                        f"专家已交回产物：{json.dumps(art, ensure_ascii=False)[:1200]}\n"
                        "请合成方案；大方案下一步应 request_gate。"
                    ),
                })
            else:
                messages.append({
                    "role": "user",
                    "content": "专家未在时限内交产物。请用你自己的方案继续；大方案仍应 request_gate，并注明参谋未及时回复。",
                })
            continue

        if act == "request_gate":
            summary = str(action.get("summary") or "").strip()
            question = str(action.get("question") or "请拍板：同意，或说明要改什么").strip()
            if not tid:
                opened = cb.open_lead_orchestration_task(
                    room=room, text=trigger_text or summary, lead_seat_id=seat_id,
                )
                if opened.get("ok"):
                    tid = str((opened.get("output") or {}).get("task_id") or "")
            if tid:
                cb.request_human_gate(
                    tid, summary=summary or "请拍板", question=question, actor_seat_id=seat_id,
                )
            post = (
                f"【请拍板】\n{summary[:1800]}\n\n"
                f"{question}\n"
                f"（可在活跃任务点「拍板 / 需修改」，或直接回复同意/修改意见）"
            )
            group_post(display, post)
            stopped_for_gate = True
            final_text = post
            break

        if act == "suggest_coding":
            # Slice 3t：记录 brief，请人在同窗 split 点「开编码」（不自动开跑）
            text = str(action.get("text") or "").strip() or (
                "方案已定。请在活跃任务点「开编码」，把上下文交给编码壳；选好本机 Agent 后再发送。"
            )
            brief_chars = 0
            if tid:
                hop = cb.handoff_coding(tid)
                if hop.get("ok"):
                    brief_chars = int((hop.get("output") or {}).get("chars") or 0)
            post = (
                f"{text[:2200]}\n\n"
                f"（已备 coding brief{f' · {brief_chars} 字' if brief_chars else ''}；"
                f"同窗左栏 T3 草稿只带上下文，Task 仍在密信 · R4）"
            )
            group_post(display, post)
            messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
            messages.append({
                "role": "user",
                "content": "已提示人开编码。若本轮密信侧无更多编排，输出 done；否则继续。",
            })
            final_text = post
            continue

        if act == "done":
            text = str(action.get("text") or "").strip() or "本轮告一段落。"
            group_post(display, text[:3500])
            final_text = text
            break

        # 未知 action
        messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})
        messages.append({
            "role": "user",
            "content": "action 无效。请只使用 say / dispatch / request_gate / suggest_coding / done。",
        })

    return {
        "ok": True,
        "task_id": tid,
        "steps": steps,
        "awaiting_human": stopped_for_gate,
        "final_text": final_text,
        "step_count": len(steps),
    }
