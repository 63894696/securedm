"""举例：本机两个模型端点席位协作完成同一任务（不启 HTTP、默认 stub）。

顺序（产品约定）：
  1) 本地多模型端点任务协作 ← 本脚本
  2) 再后：多人 / 跨机 Agent 复杂交互

跑法：
  python e2e/securedm_local_multi_endpoint.py
  python e2e/securedm_local_multi_endpoint.py --live   # 若 keys.db 有端点则真调 run_agent
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import securedm_collab_bus as cb  # noqa: E402
from securedm_local_collab import (  # noqa: E402
    LocalCollabRuntime,
    make_live_handler,
    stub_worker_handler,
)


ROOM = "local-multi-ep"


def _isolate(tmp: Path) -> None:
    cb._SEATS_PATH = tmp / "securedm_seats.json"
    cb._ROOM_POLICY_PATH = tmp / "securedm_room_policy.json"
    cb._TASKS_PATH = tmp / "securedm_tasks.json"


def _load_user_env_keys() -> dict[str, str]:
    """从进程环境读取托管平台 key（调用方应先把 User 环境变量灌进 Process）。"""
    import os
    wanted = [
        "OPENAI_API_KEY", "OPENAI_API_BASE", "OPENAI_BASE_URL",
        "DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY2", "DEEPSEEK_BASE_URL",
        "GLM_API_KEY", "ZAI_API_KEY",
        "MOONSHOT_API_KEY", "MOONSHOT_BASE_URL",
        "SILICONFLOW_API_KEY", "SILICONFLOW_BASE_URL",
        "OPENROUTER_API_KEY", "OPENROUTER_BASE_URL", "OPENROUTER_MODEL",
        "AIHUBMIX_API_KEY", "AIHUBMIX_BASE_URL",
    ]
    return {k: os.environ[k] for k in wanted if os.environ.get(k)}


def _ensure_egress_proxy() -> str:
    """本机直连 OpenRouter/AIHubMix 会超时或 DNS 污染；优先沿用已有代理，否则试 SECUREDM_E2E_LAN_PROXY。"""
    import os
    import socket

    existing = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
        or ""
    ).strip()
    if existing:
        return existing
    raw = (os.environ.get("SECUREDM_E2E_LAN_PROXY") or "").strip()
    if not raw:
        return ""
    candidate = raw if raw.startswith("http") else "http://" + raw
    try:
        host, _, port = candidate.split("//", 1)[1].partition("/")[0].rpartition(":")
        s = socket.create_connection((host, int(port or 8888)), timeout=2)
        s.close()
        os.environ["HTTPS_PROXY"] = candidate
        os.environ["HTTP_PROXY"] = candidate
        os.environ["https_proxy"] = candidate
        os.environ["http_proxy"] = candidate
        return candidate
    except OSError:
        return ""


def _apply_free_host_from_user_env(prefer: str = "glm-flash") -> tuple[str, str]:
    """绑定免费/低费托管端点到 OPENAI_*，返回 (litellm_model, label)。

    支持：glm-flash | openrouter | aihubmix | deepseek2
    OpenRouter / AIHubMix 在本机须走本地代理（见 _ensure_egress_proxy）。
    """
    import os
    prefer = (prefer or "glm-flash").strip().lower()
    glm = os.environ.get("GLM_API_KEY") or os.environ.get("ZAI_API_KEY") or ""
    ds2 = os.environ.get("DEEPSEEK_API_KEY2") or ""
    ds1 = os.environ.get("DEEPSEEK_API_KEY") or ""
    ds_base = (os.environ.get("DEEPSEEK_BASE_URL") or "https://api.deepseek.com").rstrip("/")
    if not ds_base.endswith("/v1"):
        ds_base = ds_base + "/v1"
    or_key = os.environ.get("OPENROUTER_API_KEY") or ""
    or_base = (os.environ.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api").rstrip("/")
    if not or_base.endswith("/v1"):
        or_base = or_base + "/v1"
    ah_key = os.environ.get("AIHUBMIX_API_KEY") or ""
    ah_base = (os.environ.get("AIHUBMIX_BASE_URL") or "https://aihubmix.com/v1").rstrip("/")

    def _set_openai(key: str, base: str) -> None:
        os.environ["OPENAI_API_KEY"] = key
        os.environ["OPENAI_API_BASE"] = base
        os.environ.pop("ANTHROPIC_API_KEY", None)

    if prefer in ("openrouter", "or", "openrouter-free") and or_key:
        proxy = _ensure_egress_proxy()
        if not proxy:
            raise SystemExit(
                "OpenRouter 本机直连 HTTPS 读超时，需要可用代理（如 HTTPS_PROXY=http://<proxy-host>:8888 或 SECUREDM_E2E_LAN_PROXY）。"
            )
        _set_openai(or_key, or_base)
        # openrouter/free 为官方免费路由；也可用 *:free 具体模型
        return "openai/openrouter/free", "openrouter/free(user-env+proxy)"
    if prefer in ("aihubmix", "ah", "aihubmix-free") and ah_key:
        proxy = _ensure_egress_proxy()
        if not proxy:
            raise SystemExit(
                "AIHubMix 本机 DNS/直连异常，需要可用代理（如 HTTPS_PROXY=http://<proxy-host>:8888 或 SECUREDM_E2E_LAN_PROXY）。"
            )
        _set_openai(ah_key, ah_base)
        # particle-1-free 已实测可通；付费模型勿默认
        return "openai/particle-1-free", "aihubmix/particle-1-free(user-env+proxy)"
    if prefer in ("glm-flash", "glm", "free", "zhipu") and glm:
        _set_openai(glm, "https://open.bigmodel.cn/api/paas/v4")
        return "openai/glm-4-flash", "glm-4-flash(user-env)"
    if prefer in ("deepseek2", "deepseek") and (ds2 or ds1):
        _set_openai(ds2 or ds1, ds_base)
        return "openai/deepseek-chat", "deepseek-chat(user-env)"
    if glm:
        _set_openai(glm, "https://open.bigmodel.cn/api/paas/v4")
        return "openai/glm-4-flash", "glm-4-flash(user-env)"
    raise SystemExit(
        "未找到可用 User 环境变量 key（GLM_API_KEY / OPENROUTER_API_KEY / AIHUBMIX_API_KEY / DEEPSEEK_API_KEY2）。"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="本地多模型端点任务协作举例")
    ap.add_argument("--live", action="store_true", help="worker 用席位 model 调 run_agent（需本机 key）")
    ap.add_argument("--live-both", action="store_true", help="worker+advisor 都 live（费用更高）")
    ap.add_argument("--from-user-env", action="store_true",
                    help="从系统用户环境变量取托管平台 key，默认免费 glm-4-flash")
    ap.add_argument("--free-host", default="glm-flash",
                    help="with --from-user-env: glm-flash|openrouter|aihubmix|deepseek2|dual")
    ap.add_argument("--worker-model", default="deepseek", help="live 时 worker 模型（keys.db 别名或 litellm 串）")
    ap.add_argument("--advisor-model", default="kimi", help="live 时 advisor 模型")
    ap.add_argument("--max-turns", type=int, default=6, help="live run_agent max_turns")
    args = ap.parse_args()
    live = bool(args.live or args.live_both or args.from_user_env)
    dual = False
    worker_ep: dict = {}
    advisor_ep: dict = {}
    if args.from_user_env:
        found = _load_user_env_keys()
        print("user-env keys:", ", ".join(sorted(k for k in found if "KEY" in k)))
        prefer = (args.free_host or "").strip().lower()
        if prefer in ("dual", "or+ah", "openrouter+aihubmix"):
            dual = True
            args.live_both = True
            w_model, w_label = _apply_free_host_from_user_env("openrouter")
            # 恢复 OR 环境后单独记 AH 席位绑定（进程 OPENAI_* 可留 OR；席位自带 api_*）
            import os
            or_base = (os.environ.get("OPENAI_API_BASE") or "").rstrip("/")
            a_model, a_label = _apply_free_host_from_user_env("aihubmix")
            ah_base = (os.environ.get("OPENAI_API_BASE") or "").rstrip("/")
            args.worker_model = w_model
            args.advisor_model = a_model
            worker_ep = {"api_base": or_base, "api_key_env": "OPENROUTER_API_KEY"}
            advisor_ep = {"api_base": ah_base, "api_key_env": "AIHUBMIX_API_KEY"}
            print(f"free-host dual -> worker={w_label} advisor={a_label}")
            print(f"  worker api_base={or_base}")
            print(f"  advisor api_base={ah_base}")
        else:
            model, label = _apply_free_host_from_user_env(args.free_host)
            args.worker_model = model
            if args.live_both:
                args.advisor_model = model
            print(f"free-host -> {label} as {model}")
            print(f"OPENAI_API_BASE={__import__('os').environ.get('OPENAI_API_BASE')}")

    tmp = Path(tempfile.mkdtemp(prefix="securedm_local_ep_"))
    work = tmp / "work"
    work.mkdir()
    _isolate(tmp)

    print("== 本地多模型端点任务协作 ==")
    print(f"隔离: {tmp}")
    print(f"模式: {'live' if live else 'stub'}" + (" both" if args.live_both else "") + (" dual" if dual else ""))

    rt = LocalCollabRuntime(room=ROOM, workdir=work)
    live_fn = make_live_handler(max_turns=max(2, int(args.max_turns)))
    worker_fn = live_fn if live else stub_worker_handler
    advisor_fn = live_fn if args.live_both else stub_worker_handler

    # 两个「端点」：lead=编排/验收；worker / advisor 可 stub 或 keys.db 别名
    rt.bind_endpoint(
        "lead-local",
        slot="lead",
        model="stub:lead-orchestrator",
        display_name="本机领队",
        aliases=["领队"],
        is_closer=True,
    )
    rt.bind_endpoint(
        "worker-ds",
        slot="worker",
        model=args.worker_model if live else "stub:deepseek-worker",
        display_name="专家-DS",
        aliases=["专家", "ds"],
        handler=worker_fn,
        api_base=str(worker_ep.get("api_base") or ""),
        api_key_env=str(worker_ep.get("api_key_env") or ""),
    )
    rt.bind_endpoint(
        "advisor-km",
        slot="advisor",
        model=args.advisor_model if live else "stub:kimi-advisor",
        display_name="顾问-Kimi",
        aliases=["顾问", "kimi"],
        handler=advisor_fn,
        api_base=str(advisor_ep.get("api_base") or ""),
        api_key_env=str(advisor_ep.get("api_key_env") or ""),
    )

    seats = (cb.list_seats().get("output") or {}).get("seats") or []
    print("\n[席位×端点]")
    for s in seats:
        ep = s.get("endpoint") or {}
        print(f"  {s.get('seat_id')}: slot={s.get('slot')} model={ep.get('model')} wake={bool((s.get('wake') or {}).get('for_seat'))}")

    if live and args.live_both:
        text = (
            "@专家 @顾问 目标: 双免费端点各写一份登录修复说明\n"
            "范围: 只写工作区 out_*.md\n"
            "验收: worker 与 advisor 各有一份产物\n"
            "禁止: 改其它文件"
        )
    elif live:
        text = (
            "@专家 目标: 写一份登录修复说明\n"
            "范围: 只写工作区 out_worker-ds.md\n"
            "验收: 该文件存在且含「登录」字样\n"
            "禁止: 改其它文件或访问网络配置"
        )
    else:
        text = (
            "@专家 @顾问 目标: 本地双端点协作交付登录修复说明\n"
            "范围: 只写工作区文档，不改生产\n"
            "验收: work 目录有 worker 与 advisor 各一份 out_*.md\n"
            "禁止: 调用未绑定端点"
        )
    print("\n[派活]")
    print(text.split("\n", 1)[0], "…")

    out = rt.dispatch(text, sender_seat_id="lead-local", sender_name="本机领队")
    assert out.get("ok"), out
    task = (out.get("output") or {}).get("task") or {}
    results = (out.get("output") or {}).get("results") or []
    print("\n[端点处理结果]")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    assert task.get("task_id"), task
    assert task.get("status") == "awaiting_review", task
    need = 1 if live and not args.live_both else 2
    assert len([r for r in results if r.get("artifact_ok")]) >= need, results

    print("\n[任务卡字段]")
    print(json.dumps({
        "task_id": task.get("task_id"),
        "status": task.get("status"),
        "goal": task.get("goal"),
        "artifacts": len(task.get("artifacts") or []),
        "assignee": task.get("assignee_seat_id"),
    }, ensure_ascii=False, indent=2))

    acc = rt.accept(str(task["task_id"]), note="两份 out_*.md 已齐，验收通过")
    assert acc.get("ok"), acc
    snap = cb.room_collab_status(ROOM).get("output") or {}
    print("\n[验收后]")
    print(f"  status={acc['output'].get('status')} active_count={snap.get('active_count')}")
    assert snap.get("active_count") == 0

    print("\n[runtime log]")
    for line in rt.log:
        print(" ", line)

    live_fail = [r for r in results if r.get("live_ok") is False]
    if live and live_fail:
        print("\nWARN — 协作链（任务卡/产物/验收）已通，但 LLM 端点鉴权或调用失败。")
        print("  请在本机 keys.db / 设置页更新有效 API key 后重跑 --live。")
        for r in live_fail:
            print(f"  {r.get('seat_id')}: rc={r.get('rc')} {str(r.get('summary') or '')[:120]}")
        return 2

    print("\nOK — 本机多端点：bind → @派活 → 端点产物 → closer 验收")
    print("下一步（未做）：跨机 / 多人 Agent 复杂交互；GUI Path A 见 Obsidian 推后笔记。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
