"""SecureDM 生产席位×端点预设（按量计费优先）。

默认分工（质量主路径）：
  - lead / 总管  → DeepSeek（DEEPSEEK_API_KEY2）
  - advisor / 顾问 → 云百炼 Qwen（BAILIAN_API_KEY）
  - worker / 专家 → GLM（GLM_API_KEY）

C3：AIHubMix 仅作备用（免费冒烟或临时补模型），见 backup_aihubmix_seats()；
不进 production_seats() / 一键登记生产席位。
席位只存 api_key_env 名与 api_base，不存明文 key。
"""
from __future__ import annotations

from typing import Any


# 质量档：按量；冒烟档：同平台更便宜/免费档
QUALITY = "quality"
SMOKE = "smoke"

_MODELS = {
    "deepseek": {QUALITY: "deepseek-chat", SMOKE: "deepseek-chat"},
    # 百炼：控制台免费用量页常见 qwen4-max 仍有额度；qwen-plus/max 易触
    # AllocationQuota.FreeTierOnly（免费耗尽且开了「仅免费额度」时付费也不通）
    "bailian": {QUALITY: "qwen4-max", SMOKE: "qwen4-max"},
    "glm": {QUALITY: "glm-4-plus", SMOKE: "glm-4-flash"},
}

# AIHubMix 备用模型（不进生产默认）
_AH_MODELS = {
    QUALITY: "gpt-4o-mini",  # 按量临时补；贵模型勿默认
    SMOKE: "particle-1-free",  # 已实测可通的免费档
}
_AH_BASE = "https://aihubmix.com/v1"
_AH_KEY_ENV = "AIHUBMIX_API_KEY"


def _tier(kind: str, tier: str) -> str:
    t = SMOKE if tier not in (QUALITY, SMOKE) else tier
    return _MODELS[kind][t]


def production_seats(*, tier: str = SMOKE) -> list[dict[str, Any]]:
    """返回可直接交给 seat_upsert / LocalCollabRuntime.bind_endpoint 的席位列表。"""
    return [
        {
            "seat_id": "lead-ds",
            "display_name": "总管-DS",
            "slot": "lead",
            "kind": "agent",
            "vendor": "deepseek",
            "aliases": ["领队", "总管", "lead"],
            "endpoint": {
                "model": f"openai/{_tier('deepseek', tier)}",
                "label": f"deepseek/{_tier('deepseek', tier)}",
                "api_base": "https://api.deepseek.com/v1",
                "api_key_env": "DEEPSEEK_API_KEY2",
            },
        },
        {
            "seat_id": "advisor-qwen",
            "display_name": "参谋-百炼",
            "slot": "advisor",
            "kind": "agent",
            "vendor": "bailian",
            "aliases": ["参谋", "参谋", "顾问", "advisor", "qwen"],
            "endpoint": {
                "model": f"openai/{_tier('bailian', tier)}",
                "label": f"bailian/{_tier('bailian', tier)}",
                "api_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
                "api_key_env": "BAILIAN_API_KEY",
            },
        },
        {
            "seat_id": "worker-glm",
            "display_name": "专家-GLM",
            "slot": "worker",
            "kind": "agent",
            "vendor": "glm",
            "aliases": ["专家", "专家", "worker", "glm"],
            "endpoint": {
                "model": f"openai/{_tier('glm', tier)}",
                "label": f"glm/{_tier('glm', tier)}",
                "api_base": "https://open.bigmodel.cn/api/paas/v4",
                "api_key_env": "GLM_API_KEY",
            },
        },
    ]


def human_seats() -> list[dict[str, Any]]:
    """多人房间里的人席：不轮询 events，不可被 @ 开专家任务卡。"""
    return [
        {
            "seat_id": "human-alice",
            "display_name": "Alice",
            "slot": "",
            "kind": "human",
            "vendor": "person",
            "aliases": ["Alice", "爱丽丝", "产品"],
        },
        {
            "seat_id": "human-bob",
            "display_name": "Bob",
            "slot": "",
            "kind": "human",
            "vendor": "person",
            "aliases": ["Bob", "鲍勃", "观察者"],
        },
    ]


def backup_aihubmix_seats(*, tier: str = SMOKE, slot: str = "worker") -> list[dict[str, Any]]:
    """C3：AIHubMix 备用席位（显式登记；永不进 production_seats）。

    slot 默认 worker；也可 advisor。须本机 AIHUBMIX_API_KEY，出网常须 HTTPS_PROXY。
    """
    t = SMOKE if tier not in (QUALITY, SMOKE) else tier
    model = _AH_MODELS[t]
    slot = str(slot or "worker").strip() or "worker"
    if slot not in ("worker", "advisor", "reviewer"):
        slot = "worker"
    seat_id = f"backup-ah-{slot}"
    return [
        {
            "seat_id": seat_id,
            "display_name": f"备用-AH-{slot}",
            "slot": slot,
            "kind": "agent",
            "vendor": "aihubmix",
            "aliases": ["AH备用", "aihubmix", seat_id],
            "backup": True,
            "endpoint": {
                "model": f"openai/{model}",
                "label": f"aihubmix/{model}",
                "api_base": _AH_BASE,
                "api_key_env": _AH_KEY_ENV,
            },
        },
    ]


def hint_zh(*, tier: str = SMOKE) -> str:
    seats = production_seats(tier=tier)
    bits = [
        f"{s['slot']}={s['endpoint']['label']}({s['endpoint']['api_key_env']})"
        for s in seats
    ]
    return (
        "生产默认（按量）：" + " · ".join(bits)
        + "。AIHubMix 仅备用（seat_apply_backup / docs/securedm-aihubmix-backup.md）。人席见 human_seats()。"
    )


def backup_hint_zh(*, tier: str = SMOKE) -> str:
    s = backup_aihubmix_seats(tier=tier)[0]
    ep = s["endpoint"]
    return (
        f"AIHubMix 备用：{s['seat_id']} → {ep['label']}（{ep['api_key_env']}）；"
        f"须代理时设 HTTPS_PROXY；不进一键生产席位。"
    )
