"""P0+P1：Seat / Mention / Pack 单元测试（不启 HTTP）。"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import securedm_collab_bus as collab  # noqa: E402


def test_default_pack_loads_and_contract():
    r = collab.load_pack("default-kazike-v0")
    assert r["ok"], r
    pack = r["output"]["pack"]
    assert pack["closer_slot"] == "lead"
    assert "goal" in pack["brief_schema"]


def test_get_pack_rules_lead():
    r = collab.get_pack_rules("lead", "default-kazike-v0")
    assert r["ok"], r
    assert "领队" in r["output"]["text"] or "closer" in r["output"]["text"].lower()


def test_parse_mentions_with_seat(tmp_path, monkeypatch):
    seats_path = tmp_path / "seats.json"
    monkeypatch.setattr(collab, "_SEATS_PATH", seats_path)
    ur = collab.upsert_seat(
        "lead-1",
        display_name="领队",
        slot="lead",
        kind="agent",
        aliases=["claude"],
    )
    assert ur["ok"], ur
    wr = collab.upsert_seat(
        "worker-1",
        display_name="专家",
        slot="worker",
        kind="agent",
        aliases=["codex"],
    )
    assert wr["ok"], wr
    parsed = collab.parse_mentions("@领队 请派 @codex 写后端")
    assert parsed["ok"]
    seats = {m["seat_id"] for m in parsed["output"]["resolved"]}
    assert "lead-1" in seats
    assert "worker-1" in seats


def test_lead_only_dispatch_blocks_worker(monkeypatch, tmp_path):
    monkeypatch.setattr(collab, "_SEATS_PATH", tmp_path / "seats.json")
    monkeypatch.setattr(collab, "_ROOM_POLICY_PATH", tmp_path / "policy.json")
    collab.upsert_seat("w1", slot="worker", kind="agent", display_name="W")
    collab.upsert_seat("a1", slot="advisor", kind="agent", display_name="A")
    collab.save_mention_policy(lead_only_agent_dispatch=True, allow_agent_mention_agent=True)
    sender = {"seat_id": "w1", "slot": "worker", "kind": "agent"}
    targets = [{"seat_id": "a1", "slot": "advisor", "kind": "agent"}]
    denied = collab.check_mention_allowed(sender, targets)
    assert not denied["ok"]
    lead = {"seat_id": "L", "slot": "lead", "kind": "agent"}
    allowed = collab.check_mention_allowed(lead, targets)
    assert allowed["ok"]


def test_seat_wake_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(collab, "_SEATS_PATH", tmp_path / "seats.json")
    r = collab.upsert_seat("coder", slot="worker", kind="agent", display_name="专家")
    assert r["ok"], r
    wake = r["output"]["wake"]
    assert wake["events"] is True and wake["for_seat"] is True
    assert "for_seat=coder" in wake["poll_hint"]
    assert r["output"]["can_receive_dispatch"] is True
    human = collab.upsert_seat("alice", kind="human", display_name="Alice")
    assert human["ok"]
    assert human["output"]["wake"]["events"] is False


def test_room_closer_can_dispatch_under_lead_only(monkeypatch, tmp_path):
    monkeypatch.setattr(collab, "_SEATS_PATH", tmp_path / "seats.json")
    monkeypatch.setattr(collab, "_ROOM_POLICY_PATH", tmp_path / "policy.json")
    collab.upsert_seat("boss", slot="advisor", kind="agent", display_name="收口顾问")
    collab.upsert_seat("w1", slot="worker", kind="agent", display_name="W")
    collab.save_mention_policy(
        room="lobby",
        lead_only_agent_dispatch=True,
        closer_seat_id="boss",
    )
    sender = {"seat_id": "boss", "slot": "advisor", "kind": "agent"}
    targets = [{"seat_id": "w1", "slot": "worker", "kind": "agent"}]
    allowed = collab.check_mention_allowed(sender, targets, room="lobby")
    assert allowed["ok"], allowed
    other = {"seat_id": "w1", "slot": "worker", "kind": "agent"}
    denied = collab.check_mention_allowed(other, [{"seat_id": "boss", "slot": "advisor", "kind": "agent"}], room="lobby")
    assert not denied["ok"]


def test_seat_endpoint_binding(monkeypatch, tmp_path):
    monkeypatch.setattr(collab, "_SEATS_PATH", tmp_path / "seats.json")
    r = collab.upsert_seat(
        "w-ds",
        slot="worker",
        kind="agent",
        endpoint={"model": "deepseek", "label": "DS"},
    )
    assert r["ok"], r
    ep = r["output"]["endpoint"]
    # 简写别名按契约补全为上游真实 model id，同时保留显式 label
    assert ep["model"] == "deepseek-chat", ep
    assert ep["label"] == "DS"
    assert ep["api_base"] == "https://api.deepseek.com/v1"
    assert ep["api_key_env"]
    listed = collab.list_seats()["output"]["seats"]
    assert listed[0]["endpoint"]["model"] == "deepseek-chat"


def test_filter_events_for_seat():
    events = [
        {"kind": "dm_sent", "seq": 1},
        {"kind": "mention", "seq": 2, "for_seats": ["lead-1"], "for_slots": ["lead"]},
        {"kind": "mention", "seq": 3, "for_seats": ["worker-1"], "for_slots": ["worker"]},
    ]
    filtered = collab.filter_events_for_seat(events, seat_id="lead-1")
    kinds = [e["kind"] for e in filtered]
    assert "dm_sent" in kinds
    assert any(e.get("seq") == 2 for e in filtered)
    assert not any(e.get("seq") == 3 for e in filtered)


def test_contract_rejects_incomplete_pack():
    bad = {"closer_slot": "lead", "slots": {"lead": {}}, "brief_schema": ["goal"]}
    r = collab.validate_pack_contract(bad)
    assert not r["ok"]
