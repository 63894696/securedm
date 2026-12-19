# -*- coding: utf-8 -*-
"""A4: 充值门户/计费隐私回归测试"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _load_env(name: str, fname: str, env: dict):
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(name, ROOT / fname)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_order_id_entropy_and_public_order_hides_client_ip():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "title": "t",
            "packages": [{"id": "p1", "minutes": 60, "price_cny": 1}],
            "pay_methods": [{"id": "wx"}],
        }), encoding="utf-8")
        sys.modules.pop("voice_billing", None)
        vcp = _load_env("_vcp_privacy", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "", "VOICE_BILLING_ENABLED": "0",
        })
        r = vcp.create_order("p1", "wx", "note-x", client_ip="1.2.3.4")
        assert r.get("ok"), r
        oid = r["order"]["id"]
        assert oid.startswith("VO") and len(oid) >= 18, oid
        assert "client_ip" not in r["order"]
        raw = json.loads((Path(td) / "orders.json").read_text(encoding="utf-8"))["orders"][oid]
        assert raw.get("client_ip") == "1.2.3.4"
        assert "client_ip" not in vcp._public_order(raw)


def test_voice_billing_audit_masks_codes():
    with tempfile.TemporaryDirectory() as td:
        sys.modules.pop("voice_billing", None)
        vb = _load_env("voice_billing", "voice_billing.py", {
            "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_BILLING_ENABLED": "0",
        })
        codes = vb.mint_codes(30, count=1, note="t")
        code = codes[0]
        assert code
        ok, _info = vb.consume_code(code, used_by="remote:acct1")
        assert ok
        text = (Path(td) / "audit.jsonl").read_text(encoding="utf-8")
        assert code not in text
        rows = [json.loads(l) for l in text.splitlines() if l.strip()]
        assert any(r.get("event") == "mint" and r.get("code_tag") for r in rows)
        assert all("code" not in r for r in rows)


def test_portal_health_minimal_and_lookup_rate_limited():
    src = (ROOT / "voice_code_portal.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert '"admin_token_set": bool(ADMIN_TOKEN)' not in src
    assert 'if path == "/api/health":\n            return self._json({"ok": True})' in src
    assert 'if path == "/api/order":\n            if not _lookup_rate_ok(self._client_ip()):' in src
    assert 'secrets.token_hex(4).upper()' not in src
    assert 'xri = (self.headers.get("X-Real-IP") or "").strip()' in src
