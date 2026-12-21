# -*- coding: utf-8 -*-
"""A4: 充值门户/计费隐私回归测试"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from http.server import ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent


def _load_env(name: str, fname: str, env: dict):
    for key in list(os.environ):
        if key.startswith("VOICE_X402_"):
            os.environ.pop(key, None)
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(name, ROOT / fname)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules.pop("voice_billing", None)
    sys.modules.pop("voice_x402", None)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _seed_historical_order(vcp):
    order_id = "VO" + "A" * 32
    access_secret = vcp._new_order_access_secret()
    data = vcp._load_orders()
    data["orders"][order_id] = {
        "id": order_id,
        "status": "created",
        "access_secret_hash": vcp._access_secret_hash(access_secret),
        "package_id": "p1",
        "minutes": 60,
        "price_cny": 1,
        "price_usdc": None,
        "pay_method": "wechat",
        "note": "",
        "created_at": 1,
        "paid_at": None,
        "approved_at": None,
        "code": None,
        "expires_days": 30,
        "client_ip": "?",
    }
    vcp._save_orders(data)
    return order_id, access_secret


def test_order_id_entropy_and_public_order_hides_client_ip():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "title": "t",
            "packages": [{"id": "p1", "minutes": 60, "price_usdc": "$0.01"}],
            "pay_methods": [{"id": "wechat"}],
        }), encoding="utf-8")
        sys.modules.pop("voice_billing", None)
        vcp = _load_env("_vcp_privacy", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "", "VOICE_BILLING_ENABLED": "0",
            "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })
        r = vcp.create_order("p1", "x402", "note-x", client_ip="1.2.3.4")
        assert r.get("ok"), r
        oid = r["order"]["id"]
        assert oid.startswith("VO") and len(oid) >= 30, oid
        assert len(r["access_secret"]) >= 40
        assert "client_ip" not in r["order"]
        raw = json.loads((Path(td) / "orders.json").read_text(encoding="utf-8"))["orders"][oid]
        assert raw.get("client_ip") == "1.2.3.4"
        assert raw.get("access_secret_hash")
        assert r["access_secret"] not in json.dumps(raw)
        assert "client_ip" not in vcp._public_order(raw)
        assert "code" not in vcp._public_order(raw)
        assert vcp.get_order(oid, "")["error"] == "unauthorized"
        assert vcp.get_order(oid, r["access_secret"])["ok"]


def test_paid_claim_cannot_issue_code_and_order_access_key_is_required():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "auto_approve": True,
            "title": "t",
            "packages": [{"id": "p1", "minutes": 60, "price_cny": 1}],
            "pay_methods": [{"id": "wx"}],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_no_self_approve", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "test-admin", "VOICE_BILLING_ENABLED": "0",
        })
        oid, secret = _seed_historical_order(vcp)
        assert vcp.get_auto_approve_settings()["enabled"] is False
        assert vcp.mark_paid(oid, "")["error"] == "unauthorized"
        claimed = vcp.mark_paid(oid, secret)
        assert claimed["ok"] and claimed["order"]["status"] == "awaiting_review"
        assert "code" not in claimed["order"]
        assert vcp._auto_approve_tick() == 0
        assert vcp.get_order_code(oid, secret)["error"] == "not_ready"
        assert vcp.approve_order(oid, "test-admin")["order"]["code"]
        assert "code" not in vcp.get_order(oid, secret)["order"]
        assert vcp.get_order_code(oid, secret)["ok"]
        saved = json.loads(cfgp.read_text(encoding="utf-8"))
        assert saved["auto_approve"] is False


def test_mint_code_once_is_idempotent():
    with tempfile.TemporaryDirectory() as td:
        sys.modules.pop("voice_billing", None)
        vb = _load_env("voice_billing", "voice_billing.py", {
            "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_BILLING_ENABLED": "0",
        })
        one = vb.mint_code_once(60, "x402:order-1", note="test")
        two = vb.mint_code_once(60, "x402:order-1", note="retry")
        assert one == two
        data = json.loads((Path(td) / "billing.json").read_text(encoding="utf-8"))
        assert sum(1 for row in data["codes"].values() if row.get("grant_ref") == "x402:order-1") == 1


def test_x402_settlement_fulfills_once_and_rejects_replay():
    class Requirement:
        scheme = "exact"
        network = "eip155:84532"
        asset = "0x0000000000000000000000000000000000000001"
        amount = "10000"

    class Payment:
        payload = {"authorization": {"nonce": "0x" + "11" * 32}}

    class Verification:
        is_valid = True
        payer = "0x0000000000000000000000000000000000000002"

    class Settlement:
        success = True
        transaction = "0x" + "ab" * 32
        network = "eip155:84532"
        payer = Verification.payer
        amount = Requirement.amount

    class FakeGateway:
        settles = 0

        def requirements(self, price, url, package_id):
            assert price == "$0.01"
            assert url.startswith("https://www.babelspan.com/voice-pay/api/topup/orders/")
            return Requirement(), object()

        def challenge(self, requirements, resource, error=None):
            return {"x402_version": 2, "error": error}, "test-payment-required"

        def decode_payment(self, header):
            assert header == "test-payment"
            return Payment()

        def verify(self, payment, requirements):
            return Verification()

        def settle(self, payment, requirements):
            self.settles += 1
            return Settlement()

        def settlement_header(self, response):
            return "test-payment-response"

    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "packages": [{"id": "p1", "minutes": 60, "price_usdc": "$0.01"}],
            "pay_methods": [],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_x402", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_PORTAL_PUBLIC_BASE": "/voice-pay/",
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "test-admin", "VOICE_BILLING_ENABLED": "0",
            "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })
        gateway = FakeGateway()
        vcp._X402_GATEWAY = gateway
        first = vcp.create_order("p1", "x402")
        assert first["ok"]
        oid, secret = first["order"]["id"], first["access_secret"]
        quote, status, headers = vcp.x402_pay_order(oid, secret, "")
        assert status == 402 and headers["PAYMENT-REQUIRED"] == "test-payment-required"
        paid, status, headers = vcp.x402_pay_order(oid, secret, "test-payment")
        assert status == 200 and headers["PAYMENT-RESPONSE"] == "test-payment-response"
        assert paid["order"]["status"] == "fulfilled"
        assert "code" not in paid["order"]
        assert vcp.get_order_code(oid, secret)["ok"]
        retried, status, _headers = vcp.x402_pay_order(oid, secret, "test-payment")
        assert status == 200 and retried["order"]["status"] == "fulfilled"
        assert gateway.settles == 1
        second = vcp.create_order("p1", "x402")
        replay, status, _headers = vcp.x402_pay_order(
            second["order"]["id"], second["access_secret"], "test-payment"
        )
        assert status == 409 and replay["error"] == "payment_replayed"
        assert gateway.settles == 1
        assert vcp.approve_order(second["order"]["id"], "test-admin")["error"] == "settlement_required"


def test_x402_disabled_flag_blocks_configured_and_pending_orders():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "packages": [{"id": "p1", "minutes": 60, "price_usdc": "$0.01"}],
            "pay_methods": [{"id": "x402"}],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_x402_disabled", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "test-admin", "VOICE_BILLING_ENABLED": "0",
            "VOICE_X402_ENABLED": "0",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })

        assert vcp.create_order("p1", "x402")["error"] == "x402_disabled"
        os.environ["VOICE_X402_ENABLED"] = "1"
        created = vcp.create_order("p1", "x402")
        assert created["ok"]
        os.environ["VOICE_X402_ENABLED"] = "0"
        result, status, _headers = vcp.x402_pay_order(
            created["order"]["id"], created["access_secret"], ""
        )
        assert status == 503 and result["error"] == "x402_disabled"


def test_mcp_x402_order_requires_matching_payment_and_fulfills_once():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "packages": [{"id": "p1", "minutes": 60, "price_usdc": "$0.01"}],
            "pay_methods": [],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_mcp_x402", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_BILLING_ENABLED": "0", "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })
        payment = {
            "payer": "0x0000000000000000000000000000000000000002",
            "network": vcp.voice_x402.NETWORK,
            "asset": vcp.voice_x402.USDC_ASSET,
            "amount": "10000",
            "nonce": "0x" + "11" * 32,
        }
        created = vcp.create_mcp_x402_order("p1", payment)
        assert created["ok"]
        oid, secret = created["order"]["id"], created["access_secret"]
        assert created["order"]["status"] == "settling"
        assert vcp.create_mcp_x402_order("p1", payment)["error"] == "payment_replayed"
        wrong_amount = dict(payment, amount="20000", nonce="0x" + "22" * 32)
        assert vcp.create_mcp_x402_order("p1", wrong_amount)["error"] == "payment_amount_mismatch"

        receipt = {
            "success": True,
            "transaction": "0x" + "ab" * 32,
            "network": payment["network"],
            "payer": payment["payer"],
            "asset": payment["asset"],
            "amount": payment["amount"],
            "payment_key": created["payment_key"],
        }
        settled = vcp.finalize_mcp_x402_order(oid, receipt)
        assert settled["ok"] and settled["order"]["status"] == "fulfilled"
        assert vcp.get_order_code(oid, secret)["ok"]
        assert vcp.finalize_mcp_x402_order(oid, receipt)["ok"]
        changed_receipt = dict(receipt, transaction="0x" + "cd" * 32)
        assert vcp.finalize_mcp_x402_order(oid, changed_receipt)["error"] == "settlement_receipt_mismatch"


def test_mcp_internal_api_requires_loopback_token():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "packages": [{"id": "p1", "minutes": 60, "price_usdc": "$0.01"}],
            "pay_methods": [],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_mcp_internal", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_BILLING_ENABLED": "0", "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
            "VOICE_X402_MCP_INTERNAL_TOKEN": "unit-test-token",
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), vcp.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%s/api/internal/x402-mcp/packages" % server.server_address[1]
        try:
            try:
                urllib.request.urlopen(base)
                assert False, "internal API accepted an unauthenticated request"
            except urllib.error.HTTPError as error:
                assert error.code == 403
            request = urllib.request.Request(
                base,
                headers={"X-Portal-Internal-Token": "unit-test-token"},
            )
            response = json.loads(urllib.request.urlopen(request).read().decode("utf-8"))
            assert response["ok"] and response["packages"][0]["id"] == "p1"

            payment = {
                "payer": "0x0000000000000000000000000000000000000002",
                "network": vcp.voice_x402.NETWORK,
                "asset": vcp.voice_x402.USDC_ASSET,
                "amount": "10000",
                "nonce": "0x" + "11" * 32,
            }
            order_url = base.rsplit("/", 1)[0] + "/order"
            order_request = urllib.request.Request(
                order_url,
                data=json.dumps({"package_id": "p1", "payment": payment}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Portal-Internal-Token": "unit-test-token",
                },
                method="POST",
            )
            created = json.loads(
                urllib.request.urlopen(order_request).read().decode("utf-8")
            )
            assert created["ok"] and created["order"]["status"] == "settling"

            receipt = {
                "success": True,
                "transaction": "0x" + "ab" * 32,
                "network": payment["network"],
                "payer": payment["payer"],
                "asset": payment["asset"],
                "amount": payment["amount"],
                "payment_key": created["payment_key"],
            }
            settle_request = urllib.request.Request(
                order_url.replace("/order", "/settle"),
                data=json.dumps({
                    "order_id": created["order"]["id"],
                    "receipt": receipt,
                }).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Portal-Internal-Token": "unit-test-token",
                },
                method="POST",
            )
            settled = json.loads(
                urllib.request.urlopen(settle_request).read().decode("utf-8")
            )
            assert settled["ok"] and settled["order"]["status"] == "fulfilled"

            lookup = urllib.request.Request(
                order_url + "?id=" + created["order"]["id"] + "&code=1",
                headers={
                    "X-Portal-Internal-Token": "unit-test-token",
                    "X-Order-Access": created["access_secret"],
                },
            )
            code_result = json.loads(
                urllib.request.urlopen(lookup).read().decode("utf-8")
            )
            assert code_result["ok"] and code_result["code"]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


def test_x402_bundle_is_served_from_configured_assets_directory():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({"packages": [], "pay_methods": []}), encoding="utf-8")
        app_dir = Path(td) / "app"
        asset_dir = app_dir / "assets"
        asset_dir.mkdir(parents=True)
        bundle = b"window.SecureDMX402={pay:function(){}};"
        (asset_dir / "voice_x402.js").write_bytes(bundle)
        configured_assets = Path(td) / "configured-assets"
        configured_assets.mkdir()
        vcp = _load_env("_vcp_x402_asset", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": str(configured_assets),
            "VOICE_PORTAL_PUBLIC_BASE": "/",
            "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_BILLING_ENABLED": "0", "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })
        vcp._HERE = app_dir
        server = ThreadingHTTPServer(("127.0.0.1", 0), vcp.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%s/" % server.server_address[1]
        try:
            page = urllib.request.urlopen(base).read().decode("utf-8")
            assert 'src="/assets/voice_x402.js?v=' in page
            response = urllib.request.urlopen(base + "assets/voice_x402.js")
            assert response.headers["Content-Type"] == "application/javascript; charset=utf-8"
            assert response.read() == bundle
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


def test_testnet_guide_is_available_while_payments_are_disabled():
    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({"packages": [], "pay_methods": []}), encoding="utf-8")
        vcp = _load_env("_vcp_guide", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_PUBLIC_BASE": "/voice-pay/",
            "VOICE_BILLING_ENABLED": "0", "VOICE_X402_ENABLED": "0",
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), vcp.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%s/" % server.server_address[1]
        try:
            page_html = urllib.request.urlopen(base).read().decode("utf-8")
            guide_html = urllib.request.urlopen(base + "guide").read().decode("utf-8")
            assert 'id="guideLink" href="guide"' in page_html
            assert 'href="/voice-pay/"' in guide_html
            assert "充值暂未开放，不能付款" in guide_html
            assert "Base Sepolia" in guide_html
            assert "其他网络或币种" in guide_html
            assert "不能提现" in guide_html
            assert "让 Agent 协助购买" in guide_html
            assert "https://www.babelspan.com/voice-pay/mcp" in guide_html
            assert "0x656a52463576dA3A9C22947417b72FdEBD9c0dec" in guide_html
            assert "contribute@babelspan.com" not in guide_html
            for implementation_detail in (
                "window.ethereum",
                "WalletConnect",
                "facilitator",
                "服务端验证",
            ):
                assert implementation_detail not in guide_html
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


def test_http_order_access_and_x402_payment_headers():
    class Requirement:
        scheme = "exact"
        network = "eip155:84532"
        asset = "0x0000000000000000000000000000000000000001"
        amount = "10000"

    class Payment:
        payload = {"authorization": {"nonce": "0x" + "22" * 32}}

    class Verification:
        is_valid = True
        payer = "0x0000000000000000000000000000000000000002"

    class Settlement:
        success = True
        transaction = "0x" + "cd" * 32
        network = "eip155:84532"
        payer = Verification.payer
        amount = Requirement.amount

    class FakeGateway:
        def requirements(self, price, url, package_id):
            return Requirement(), object()

        def challenge(self, requirements, resource, error=None):
            return {"x402_version": 2, "error": error}, "payment-required-header"

        def decode_payment(self, header):
            return Payment()

        def verify(self, payment, requirements):
            return Verification()

        def settle(self, payment, requirements):
            return Settlement()

        def settlement_header(self, response):
            return "payment-response-header"

    with tempfile.TemporaryDirectory() as td:
        cfgp = Path(td) / "portal.json"
        cfgp.write_text(json.dumps({
            "packages": [
                {"id": "p1", "minutes": 60, "price_cny": 1, "price_usdc": "$0.01"},
            ],
            "pay_methods": [{"id": "wx"}],
        }), encoding="utf-8")
        vcp = _load_env("_vcp_http", "voice_code_portal.py", {
            "VOICE_PORTAL_CFG": str(cfgp), "VOICE_PORTAL_ORDERS": str(Path(td) / "orders.json"),
            "VOICE_PORTAL_ASSETS": td, "VOICE_BILLING_PATH": str(Path(td) / "billing.json"),
            "VOICE_BILLING_AUDIT": str(Path(td) / "audit.jsonl"),
            "VOICE_PORTAL_ADMIN_TOKEN": "test-admin", "VOICE_BILLING_ENABLED": "0",
            "VOICE_X402_ENABLED": "1",
            "VOICE_X402_PAY_TO": "0x0000000000000000000000000000000000000003",
        })
        vcp._X402_GATEWAY = FakeGateway()
        legacy = vcp.create_order("p1", "wx")
        assert legacy["error"] == "legacy_payment_disabled"
        legacy = vcp.create_order("p1", "x402")
        x402 = vcp.create_order("p1", "x402")
        server = ThreadingHTTPServer(("127.0.0.1", 0), vcp.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%s/" % server.server_address[1]
        try:
            page_html = urllib.request.urlopen(base).read().decode("utf-8")
            assert '"pay_methods": []' in page_html
            assert '"x402_enabled": true' in page_html
            admin_html = urllib.request.urlopen(base + "admin").read().decode("utf-8")
            assert "已停用微信/支付宝新收款" in admin_html

            lookup_url = base + "api/order?id=" + legacy["order"]["id"]
            no_key = json.loads(urllib.request.urlopen(lookup_url).read())
            assert no_key["error"] == "unauthorized"
            request = urllib.request.Request(
                lookup_url,
                headers={"X-Order-Access": legacy["access_secret"]},
            )
            status = json.loads(urllib.request.urlopen(request).read())
            assert status["ok"] and "code" not in status["order"]

            pay_url = base + "api/topup/orders/%s/pay" % x402["order"]["id"]
            pay_request = urllib.request.Request(
                pay_url,
                data=b"{}",
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Order-Access": x402["access_secret"],
                },
            )
            try:
                urllib.request.urlopen(pay_request)
                raise AssertionError("x402 route must return HTTP 402 before payment")
            except urllib.error.HTTPError as error:
                assert error.code == 402
                assert error.headers["PAYMENT-REQUIRED"] == "payment-required-header"
            paid_request = urllib.request.Request(
                pay_url,
                data=b"{}",
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Order-Access": x402["access_secret"],
                    "PAYMENT-SIGNATURE": "test-payment",
                },
            )
            paid_response = urllib.request.urlopen(paid_request)
            body = json.loads(paid_response.read())
            assert paid_response.headers["PAYMENT-RESPONSE"] == "payment-response-header"
            assert body["order"]["status"] == "fulfilled"
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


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
