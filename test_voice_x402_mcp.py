from __future__ import annotations

import asyncio
from types import SimpleNamespace

import voice_x402_mcp as mcp_service


def test_mcp_server_registers_package_tools(monkeypatch):
    class FakeResourceServer:
        def get_registered_scheme(self, _network, _scheme):
            return SimpleNamespace(payment_flows=None)

    class FakeGateway:
        _server = FakeResourceServer()

        def requirements(self, price, resource_url, package_id):
            return (
                SimpleNamespace(scheme="exact", network="eip155:84532"),
                {"url": resource_url, "description": package_id},
            )

    monkeypatch.setattr(mcp_service.voice_x402, "enabled", lambda: True)
    monkeypatch.setattr(mcp_service.voice_x402, "Gateway", FakeGateway)
    monkeypatch.setattr(mcp_service, "INTERNAL_TOKEN", "test-token")
    monkeypatch.setattr(mcp_service, "_package_list", lambda: [{
        "id": "p30", "label": "30 minutes", "minutes": 30, "price_usdc": "$0.15",
    }])

    tools = asyncio.run(mcp_service.build_server().list_tools())
    assert {tool.name for tool in tools} == {
        "list_voice_packages",
        "get_voice_order_status",
        "get_voice_redeem_code",
        "purchase_voice_p30",
    }
    purchase_tool = next(tool for tool in tools if tool.name == "purchase_voice_p30")
    assert "ctx" not in purchase_tool.inputSchema.get("properties", {})


def test_mcp_settlement_hook_forwards_verified_receipt(monkeypatch):
    calls = []

    def fake_portal_request(method, path, **kwargs):
        calls.append((method, path, kwargs))
        if len(calls) == 1:
            raise RuntimeError("temporary portal failure")
        return {"ok": True}

    monkeypatch.setattr(mcp_service, "_portal_request", fake_portal_request)
    order_token = mcp_service.ORDER_ID.set("VO" + "A" * 32)
    payment_token = mcp_service.PAYMENT_KEY.set("payment-key")
    context_token = mcp_service.PAYMENT_CONTEXT.set({
        "package_id": "p30",
        "payer": "0x" + "1" * 40,
        "nonce": "0x" + "2" * 64,
        "network": "eip155:84532",
        "asset": "0x" + "3" * 40,
        "amount": "150000",
    })
    settlement_context = SimpleNamespace(
        settlement=SimpleNamespace(
            success=True,
            transaction="0x" + "4" * 64,
            network="eip155:84532",
            payer="0x" + "1" * 40,
            amount="150000",
        ),
        payment_requirements=SimpleNamespace(asset="0x" + "3" * 40),
    )
    try:
        asyncio.run(mcp_service._after_settlement(settlement_context))
    finally:
        mcp_service.ORDER_ID.reset(order_token)
        mcp_service.PAYMENT_KEY.reset(payment_token)
        mcp_service.PAYMENT_CONTEXT.reset(context_token)

    assert len(calls) == 2
    method, path, kwargs = calls[-1]
    assert method == "POST"
    assert path == "/api/internal/x402-mcp/settle"
    assert kwargs["payload"]["order_id"] == "VO" + "A" * 32
    assert kwargs["payload"]["receipt"] == {
        "success": True,
        "transaction": "0x" + "4" * 64,
        "network": "eip155:84532",
        "payer": "0x" + "1" * 40,
        "asset": "0x" + "3" * 40,
        "amount": "150000",
        "payment_key": "payment-key",
    }
