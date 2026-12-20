"""x402-protected MCP tools for SecureDM voice top-ups."""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import voice_x402  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402
from mcp.server.transport_security import TransportSecuritySettings  # noqa: E402
from x402.mcp import PaymentWrapperHooks, create_payment_wrapper  # noqa: E402

logger = logging.getLogger("securedm.voice_x402_mcp")
PORTAL_URL = os.environ.get(
    "VOICE_X402_MCP_PORTAL_URL", "http://127.0.0.1:18821"
).rstrip("/")
PUBLIC_URL = os.environ.get(
    "VOICE_X402_MCP_PUBLIC_URL", "https://www.babelspan.com/voice-pay/mcp"
).strip()
INTERNAL_TOKEN = os.environ.get("VOICE_X402_MCP_INTERNAL_TOKEN", "").strip()
HOST = os.environ.get("VOICE_X402_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("VOICE_X402_MCP_PORT", "18822"))
PAYMENT_CONTEXT: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "securedm_x402_payment_context", default=None
)
ORDER_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "securedm_x402_order_id", default=None
)
PAYMENT_KEY: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "securedm_x402_payment_key", default=None
)
_TOOL_PACKAGES: dict[str, dict[str, Any]] = {}


def _portal_request(
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    access_key: str = "",
    timeout: float = 8,
) -> dict[str, Any]:
    if not INTERNAL_TOKEN:
        raise RuntimeError("MCP internal token is not configured")
    headers = {
        "Accept": "application/json",
        "X-Portal-Internal-Token": INTERNAL_TOKEN,
    }
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if access_key:
        headers["X-Order-Access"] = access_key
    request = urllib.request.Request(
        PORTAL_URL + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        try:
            result = json.loads(error.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RuntimeError(f"portal returned HTTP {error.code}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("portal returned invalid JSON") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise RuntimeError("voice portal is unavailable") from error
    if not isinstance(result, dict):
        raise RuntimeError("voice portal returned an invalid response")
    return result


def _package_list() -> list[dict[str, Any]]:
    response = _portal_request("GET", "/api/internal/x402-mcp/packages")
    if not response.get("ok"):
        raise RuntimeError(f"voice packages unavailable: {response.get('error', 'unknown')}")
    packages = response.get("packages")
    if not isinstance(packages, list):
        raise RuntimeError("voice portal returned invalid package data")
    return [package for package in packages if isinstance(package, dict)]


def _before_execution(context: Any) -> bool:
    package = _TOOL_PACKAGES.get(str(context.tool_name))
    payload = getattr(context.payment_payload, "payload", None)
    if not package or not isinstance(payload, dict):
        return False
    authorization = payload.get("authorization")
    if not isinstance(authorization, dict):
        return False
    payer = str(authorization.get("from") or "").strip()
    nonce = str(authorization.get("nonce") or "").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", payer):
        return False
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", nonce):
        return False
    requirements = context.payment_requirements
    PAYMENT_CONTEXT.set({
        "package_id": str(package["id"]),
        "payer": payer,
        "nonce": nonce,
        "network": str(requirements.network),
        "asset": str(requirements.asset),
        "amount": str(requirements.amount),
    })
    ORDER_ID.set(None)
    PAYMENT_KEY.set(None)
    return True


async def _after_settlement(context: Any) -> None:
    order_id = ORDER_ID.get()
    payment_key = PAYMENT_KEY.get()
    payment = PAYMENT_CONTEXT.get()
    if not order_id or not payment_key or not payment:
        logger.error("settled MCP payment has no matching pending order context")
        return
    settlement = context.settlement
    receipt = {
        "success": bool(getattr(settlement, "success", False)),
        "transaction": str(getattr(settlement, "transaction", "") or ""),
        "network": str(getattr(settlement, "network", "") or ""),
        "payer": str(getattr(settlement, "payer", "") or ""),
        "asset": str(context.payment_requirements.asset),
        "amount": str(getattr(settlement, "amount", "") or ""),
        "payment_key": payment_key,
    }
    for attempt in range(3):
        try:
            result = await asyncio.to_thread(
                _portal_request,
                "POST",
                "/api/internal/x402-mcp/settle",
                payload={"order_id": order_id, "receipt": receipt},
                timeout=4,
            )
        except RuntimeError as error:
            if attempt < 2:
                await asyncio.sleep(0.25 * (2**attempt))
                continue
            logger.error("could not finalize settled MCP order %s: %s", order_id, error)
            return
        if result.get("ok"):
            return
        logger.error(
            "could not finalize settled MCP order %s: %s",
            order_id,
            result.get("error", "unknown"),
        )
        return


def _valid_order_credentials(order_id: str, access_key: str) -> bool:
    return bool(
        re.fullmatch(r"VO[A-F0-9]{32}", order_id.strip().upper())
        and re.fullmatch(r"[A-Za-z0-9_-]{40,64}", access_key.strip())
    )


def _register_paid_package(mcp: FastMCP, gateway: voice_x402.Gateway, package: dict[str, Any]) -> None:
    package_id = str(package.get("id") or "")
    price = str(package.get("price_usdc") or "")
    minutes = int(package.get("minutes") or 0)
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", package_id)
        or minutes <= 0
    ):
        raise RuntimeError("voice portal contains an invalid MCP package")
    tool_name = f"purchase_voice_{package_id}"
    requirements, resource = gateway.requirements(price, PUBLIC_URL, package_id)
    _TOOL_PACKAGES[tool_name] = package
    paid = create_payment_wrapper(
        gateway._server,
        accepts=[requirements],
        resource=resource,
        hooks=PaymentWrapperHooks(
            on_before_execution=_before_execution,
            on_after_settlement=_after_settlement,
        ),
    )

    async def purchase() -> str:
        payment = PAYMENT_CONTEXT.get()
        if not payment or payment.get("package_id") != package_id:
            raise RuntimeError("verified x402 payment context is missing")
        response = await asyncio.to_thread(
            _portal_request,
            "POST",
            "/api/internal/x402-mcp/order",
            payload={"package_id": package_id, "payment": payment},
        )
        if not response.get("ok"):
            raise RuntimeError(f"top-up order rejected: {response.get('error', 'unknown')}")
        order = response.get("order")
        if not isinstance(order, dict):
            raise RuntimeError("voice portal returned an invalid order")
        ORDER_ID.set(str(order.get("id") or ""))
        PAYMENT_KEY.set(str(response.get("payment_key") or ""))
        return json.dumps({
            "message": "x402 settlement completed; check status before redeeming",
            "package_id": package_id,
            "minutes": minutes,
            "price_usdc": price,
            "network": voice_x402.NETWORK,
            "order_id": order.get("id"),
            "access_key": response.get("access_secret"),
            "next_tool": "get_voice_order_status",
        }, ensure_ascii=False)

    purchase.__name__ = tool_name
    wrapped = paid(purchase)
    mcp.tool(
        name=tool_name,
        description=(
            f"Buy {minutes} SecureDM voice minutes for {price} USDC on Base Sepolia. "
            "Requires an x402-capable client and wallet approval."
        ),
    )(wrapped)


def build_server() -> FastMCP:
    if not voice_x402.enabled():
        raise RuntimeError("Base Sepolia x402 payments are disabled")
    if not INTERNAL_TOKEN:
        raise RuntimeError("VOICE_X402_MCP_INTERNAL_TOKEN is not configured")
    _TOOL_PACKAGES.clear()
    gateway = voice_x402.Gateway()
    mcp = FastMCP(
        "SecureDM Voice Payments",
        instructions=(
            "Testnet-only SecureDM voice top-ups. Payment is Base Sepolia USDC; "
            "never provide seed phrases or private keys to these tools."
        ),
        host=HOST,
        port=PORT,
        streamable_http_path="/mcp",
        stateless_http=True,
        log_level="WARNING",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=[
                "https://www.babelspan.com",
                "http://127.0.0.1:*",
                "http://localhost:*",
            ],
        ),
    )

    @mcp.tool(description="List voice top-up packages and the testnet asset/network.")
    async def list_voice_packages() -> str:
        response = await asyncio.to_thread(
            _portal_request, "GET", "/api/internal/x402-mcp/packages"
        )
        if not response.get("ok"):
            raise RuntimeError(f"voice packages unavailable: {response.get('error', 'unknown')}")
        return json.dumps(response, ensure_ascii=False)

    @mcp.tool(description="Check an order using its private access key; does not return the redeem code.")
    async def get_voice_order_status(order_id: str, access_key: str) -> str:
        order_id = order_id.strip().upper()
        access_key = access_key.strip()
        if not _valid_order_credentials(order_id, access_key):
            raise ValueError("invalid order credentials")
        query = urllib.parse.urlencode({"id": order_id})
        response = await asyncio.to_thread(
            _portal_request,
            "GET",
            f"/api/internal/x402-mcp/order?{query}",
            access_key=access_key,
        )
        return json.dumps(response, ensure_ascii=False)

    @mcp.tool(description="Retrieve a settled order's voice redeem code using its private access key.")
    async def get_voice_redeem_code(order_id: str, access_key: str) -> str:
        order_id = order_id.strip().upper()
        access_key = access_key.strip()
        if not _valid_order_credentials(order_id, access_key):
            raise ValueError("invalid order credentials")
        query = urllib.parse.urlencode({"id": order_id, "code": "1"})
        response = await asyncio.to_thread(
            _portal_request,
            "GET",
            f"/api/internal/x402-mcp/order?{query}",
            access_key=access_key,
        )
        return json.dumps(response, ensure_ascii=False)

    packages = _package_list()
    if not packages:
        raise RuntimeError("voice portal has no enabled USDC packages")
    for package in packages:
        _register_paid_package(mcp, gateway, package)
    return mcp


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    server = build_server()
    logger.warning("SecureDM x402 MCP listening on %s:%s/mcp", HOST, PORT)
    server.run(transport="streamable-http")


if __name__ == "__main__":
    main()
