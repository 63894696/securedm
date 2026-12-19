"""Base Sepolia x402 exact payment adapter for the voice top-up portal."""

from __future__ import annotations

import os
import re
from typing import Any

NETWORK = "eip155:84532"
DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator"
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def enabled() -> bool:
    requested = (os.environ.get("VOICE_X402_ENABLED", "") or "").strip().lower()
    pay_to = (os.environ.get("VOICE_X402_PAY_TO", "") or "").strip()
    return requested in ("1", "true", "yes", "on") and bool(_ADDRESS_RE.fullmatch(pay_to))


def configuration_error() -> str:
    if not enabled():
        if (os.environ.get("VOICE_X402_ENABLED", "") or "").strip().lower() not in ("1", "true", "yes", "on"):
            return "Base Sepolia x402 未启用"
        return "VOICE_X402_PAY_TO 必须是有效的 EVM 地址"
    return ""


class Gateway:
    def __init__(self) -> None:
        from x402.http import FacilitatorConfig, HTTPFacilitatorClientSync
        from x402.mechanisms.evm.exact import ExactEvmServerScheme
        from x402.server import x402ResourceServerSync

        facilitator_url = (
            os.environ.get("VOICE_X402_FACILITATOR_URL", "").strip()
            or DEFAULT_FACILITATOR_URL
        )
        facilitator = HTTPFacilitatorClientSync(FacilitatorConfig(url=facilitator_url))
        server = x402ResourceServerSync(facilitator)
        server.register(NETWORK, ExactEvmServerScheme())
        server.initialize()
        self._server = server

    def requirements(self, price: str, resource_url: str, package_id: str) -> tuple[Any, Any]:
        from x402.schemas import ResourceConfig, ResourceInfo

        pay_to = (os.environ.get("VOICE_X402_PAY_TO", "") or "").strip()
        config = ResourceConfig(
            scheme="exact",
            network=NETWORK,
            payTo=pay_to,
            price=price,
        )
        requirements = self._server.build_payment_requirements(config)
        exact = [r for r in requirements if r.network == NETWORK and r.scheme == "exact"]
        if len(exact) != 1:
            raise RuntimeError("facilitator did not provide one Base Sepolia exact requirement")
        resource = ResourceInfo(
            url=resource_url,
            description=f"SecureDM voice package {package_id}",
            serviceName="SecureDM",
            tags=["voice", "top-up"],
        )
        return exact[0], resource

    def challenge(self, requirements: Any, resource: Any, error: str | None = None) -> tuple[dict[str, Any], str]:
        from x402.http import encode_payment_required_header

        response = self._server.create_payment_required_response(
            [requirements],
            resource=resource,
            error=error,
        )
        return (
            response.model_dump(mode="json", by_alias=True, exclude_none=True),
            encode_payment_required_header(response),
        )

    @staticmethod
    def decode_payment(header: str) -> Any:
        from x402.http import decode_payment_signature_header

        return decode_payment_signature_header(header)

    def verify(self, payment: Any, requirements: Any) -> Any:
        return self._server.verify_payment(payment, requirements)

    def settle(self, payment: Any, requirements: Any) -> Any:
        return self._server.settle_payment(payment, requirements)

    @staticmethod
    def settlement_header(response: Any) -> str:
        from x402.http import encode_payment_response_header

        return encode_payment_response_header(response)
