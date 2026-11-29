"""OPA / Rego policy evaluation client with deterministic local Rego evaluator fallback."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class OPAClient:
    """Evaluates Rego policies against an OPA server or deterministic embedded fallback."""

    def __init__(self, opa_url: str | None = None, timeout: float | None = None) -> None:
        cfg = get_settings()
        self._opa_url = (opa_url or cfg.opa_url).rstrip("/")
        self._timeout = timeout or cfg.opa_timeout_seconds

    async def evaluate_package(
        self,
        package_path: str,
        input_doc: dict[str, Any],
        rego_source: str | None = None,
    ) -> tuple[bool, list[str], str]:
        """Query OPA `/v1/data/<package_path>`.

        Returns `(violated, messages, evaluator_used)`.
        """
        data_path = package_path.replace(".", "/")
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._opa_url}/v1/data/{data_path}",
                    json={"input": input_doc},
                )
                if resp.status_code == 200:
                    result = resp.json().get("result", {})
                    deny_msgs = result.get("deny") or []
                    if isinstance(deny_msgs, list) and deny_msgs:
                        return True, [str(m) for m in deny_msgs], "opa_server"
                    if result.get("violated") is True:
                        return True, ["Rego policy violation detected"], "opa_server"
                    return False, [], "opa_server"
        except httpx.HTTPError:
            pass

        # Deterministic embedded Rego evaluator fallback for offline/unit testing
        msgs = self._embedded_rego_evaluate(package_path, input_doc, rego_source)
        return len(msgs) > 0, msgs, "embedded_rego_fallback"

    @staticmethod
    def _embedded_rego_evaluate(
        package_path: str, input_doc: dict[str, Any], rego_source: str | None = None
    ) -> list[str]:
        rtype = input_doc.get("resource_type")
        cfg = input_doc.get("configuration", {})
        name = input_doc.get("name", input_doc.get("external_id", "resource"))
        msgs: list[str] = []

        if package_path == "cloudsentinel.storage" and rtype == "storage_bucket":
            if input_doc.get("is_public"):
                msgs.append(f"Storage bucket '{name}' permits public network or anonymous access")
            if cfg.get("encryption_enabled") is False:
                msgs.append(f"Storage bucket '{name}' does not enforce server-side encryption")
            if cfg.get("logging_enabled") is False:
                msgs.append(f"Storage bucket '{name}' has access logging disabled")
        elif package_path == "cloudsentinel.iam":
            if rtype == "iam_user" and cfg.get("has_console_access") and not cfg.get("mfa_enabled"):
                msgs.append(f"IAM console user '{name}' does not have MFA enabled")
            if rtype == "iam_role":
                for stmt in cfg.get("trust_policy", {}).get("Statement", []):
                    if stmt.get("Effect") == "Allow" and stmt.get("Principal") == "*" and not stmt.get("Condition"):
                        msgs.append(f"IAM role '{name}' allows public assumption without a Condition")
        elif package_path == "cloudsentinel.network" and rtype in ("security_group", "firewall"):
            sensitive = {22, 3389, 3306, 5432, 1433, 27017, 6379}
            for rule in cfg.get("ingress_rules", []):
                cidrs = set(rule.get("cidrs", []))
                if cidrs.intersection({"0.0.0.0/0", "::/0"}):
                    fp = rule.get("from_port")
                    tp = rule.get("to_port")
                    if fp is not None and tp is not None:
                        for port in sensitive:
                            if fp <= port <= tp:
                                msgs.append(f"Network policy '{name}' exposes sensitive port {port} to public CIDR")
        elif package_path == "cloudsentinel.compute":
            if rtype == "vm" and input_doc.get("provider") == "aws" and cfg.get("imdsv2_required") is False:
                msgs.append(f"EC2 instance '{name}' permits unrestricted IMDSv1 metadata access")
            if rtype == "block_volume" and cfg.get("encrypted") is False:
                msgs.append(f"Block volume '{name}' is not encrypted at rest")
        elif package_path == "cloudsentinel.database" and rtype == "database":
            if cfg.get("publicly_accessible"):
                msgs.append(f"Database '{name}' is publicly accessible")
            if cfg.get("storage_encrypted") is False:
                msgs.append(f"Database '{name}' does not have storage encryption enabled")
        elif package_path == "cloudsentinel.logging":
            if rtype == "audit_logging" and cfg.get("logging_enabled") is False:
                msgs.append(f"Audit logging '{name}' is disabled")
            if rtype == "encryption_key" and cfg.get("rotation_enabled") is False:
                msgs.append(f"Customer managed key '{name}' has automatic key rotation disabled")
        elif rego_source:
            # Generic custom Rego fallback parser for simple equality checks in custom rules
            if "is_public == true" in rego_source and input_doc.get("is_public") is True:
                msgs.append(f"Custom Rego rule flagged public exposure on '{name}'")
        return msgs
