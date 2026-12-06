"""Detection rule runner executing Python built-in rules, AST custom rules, and OPA/Rego rules."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.models import (
    CloudAccount,
    CloudResource,
    Finding,
    FindingEvidence,
    RuleExecution,
    SecurityRule,
)
from app.engines.detection.ast_eval import evaluate_ast
from app.engines.detection.catalog import BUILTIN_RULES, BUILTIN_RULES_BY_CODE
from app.engines.detection.opa_client import OPAClient
from app.engines.scoring.engine import (
    CRITICALITY_NUMERIC,
    calculate_asset_risk_score,
    calculate_finding_risk_score,
)


@dataclass(slots=True)
class DetectionRunSummary:
    scan_id: uuid.UUID
    rules_evaluated: int
    passed_checks: int
    failed_checks: int
    findings_open: int
    findings_resolved: int


def _fingerprint(cloud_account_id: uuid.UUID, rule_code: str, resource_external_id: str) -> str:
    raw = f"{cloud_account_id}:{rule_code}:{resource_external_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def ensure_builtin_rules_seeded(db: AsyncSession) -> dict[str, SecurityRule]:
    """Ensure all built-in rules exist in `security_rules` table and return code->row map."""
    existing = (
        await db.execute(select(SecurityRule).where(SecurityRule.organization_id.is_(None)))
    ).scalars().all()
    by_code = {r.rule_code: r for r in existing}
    for spec in BUILTIN_RULES:
        if spec.rule_code not in by_code:
            row = SecurityRule(
                organization_id=None,
                rule_code=spec.rule_code,
                name=spec.name,
                description=spec.description,
                provider=spec.provider,
                affected_resource_types=spec.affected_resource_types,
                risk_category=spec.risk_category,
                severity=spec.severity,
                evaluation_mode="builtin",
                rego_package=spec.rego_package,
                remediation_instructions=spec.remediation_instructions,
                remediation_action_type=spec.remediation_action_type,
                standards_mappings=spec.standards_mappings,
                is_builtin=True,
                enabled=True,
            )
            db.add(row)
            by_code[spec.rule_code] = row
    await db.flush()
    return by_code


class DetectionEngine:
    """Executes deterministic built-in, AST custom, and Rego rules against discovered assets."""

    def __init__(self, opa_client: OPAClient | None = None) -> None:
        self._opa = opa_client or OPAClient()

    async def evaluate_account(
        self,
        db: AsyncSession,
        account: CloudAccount,
        resources: list[CloudResource],
        *,
        scoring_weights: dict[str, float] | None = None,
        threat_intel_hits_by_resource: dict[str, float] | None = None,
    ) -> DetectionRunSummary:
        scan_id = uuid.uuid4()
        now = utcnow()
        builtin_rows = await ensure_builtin_rules_seeded(db)

        custom_rows = (
            await db.execute(
                select(SecurityRule).where(
                    SecurityRule.organization_id == account.organization_id,
                    SecurityRule.enabled.is_(True),
                )
            )
        ).scalars().all()

        all_rules: list[SecurityRule] = [
            r for r in builtin_rows.values() if r.enabled
        ] + list(custom_rows)

        ti_map = threat_intel_hits_by_resource or {}
        existing_findings = (
            await db.execute(
                select(Finding).where(
                    Finding.cloud_account_id == account.id,
                    Finding.source == "detection_engine",
                )
            )
        ).scalars().all()
        findings_by_fp = {f.fingerprint: f for f in existing_findings}

        passed_checks = 0
        failed_checks = 0
        total_evals = 0
        triggered_fps: set[str] = set()
        asset_finding_scores: dict[uuid.UUID, list[float]] = {r.id: [] for r in resources}

        for res in resources:
            if res.is_deleted:
                continue
            res_doc = {
                "external_id": res.external_id,
                "name": res.name,
                "provider": res.provider,
                "region": res.region,
                "resource_type": res.resource_type,
                "is_public": res.is_public,
                "criticality": res.criticality,
                "configuration": res.configuration,
            }

            allowed_providers = (
                ("multi", "demo", "aws") if res.provider == "demo" else ("multi", res.provider)
            )
            for rule in all_rules:
                if rule.provider not in allowed_providers:
                    continue
                if res.resource_type not in (rule.affected_resource_types or []):
                    continue

                total_evals += 1
                t0 = time.perf_counter()
                violated = False
                evidence_payload: dict[str, Any] = {}
                error_msg: str | None = None
                outcome = "passed"

                try:
                    spec = BUILTIN_RULES_BY_CODE.get(rule.rule_code)
                    if spec is not None and rule.evaluation_mode == "builtin":
                        violated, evidence_payload = spec.evaluator(res_doc)
                    elif rule.evaluation_mode == "rego" and (rule.rego_package or rule.rego_policy):
                        violated, msgs, evaluator_used = await self._opa.evaluate_package(
                            rule.rego_package or "cloudsentinel.custom",
                            res_doc,
                            rego_source=rule.rego_policy,
                        )
                        evidence_payload = {"rego_messages": msgs, "evaluator": evaluator_used}
                    elif rule.condition_ast:
                        violated = evaluate_ast(rule.condition_ast, res_doc)
                        evidence_payload = {
                            "matched_ast": rule.condition_ast,
                            "configuration_excerpt": res.configuration,
                        }
                    outcome = "failed" if violated else "passed"
                except Exception as exc:
                    outcome = "error"
                    error_msg = str(exc)

                dur_ms = int((time.perf_counter() - t0) * 1000)
                db.add(
                    RuleExecution(
                        organization_id=account.organization_id,
                        scan_id=scan_id,
                        cloud_account_id=account.id,
                        resource_id=res.id,
                        rule_id=rule.id,
                        rule_code=rule.rule_code,
                        outcome=outcome,
                        duration_ms=dur_ms,
                        error_message=error_msg,
                        evaluated_at=now,
                    )
                )

                if outcome == "passed":
                    passed_checks += 1
                elif outcome == "failed":
                    failed_checks += 1
                    fp = _fingerprint(account.id, rule.rule_code, res.external_id)
                    triggered_fps.add(fp)

                    spec = BUILTIN_RULES_BY_CODE.get(rule.rule_code)
                    ti_ctx = ti_map.get(res.external_id, 0.0)
                    crit_val = CRITICALITY_NUMERIC.get(res.criticality, 0.55)
                    score_res = calculate_finding_risk_score(
                        base_severity=rule.severity,
                        exploitability=spec.exploitability if spec else 0.65,
                        exposure_level=1.0 if res.is_public else (spec.exposure_level if spec else 0.4),
                        asset_criticality=crit_val,
                        privilege_impact=spec.privilege_impact if spec else 0.5,
                        data_sensitivity=spec.data_sensitivity if spec else 0.5,
                        threat_intel_context=ti_ctx,
                        confidence=0.95,
                        business_impact=spec.business_impact if spec else 0.6,
                        custom_weights=scoring_weights,
                    )

                    existing_f = findings_by_fp.get(fp)
                    if existing_f is None:
                        finding = Finding(
                            organization_id=account.organization_id,
                            cloud_account_id=account.id,
                            resource_id=res.id,
                            rule_id=rule.id,
                            rule_code=rule.rule_code,
                            fingerprint=fp,
                            source="detection_engine",
                            provider=res.provider,
                            region=res.region,
                            title=f"{rule.name} on {res.name}",
                            description=rule.description,
                            risk_category=rule.risk_category,
                            severity=score_res.severity,
                            status="open",
                            risk_score=score_res.risk_score,
                            exploitability=score_res.scoring_breakdown["factors"]["exploitability"],
                            exposure_level=score_res.scoring_breakdown["factors"]["exposure_level"],
                            asset_criticality=score_res.scoring_breakdown["factors"]["asset_criticality"],
                            privilege_impact=score_res.scoring_breakdown["factors"]["privilege_impact"],
                            data_sensitivity=score_res.scoring_breakdown["factors"]["data_sensitivity"],
                            threat_intel_context=score_res.scoring_breakdown["factors"]["threat_intel_context"],
                            confidence=0.95,
                            business_impact=score_res.scoring_breakdown["factors"]["business_impact"],
                            scoring_breakdown=score_res.scoring_breakdown,
                            remediation_instructions=rule.remediation_instructions,
                            remediation_action_type=rule.remediation_action_type,
                            standards_mappings=rule.standards_mappings,
                            first_detected_at=now,
                            last_observed_at=now,
                        )
                        db.add(finding)
                        await db.flush()
                        db.add(
                            FindingEvidence(
                                organization_id=account.organization_id,
                                finding_id=finding.id,
                                evidence_type="configuration_snapshot",
                                summary=f"Rule {rule.rule_code} detected non-compliant configuration on {res.external_id}",
                                payload_json={
                                    "resource_external_id": res.external_id,
                                    "evidence": evidence_payload,
                                },
                                collected_at=now,
                            )
                        )
                        findings_by_fp[fp] = finding
                    else:
                        existing_f.last_observed_at = now
                        existing_f.risk_score = score_res.risk_score
                        existing_f.severity = score_res.severity
                        existing_f.scoring_breakdown = score_res.scoring_breakdown
                        if existing_f.status == "resolved":
                            existing_f.status = "open"
                            existing_f.resolved_at = None

                    if findings_by_fp[fp].status == "open":
                        asset_finding_scores[res.id].append(score_res.risk_score)

        # Auto-resolve previously open findings whose resource was checked and now passes
        resolved_count = 0
        evaluated_resource_ids = {r.id for r in resources if not r.is_deleted}
        for fp, finding in findings_by_fp.items():
            if (
                finding.status == "open"
                and finding.resource_id in evaluated_resource_ids
                and fp not in triggered_fps
            ):
                finding.status = "resolved"
                finding.resolved_at = now
                resolved_count += 1

        # Update each resource's risk score and security status
        for res in resources:
            if res.is_deleted:
                continue
            r_score, r_status = calculate_asset_risk_score(
                asset_finding_scores.get(res.id, []), is_public=res.is_public
            )
            res.risk_score = r_score
            res.security_status = r_status

        await db.flush()
        open_count = sum(1 for f in findings_by_fp.values() if f.status == "open")
        return DetectionRunSummary(
            scan_id=scan_id,
            rules_evaluated=total_evals,
            passed_checks=passed_checks,
            failed_checks=failed_checks,
            findings_open=open_count,
            findings_resolved=resolved_count,
        )
