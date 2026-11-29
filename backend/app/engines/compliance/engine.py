"""Maps security rules and findings to CIS, NIST, ISO 27001, SOC 2, PCI DSS, and GDPR controls."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.models import (
    ComplianceAssessment,
    ComplianceControl,
    ComplianceFramework,
    Finding,
    RuleExecution,
)

FRAMEWORK_SPECS: list[dict[str, Any]] = [
    {
        "code": "CIS",
        "name": "CIS Cloud Foundations Benchmarks",
        "version": "v3.0 (AWS/Azure/GCP)",
        "description": "Center for Internet Security configuration hardening benchmarks.",
        "controls": [
            ("CIS-IAM-1", "Identity, MFA & Least Privilege", "Identity & Access", ["CS-AWS-IAM-001", "CS-AWS-IAM-002", "CS-AWS-IAM-004", "CS-AWS-IAM-005", "CS-MULTI-IAM-007"]),
            ("CIS-STR-2", "Storage Encryption, Logging & Public Access", "Storage", ["CS-AWS-S3-001", "CS-MULTI-STR-002", "CS-MULTI-STR-003", "CS-AZURE-STR-001", "CS-AZURE-STR-002", "CS-GCP-GCS-001", "CS-GCP-GCS-002"]),
            ("CIS-LOG-3", "Audit Logging & KMS Key Rotation", "Logging & Monitoring", ["CS-MULTI-LOG-001", "CS-AWS-LOG-002", "CS-MULTI-LOG-004"]),
            ("CIS-NET-5", "Network Ingress & Segmentation Controls", "Networking", ["CS-MULTI-NET-001", "CS-MULTI-NET-002", "CS-MULTI-NET-004", "CS-MULTI-NET-006", "CS-AWS-CMP-003"]),
        ],
    },
    {
        "code": "NIST_CSF",
        "name": "NIST Cybersecurity Framework",
        "version": "2.0",
        "description": "NIST CSF Govern, Identify, Protect, Detect, Respond, Recover technical posture mapping.",
        "controls": [
            ("PR.AC", "Identity Management, Authentication & Access Control", "Protect", ["CS-AWS-IAM-001", "CS-AWS-IAM-003", "CS-AWS-IAM-005", "CS-MULTI-NET-001", "CS-MULTI-NET-003"]),
            ("PR.DS", "Data Security & Encryption at Rest", "Protect", ["CS-AWS-S3-001", "CS-MULTI-STR-002", "CS-AZURE-STR-001", "CS-GCP-GCS-001", "CS-MULTI-DB-001"]),
            ("DE.CM", "Continuous Security Monitoring & Logging", "Detect", ["CS-MULTI-STR-003", "CS-MULTI-CMP-004", "CS-MULTI-LOG-001"]),
            ("PR.IP", "Backup & Recovery Readiness", "Protect", ["CS-AWS-S3-004", "CS-MULTI-DB-004"]),
        ],
    },
    {
        "code": "NIST_800_53",
        "name": "NIST SP 800-53",
        "version": "Rev. 5",
        "description": "Security and Privacy Controls for Information Systems and Organizations.",
        "controls": [
            ("AC-3/AC-6", "Access Enforcement & Least Privilege", "Access Control", ["CS-AWS-S3-001", "CS-AWS-IAM-001", "CS-AWS-IAM-002", "CS-AWS-IAM-003", "CS-AWS-IAM-006", "CS-MULTI-IAM-007"]),
            ("IA-2/IA-5", "Identification, Authentication & Credential Lifecycle", "Identification", ["CS-AWS-IAM-004", "CS-AWS-IAM-005", "CS-MULTI-DB-003"]),
            ("SC-7/SC-28", "Boundary Protection & Cryptographic Protection at Rest", "System & Comms", ["CS-MULTI-NET-001", "CS-MULTI-NET-002", "CS-MULTI-NET-003", "CS-MULTI-CMP-001", "CS-MULTI-STR-002", "CS-MULTI-DB-002"]),
            ("AU-2/AU-9", "Audit Events, Integrity & Retention", "Audit & Accountability", ["CS-MULTI-STR-003", "CS-MULTI-LOG-001", "CS-AWS-LOG-002", "CS-MULTI-LOG-003"]),
        ],
    },
    {
        "code": "ISO_27001",
        "name": "ISO/IEC 27001",
        "version": "2022",
        "description": "Annex A technical security control checks.",
        "controls": [
            ("A.5.15", "Access Control", "Organizational", ["CS-AWS-IAM-001", "CS-AWS-IAM-003", "CS-MULTI-IAM-007"]),
            ("A.8.3/A.8.5", "Information Access Restriction & Secure Auth", "Technological", ["CS-AWS-S3-001", "CS-AWS-IAM-005", "CS-AZURE-STR-001", "CS-GCP-GCS-001"]),
            ("A.8.15/A.8.20", "Logging & Network Security", "Technological", ["CS-MULTI-LOG-001", "CS-MULTI-NET-001", "CS-MULTI-NET-004"]),
            ("A.8.24", "Use of Cryptography", "Technological", ["CS-MULTI-STR-002", "CS-MULTI-DB-002"]),
        ],
    },
    {
        "code": "SOC2",
        "name": "SOC 2 Trust Services Criteria",
        "version": "2017 / 2022",
        "description": "Security & Availability Trust Services Criteria technical evidence.",
        "controls": [
            ("CC6.1/CC6.3", "Logical Access Security & Role-Based Authorization", "Common Criteria", ["CS-AWS-S3-001", "CS-AWS-IAM-001", "CS-AWS-IAM-002", "CS-AWS-IAM-005"]),
            ("CC6.6/CC6.7", "Network Boundary & Transmission/Storage Encryption", "Common Criteria", ["CS-MULTI-NET-002", "CS-MULTI-NET-005", "CS-AWS-CMP-003", "CS-MULTI-STR-002"]),
            ("CC7.1/CC7.2", "System Monitoring & Anomaly Detection", "Common Criteria", ["CS-MULTI-STR-003", "CS-MULTI-CMP-004", "CS-MULTI-LOG-001", "CS-MULTI-LOG-003"]),
            ("A1.2", "Data Backup & Recovery Availability", "Availability", ["CS-AWS-S3-004", "CS-MULTI-DB-004"]),
        ],
    },
    {
        "code": "PCI_DSS",
        "name": "PCI DSS",
        "version": "v4.0",
        "description": "Payment Card Industry Data Security Standard technical checks.",
        "controls": [
            ("Req-1", "Install and Maintain Network Security Controls", "Network", ["CS-MULTI-NET-001", "CS-MULTI-NET-002", "CS-MULTI-NET-003", "CS-MULTI-NET-006", "CS-MULTI-DB-001"]),
            ("Req-3/4", "Protect Stored Account Data & Encrypt Transmissions", "Data Protection", ["CS-MULTI-STR-002", "CS-AZURE-STR-002", "CS-MULTI-DB-002", "CS-MULTI-LOG-004"]),
            ("Req-7/8", "Restrict Access & Authenticate Users", "Access", ["CS-AWS-S3-001", "CS-AWS-IAM-001", "CS-AWS-IAM-004", "CS-AWS-IAM-005"]),
            ("Req-10", "Log and Monitor All Access to System Components", "Logging", ["CS-MULTI-STR-003", "CS-MULTI-LOG-001", "CS-AWS-LOG-002", "CS-MULTI-LOG-003"]),
        ],
    },
    {
        "code": "GDPR",
        "name": "GDPR Technical Security Controls",
        "version": "Article 32",
        "description": "Technical measures for confidentiality, integrity, and encryption of personal data.",
        "controls": [
            ("Art.32-Enc", "Encryption of Stored Personal Data", "Confidentiality", ["CS-MULTI-STR-002", "CS-MULTI-CMP-001", "CS-MULTI-DB-002"]),
            ("Art.32-Exp", "Prevention of Unauthorized Public Data Exposure", "Access Control", ["CS-AWS-S3-001", "CS-AZURE-STR-001", "CS-GCP-GCS-001", "CS-MULTI-NET-003", "CS-MULTI-DB-001"]),
            ("Art.32-Res", "Ongoing Confidentiality, Integrity & Availability", "Resilience", ["CS-MULTI-LOG-001", "CS-MULTI-DB-004"]),
        ],
    },
]


async def ensure_compliance_frameworks_seeded(db: AsyncSession) -> list[ComplianceFramework]:
    existing = {
        fw.code: fw
        for fw in (await db.execute(select(ComplianceFramework))).scalars().all()
    }
    frameworks: list[ComplianceFramework] = []
    for spec in FRAMEWORK_SPECS:
        fw = existing.get(spec["code"])
        if fw is None:
            fw = ComplianceFramework(
                code=spec["code"],
                name=spec["name"],
                version=spec["version"],
                description=spec["description"],
            )
            db.add(fw)
            await db.flush()
            for code, title, domain, mapped_rules in spec["controls"]:
                db.add(
                    ComplianceControl(
                        framework_id=fw.id,
                        control_code=code,
                        title=title,
                        description=f"{spec['name']} control {code}: {title}.",
                        domain=domain,
                        mapped_rule_codes=mapped_rules,
                        remediation_guidance=f"Resolve all open findings mapped to rules {', '.join(mapped_rules)}.",
                    )
                )
        frameworks.append(fw)
    await db.flush()
    return frameworks


class ComplianceEngine:
    """Assesses technical compliance posture against actual findings and rule executions."""

    async def assess_framework(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        framework_code: str,
        cloud_account_id: uuid.UUID | None = None,
    ) -> ComplianceAssessment:
        await ensure_compliance_frameworks_seeded(db)
        fw = (
            await db.execute(
                select(ComplianceFramework).where(
                    ComplianceFramework.code == framework_code.upper()
                )
            )
        ).scalar_one_or_none()
        if fw is None:
            raise ValueError(f"Unknown compliance framework: {framework_code}")

        controls = (
            await db.execute(
                select(ComplianceControl).where(ComplianceControl.framework_id == fw.id)
            )
        ).scalars().all()

        f_stmt = select(Finding).where(
            Finding.organization_id == organization_id,
            Finding.status == "open",
        )
        re_stmt = select(RuleExecution).where(
            RuleExecution.organization_id == organization_id
        )
        if cloud_account_id:
            f_stmt = f_stmt.where(Finding.cloud_account_id == cloud_account_id)
            re_stmt = re_stmt.where(RuleExecution.cloud_account_id == cloud_account_id)

        open_findings = (await db.execute(f_stmt)).scalars().all()
        executions = (await db.execute(re_stmt)).scalars().all()

        findings_by_rule: dict[str, list[Finding]] = {}
        for f in open_findings:
            findings_by_rule.setdefault(f.rule_code, []).append(f)

        exec_rules = {e.rule_code for e in executions}

        passed = 0
        failed = 0
        partial = 0
        not_assessed = 0
        control_results: list[dict[str, Any]] = []

        for ctrl in controls:
            mapped = ctrl.mapped_rule_codes or []
            matched_findings: list[Finding] = []
            assessed_rules = [rc for rc in mapped if rc in exec_rules or rc in findings_by_rule]
            for rc in mapped:
                matched_findings.extend(findings_by_rule.get(rc, []))

            if not assessed_rules:
                status = "not_assessed"
                not_assessed += 1
            elif len(matched_findings) == 0:
                status = "passed"
                passed += 1
            elif len(assessed_rules) > len({f.rule_code for f in matched_findings}):
                status = "partial"
                partial += 1
            else:
                status = "failed"
                failed += 1

            control_results.append(
                {
                    "control_code": ctrl.control_code,
                    "title": ctrl.title,
                    "domain": ctrl.domain,
                    "status": status,
                    "mapped_rules": mapped,
                    "assessed_rules_count": len(assessed_rules),
                    "open_findings_count": len(matched_findings),
                    "open_finding_ids": [str(f.id) for f in matched_findings[:20]],
                    "remediation_guidance": ctrl.remediation_guidance,
                }
            )

        assessed_total = passed + failed + partial
        overall_score = (
            round(((passed + 0.5 * partial) / assessed_total) * 100.0, 2)
            if assessed_total > 0
            else 0.0
        )

        assessment = ComplianceAssessment(
            organization_id=organization_id,
            framework_id=fw.id,
            cloud_account_id=cloud_account_id,
            assessed_at=utcnow(),
            overall_score=overall_score,
            passed_controls=passed,
            failed_controls=failed,
            partial_controls=partial,
            not_assessed_controls=not_assessed,
            control_results_json=control_results,
            disclaimer=(
                "Technical control evaluation derived from automated cloud asset configuration "
                "and rule execution evidence; it does not constitute formal legal or regulatory certification."
            ),
        )
        db.add(assessment)
        await db.flush()
        return assessment
