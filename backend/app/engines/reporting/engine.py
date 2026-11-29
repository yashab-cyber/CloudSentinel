"""Generates PDF and CSV security posture, compliance, threat, and incident reports."""

from __future__ import annotations

import csv
import io
import uuid
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.storage import get_object_storage
from app.db.base import utcnow
from app.db.models import (
    CloudAccount,
    CloudEvent,
    CloudResource,
    ComplianceAssessment,
    Finding,
    Incident,
    RemediationAction,
    Report,
)
from app.engines.scoring.engine import calculate_posture_score


class ReportingEngine:
    """Builds exportable PDF and CSV reports exclusively from stored tenant records."""

    async def generate_report(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        created_by_id: uuid.UUID | None,
        report_type: str,
        title: str,
        fmt: str,
        filters: dict[str, Any] | None = None,
    ) -> Report:
        fmt_clean = fmt.lower()
        if fmt_clean not in ("pdf", "csv"):
            raise ValueError("Report format must be 'pdf' or 'csv'")

        filters = filters or {}
        now = utcnow()

        headers, rows, summary_lines = await self._collect_report_data(
            db, organization_id=organization_id, report_type=report_type, filters=filters
        )

        if fmt_clean == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["# CloudSentinel Report", title])
            writer.writerow(["# Generated At (UTC)", now.isoformat()])
            writer.writerow(["# Report Type", report_type])
            writer.writerow(["# Scope Organization", str(organization_id)])
            for line in summary_lines:
                writer.writerow(["# Summary", line])
            writer.writerow(headers)
            for row in rows:
                writer.writerow(row)
            file_bytes = buf.getvalue().encode("utf-8")
            content_type = "text/csv"
        else:
            file_bytes = self._render_pdf(
                title=title,
                report_type=report_type,
                generated_at=now.isoformat(),
                organization_id=str(organization_id),
                filters=filters,
                summary_lines=summary_lines,
                headers=headers,
                rows=rows,
            )
            content_type = "application/pdf"

        report_id = uuid.uuid4()
        object_key = f"reports/{organization_id}/{report_id}.{fmt_clean}"
        storage = get_object_storage()
        await storage.put_bytes(object_key, file_bytes, content_type=content_type)

        report = Report(
            id=report_id,
            organization_id=organization_id,
            created_by_id=created_by_id,
            report_type=report_type,
            title=title,
            format=fmt_clean,
            scope_json={"organization_id": str(organization_id)},
            filters_json=filters,
            status="ready",
            object_key=object_key,
            file_size_bytes=len(file_bytes),
            generated_at=now,
        )
        db.add(report)
        await db.flush()
        return report

    async def _collect_report_data(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        report_type: str,
        filters: dict[str, Any],
    ) -> tuple[list[str], list[list[str]], list[str]]:
        provider_filter = filters.get("provider")
        severity_filter = filters.get("severity")

        if report_type in ("misconfiguration", "posture", "executive_summary"):
            stmt = select(Finding).where(Finding.organization_id == organization_id)
            if provider_filter:
                stmt = stmt.where(Finding.provider == provider_filter)
            if severity_filter:
                stmt = stmt.where(Finding.severity == severity_filter)
            findings = (await db.execute(stmt.order_by(desc(Finding.risk_score)).limit(500))).scalars().all()
            assets = (
                await db.execute(
                    select(CloudResource).where(
                        CloudResource.organization_id == organization_id,
                        CloudResource.is_deleted.is_(False),
                    )
                )
            ).scalars().all()
            accounts = (
                await db.execute(
                    select(CloudAccount).where(CloudAccount.organization_id == organization_id)
                )
            ).scalars().all()
            sev_counts: dict[str, int] = {}
            for f in findings:
                if f.status == "open":
                    sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            posture, _ = calculate_posture_score(
                total_assets=len(assets),
                public_exposed_assets=sum(1 for a in assets if a.is_public),
                open_findings_by_severity=sev_counts,
                active_incidents_count=0,
                passed_checks=max(0, len(assets) * 5 - len(findings)),
                total_checks=max(1, len(assets) * 5),
            )
            summary = [
                f"Connected Accounts: {len(accounts)} | Active Assets: {len(assets)}",
                f"Calculated Security Posture Score: {posture}/100",
                f"Open Findings by Severity: {sev_counts}",
            ]
            headers = ["Finding ID", "Rule", "Provider", "Region", "Severity", "Status", "Risk Score", "Title"]
            rows = [
                [
                    str(f.id),
                    f.rule_code,
                    f.provider,
                    f.region,
                    f.severity.upper(),
                    f.status,
                    str(f.risk_score),
                    f.title,
                ]
                for f in findings
            ]
            return headers, rows, summary

        if report_type == "threat_detection":
            events = (
                await db.execute(
                    select(CloudEvent)
                    .where(
                        CloudEvent.organization_id == organization_id,
                        CloudEvent.is_anomalous.is_(True),
                    )
                    .order_by(desc(CloudEvent.event_time))
                    .limit(500)
                )
            ).scalars().all()
            summary = [f"Anomalous Cloud Events Detected: {len(events)}"]
            headers = ["Event ID", "Time (UTC)", "Provider", "Actor", "Action", "Source IP", "Anomaly Score", "Reasons"]
            rows = [
                [
                    str(e.id),
                    e.event_time.isoformat(),
                    e.provider,
                    e.actor_id,
                    e.action,
                    e.source_ip or "-",
                    str(e.anomaly_score),
                    "; ".join(e.anomaly_reasons),
                ]
                for e in events
            ]
            return headers, rows, summary

        if report_type == "incident_investigation":
            incs = (
                await db.execute(
                    select(Incident)
                    .where(Incident.organization_id == organization_id)
                    .order_by(desc(Incident.last_observed_at))
                    .limit(200)
                )
            ).scalars().all()
            summary = [f"Total Security Incidents: {len(incs)}"]
            headers = ["Incident ID", "Severity", "Confidence", "Status", "First Detected", "Identities", "Title"]
            rows = [
                [
                    str(i.id),
                    i.severity.upper(),
                    str(i.confidence),
                    i.status,
                    i.first_detected_at.isoformat(),
                    ", ".join(i.associated_identities),
                    i.title,
                ]
                for i in incs
            ]
            return headers, rows, summary

        if report_type == "compliance":
            assessments = (
                await db.execute(
                    select(ComplianceAssessment)
                    .where(ComplianceAssessment.organization_id == organization_id)
                    .order_by(desc(ComplianceAssessment.assessed_at))
                    .limit(50)
                )
            ).scalars().all()
            summary = [
                f"Compliance Assessments Recorded: {len(assessments)}",
                "Disclaimer: Automated technical control checks do not constitute legal certification.",
            ]
            headers = ["Assessment ID", "Assessed At", "Score (%)", "Passed", "Failed", "Partial", "Not Assessed"]
            rows = [
                [
                    str(a.id),
                    a.assessed_at.isoformat(),
                    str(a.overall_score),
                    str(a.passed_controls),
                    str(a.failed_controls),
                    str(a.partial_controls),
                    str(a.not_assessed_controls),
                ]
                for a in assessments
            ]
            return headers, rows, summary

        if report_type == "asset_exposure":
            assets = (
                await db.execute(
                    select(CloudResource)
                    .where(
                        CloudResource.organization_id == organization_id,
                        CloudResource.is_deleted.is_(False),
                    )
                    .order_by(desc(CloudResource.risk_score))
                    .limit(500)
                )
            ).scalars().all()
            summary = [
                f"Total Active Assets: {len(assets)}",
                f"Publicly Exposed Assets: {sum(1 for a in assets if a.is_public)}",
            ]
            headers = ["Resource ID", "Provider", "Region", "Type", "Name", "Public", "Status", "Risk Score"]
            rows = [
                [
                    a.external_id,
                    a.provider,
                    a.region,
                    a.resource_type,
                    a.name,
                    str(a.is_public),
                    a.security_status,
                    str(a.risk_score),
                ]
                for a in assets
            ]
            return headers, rows, summary

        if report_type == "remediation":
            rems = (
                await db.execute(
                    select(RemediationAction)
                    .where(RemediationAction.organization_id == organization_id)
                    .order_by(desc(RemediationAction.created_at))
                    .limit(300)
                )
            ).scalars().all()
            summary = [f"Total Remediation Actions: {len(rems)}"]
            headers = ["Remediation ID", "Action Type", "Impact", "Status", "Dry Run", "Executed At", "Title"]
            rows = [
                [
                    str(r.id),
                    r.action_type,
                    r.impact_level,
                    r.status,
                    str(r.dry_run),
                    r.executed_at.isoformat() if r.executed_at else "-",
                    r.title,
                ]
                for r in rems
            ]
            return headers, rows, summary

        raise ValueError(f"Unsupported report_type: {report_type}")

    @staticmethod
    def _render_pdf(
        *,
        title: str,
        report_type: str,
        generated_at: str,
        organization_id: str,
        filters: dict[str, Any],
        summary_lines: list[str],
        headers: list[str],
        rows: list[list[str]],
    ) -> bytes:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        elements: list[Any] = [
            Paragraph(f"<b>CloudSentinel Security Report: {title}</b>", styles["Title"]),
            Spacer(1, 8),
            Paragraph(
                f"<b>Report Type:</b> {report_type} | <b>Generated (UTC):</b> {generated_at}<br/>"
                f"<b>Organization Scope:</b> {organization_id} | <b>Filters:</b> {filters}",
                styles["Normal"],
            ),
            Spacer(1, 10),
        ]
        for line in summary_lines:
            elements.append(Paragraph(f"• {line}", styles["Normal"]))
        elements.append(Spacer(1, 12))

        table_data = [headers] + [
            [cell[:48] + ("..." if len(cell) > 48 else "") for cell in row]
            for row in rows[:150]
        ]
        if len(table_data) == 1:
            table_data.append(["No records matched report criteria."] + [""] * (len(headers) - 1))

        tbl = Table(table_data, repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#22D3EE")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#334155")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ]
            )
        )
        elements.append(tbl)
        doc.build(elements)
        return buf.getvalue()
