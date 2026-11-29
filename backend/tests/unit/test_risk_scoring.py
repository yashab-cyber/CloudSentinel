"""Unit tests for documented risk scoring and cloud security posture calculation."""

from app.engines.scoring.engine import (
    calculate_asset_risk_score,
    calculate_finding_risk_score,
    calculate_posture_score,
)


def test_finding_risk_score_methodology_transparency():
    low_ctx = calculate_finding_risk_score(
        base_severity="high",
        exploitability=0.4,
        exposure_level=0.2,
        asset_criticality=0.5,
        threat_intel_context=0.0,
        confidence=0.9,
    )
    high_ctx = calculate_finding_risk_score(
        base_severity="high",
        exploitability=0.95,
        exposure_level=1.0,
        asset_criticality=1.0,
        threat_intel_context=0.9,
        confidence=1.0,
    )
    assert high_ctx.risk_score > low_ctx.risk_score
    assert high_ctx.severity == "critical"
    assert high_ctx.scoring_breakdown["methodology"] == "CloudSentinel Deterministic Weighted Risk Model v1.0"
    assert "factors" in high_ctx.scoring_breakdown


def test_asset_and_posture_scoring():
    score, status = calculate_asset_risk_score([88.0, 62.0], is_public=True)
    assert score >= 88.0
    assert status == "critical"

    healthy_posture, _ = calculate_posture_score(
        total_assets=20,
        public_exposed_assets=0,
        open_findings_by_severity={},
        active_incidents_count=0,
        passed_checks=100,
        total_checks=100,
    )
    degraded_posture, breakdown = calculate_posture_score(
        total_assets=10,
        public_exposed_assets=4,
        open_findings_by_severity={"critical": 5, "high": 6},
        active_incidents_count=2,
        passed_checks=40,
        total_checks=100,
    )
    assert healthy_posture == 100.0
    assert degraded_posture < 55.0
    assert breakdown["exposure_penalty"] > 0
