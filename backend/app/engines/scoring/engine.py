"""Deterministic, transparent security risk scoring and cloud posture methodology."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITY_BASE_SCORES: dict[str, float] = {
    "critical": 90.0,
    "high": 72.0,
    "medium": 48.0,
    "low": 24.0,
    "informational": 8.0,
}

DEFAULT_WEIGHTS: dict[str, float] = {
    "exploitability": 0.22,
    "exposure_level": 0.20,
    "asset_criticality": 0.16,
    "privilege_impact": 0.16,
    "data_sensitivity": 0.12,
    "threat_intel_context": 0.08,
    "business_impact": 0.06,
}

CRITICALITY_NUMERIC: dict[str, float] = {
    "critical": 1.0,
    "high": 0.8,
    "medium": 0.55,
    "low": 0.3,
}


@dataclass(slots=True)
class RiskScoreResult:
    risk_score: float
    severity: str
    scoring_breakdown: dict[str, Any]


def classify_severity(score: float) -> str:
    """Map numeric 0-100 risk score to standard severity bands."""
    if score >= 85.0:
        return "critical"
    if score >= 65.0:
        return "high"
    if score >= 40.0:
        return "medium"
    if score >= 15.0:
        return "low"
    return "informational"


def calculate_finding_risk_score(
    *,
    base_severity: str,
    exploitability: float = 0.6,
    exposure_level: float = 0.5,
    asset_criticality: float = 0.55,
    privilege_impact: float = 0.5,
    data_sensitivity: float = 0.5,
    threat_intel_context: float = 0.0,
    confidence: float = 0.9,
    business_impact: float = 0.5,
    custom_weights: dict[str, float] | None = None,
) -> RiskScoreResult:
    """Calculate a transparent 0-100 finding risk score using documented weighted factors.

    Formula:
      base = SEVERITY_BASE_SCORES[base_severity]
      factor_index = sum(weight_i * clamp(factor_i, 0, 1)) / sum(weights)
      raw_score = (0.55 * base) + (0.45 * factor_index * 100.0)
      confidence_adjusted = raw_score * (0.65 + 0.35 * clamp(confidence, 0, 1))
      final_score = clamp(confidence_adjusted + (12.0 * threat_intel_context), 0, 100)
    """
    weights = dict(DEFAULT_WEIGHTS)
    if custom_weights:
        for k, v in custom_weights.items():
            if k in weights and isinstance(v, (int, float)) and v >= 0:
                weights[k] = float(v)

    def _clamp(val: float) -> float:
        return max(0.0, min(1.0, float(val)))

    factors = {
        "exploitability": _clamp(exploitability),
        "exposure_level": _clamp(exposure_level),
        "asset_criticality": _clamp(asset_criticality),
        "privilege_impact": _clamp(privilege_impact),
        "data_sensitivity": _clamp(data_sensitivity),
        "threat_intel_context": _clamp(threat_intel_context),
        "business_impact": _clamp(business_impact),
    }
    conf = _clamp(confidence)
    base = SEVERITY_BASE_SCORES.get(base_severity.lower(), 48.0)

    weight_sum = sum(weights.values()) or 1.0
    weighted_sum = sum(weights[k] * factors[k] for k in weights)
    factor_index = weighted_sum / weight_sum

    raw_score = (0.55 * base) + (0.45 * factor_index * 100.0)
    conf_adjusted = raw_score * (0.65 + 0.35 * conf)
    ti_boost = 12.0 * factors["threat_intel_context"]
    final_score = round(max(0.0, min(100.0, conf_adjusted + ti_boost)), 2)

    computed_severity = base_severity.lower()
    if computed_severity not in SEVERITY_BASE_SCORES:
        computed_severity = classify_severity(final_score)
    # Escalate severity only when corroborated by high threat intelligence or critical exposure
    if factors["threat_intel_context"] >= 0.7 and final_score >= 85.0:
        computed_severity = "critical"

    breakdown = {
        "methodology": "CloudSentinel Deterministic Weighted Risk Model v1.0",
        "base_severity": base_severity.lower(),
        "base_score": base,
        "confidence": conf,
        "factors": factors,
        "weights": weights,
        "factor_index": round(factor_index, 4),
        "threat_intel_boost": round(ti_boost, 2),
        "final_score": final_score,
    }
    return RiskScoreResult(
        risk_score=final_score,
        severity=computed_severity,
        scoring_breakdown=breakdown,
    )


def calculate_asset_risk_score(
    finding_scores: list[float], *, is_public: bool = False
) -> tuple[float, str]:
    """Compute asset risk score (0-100) and status from open findings using diminishing-returns union."""
    if not finding_scores:
        return (10.0 if is_public else 0.0), ("at_risk" if is_public else "healthy")

    # Probabilistic union: 1 - prod(1 - s_i/100), capped by top score floor
    complement = 1.0
    for s in sorted(finding_scores, reverse=True)[:10]:
        complement *= 1.0 - max(0.0, min(100.0, s)) / 100.0
    combined = (1.0 - complement) * 100.0
    max_score = max(finding_scores)
    score = round(min(100.0, max(max_score, combined) + (5.0 if is_public else 0.0)), 2)

    if score >= 80.0:
        status = "critical"
    elif score >= 60.0:
        status = "high_risk"
    elif score >= 30.0:
        status = "at_risk"
    else:
        status = "healthy"
    return score, status


def calculate_posture_score(
    *,
    total_assets: int,
    public_exposed_assets: int,
    open_findings_by_severity: dict[str, int],
    active_incidents_count: int,
    passed_checks: int,
    total_checks: int,
) -> tuple[float, dict[str, Any]]:
    """Compute transparent 0-100 Cloud Security Posture Score (100 = strongest posture)."""
    if total_assets == 0 and total_checks == 0:
        return 100.0, {
            "methodology": "CloudSentinel Posture Index v1.0",
            "note": "No assets or checks evaluated yet.",
            "pass_rate": 1.0,
            "severity_penalty": 0.0,
            "exposure_penalty": 0.0,
            "incident_penalty": 0.0,
            "final_score": 100.0,
        }

    pass_rate = (passed_checks / total_checks) if total_checks > 0 else 1.0
    crit = open_findings_by_severity.get("critical", 0)
    high = open_findings_by_severity.get("high", 0)
    med = open_findings_by_severity.get("medium", 0)
    low = open_findings_by_severity.get("low", 0)

    denom = max(1, total_assets)
    weighted_density = (crit * 14.0 + high * 7.0 + med * 2.5 + low * 0.6) / denom
    severity_penalty = min(55.0, weighted_density * 3.2)
    exposure_ratio = public_exposed_assets / denom
    exposure_penalty = min(20.0, exposure_ratio * 25.0)
    incident_penalty = min(25.0, active_incidents_count * 5.0)

    check_component = pass_rate * 100.0
    penalized = 100.0 - severity_penalty - exposure_penalty - incident_penalty
    final_score = round(max(0.0, min(100.0, 0.45 * check_component + 0.55 * penalized)), 2)

    breakdown = {
        "methodology": "CloudSentinel Posture Index v1.0",
        "total_assets": total_assets,
        "public_exposed_assets": public_exposed_assets,
        "passed_checks": passed_checks,
        "total_checks": total_checks,
        "pass_rate": round(pass_rate, 4),
        "severity_penalty": round(severity_penalty, 2),
        "exposure_penalty": round(exposure_penalty, 2),
        "incident_penalty": round(incident_penalty, 2),
        "final_score": final_score,
    }
    return final_score, breakdown
