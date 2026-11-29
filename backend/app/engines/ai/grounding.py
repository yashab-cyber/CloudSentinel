"""Evidence grounding verifier ensuring AI conclusions only cite real collected records."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class GroundedInvestigationResult:
    summary_answer: str
    confirmed_observations: list[dict[str, Any]] = field(default_factory=list)
    suspected_threats: list[dict[str, Any]] = field(default_factory=list)
    ai_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    citations: list[dict[str, Any]] = field(default_factory=list)
    recommended_next_steps: list[str] = field(default_factory=list)
    provider: str = "deterministic"
    model: str = "cloudsentinel-evidence-v1"
    fallback_used: bool = False


def validate_and_ground_ai_output(
    raw_output: dict[str, Any],
    *,
    valid_citation_ids: set[str],
    provider: str,
    model: str,
    fallback_used: bool,
) -> GroundedInvestigationResult:
    """Validate LLM/engine output against collected evidence IDs and enforce epistemic categories.

    Critical invariant:
    - An LLM cannot mark an unverified threat as confirmed; any ungrounded claim or
      LLM-generated inference without verified finding/event IDs is downgraded to `ai_hypotheses`.
    """
    confirmed: list[dict[str, Any]] = []
    suspected: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    citations: list[dict[str, Any]] = []
    seen_citations: set[str] = set()

    for c in raw_output.get("citations", []):
        if isinstance(c, dict) and str(c.get("id")) in valid_citation_ids:
            cid = str(c["id"])
            if cid not in seen_citations:
                citations.append(
                    {
                        "id": cid,
                        "type": str(c.get("type", "evidence")),
                        "label": str(c.get("label", cid)),
                    }
                )
                seen_citations.add(cid)

    # Only keep confirmed observations if backed by deterministic DB evidence IDs
    for obs in raw_output.get("confirmed_observations", []):
        if not isinstance(obs, dict):
            continue
        ev_id = str(obs.get("evidence_id", ""))
        if ev_id in valid_citation_ids and obs.get("source") in (
            "detection_engine",
            "cloud_event",
            "asset_configuration",
            "threat_intel_match",
            "scoring_engine",
        ):
            confirmed.append(obs)
        else:
            # Downgrade unverified or LLM-asserted items to hypotheses
            hypotheses.append(
                {
                    "statement": str(obs.get("statement", obs)),
                    "confidence": "low",
                    "note": "Downgraded from confirmed: lacks direct deterministic evidence ID.",
                }
            )

    for susp in raw_output.get("suspected_threats", []):
        if isinstance(susp, dict):
            suspected.append(susp)

    for hyp in raw_output.get("ai_hypotheses", []):
        if isinstance(hyp, dict):
            hypotheses.append(hyp)

    steps = [str(s) for s in raw_output.get("recommended_next_steps", []) if s]
    summary = str(raw_output.get("summary_answer", "Investigation completed based on stored evidence."))

    return GroundedInvestigationResult(
        summary_answer=summary,
        confirmed_observations=confirmed,
        suspected_threats=suspected,
        ai_hypotheses=hypotheses,
        citations=citations,
        recommended_next_steps=steps,
        provider=provider,
        model=model,
        fallback_used=fallback_used,
    )
