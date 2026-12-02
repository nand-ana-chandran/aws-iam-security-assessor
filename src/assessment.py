"""Shared single-policy assessment flow used by the CLI and web API."""

from __future__ import annotations

from src.detector import detect
from src.exclusions import Exclusions
from src.parser import Policy
from src.risk import RiskAssessment, classify


def assess_policy(
    policy: Policy,
    exclusions: Exclusions | None = None,
    *,
    include_conditional: bool = False,
    include_resource_constrained: bool = False,
) -> RiskAssessment:
    """Run detection, exclusion filtering, and risk classification once consistently."""
    configured_exclusions = exclusions or Exclusions()
    detection = detect(
        policy,
        include_conditional=include_conditional,
        include_resource_constrained=include_resource_constrained,
        include_actions=configured_exclusions.include_actions,
    )
    filtered_detection = configured_exclusions.filter_detection(detection)
    return classify(filtered_detection)
