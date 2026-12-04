"""Detect risky principals in IAM role trust policies."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from src.detector import DetectionResult
from src.exclusions import Exclusions


COMPUTE_SERVICE_PREFIXES = frozenset({"ec2", "eks", "ecs-tasks", "lambda"})
ANY_PRINCIPALS = frozenset({"*", "arn:aws:iam::*:root"})
ACCOUNT_ARN = re.compile(r"^arn:[^:]+:iam::(\d{12}):")
ACCOUNT_ID = re.compile(r"^\d{12}$")


class TrustPolicyError(ValueError):
    """Raised when a role trust policy has unsupported principal structure."""


def detect_trust_policy(
    document: Mapping[str, Any],
    *,
    current_account_id: str | None = None,
    exclusions: Exclusions | None = None,
) -> DetectionResult:
    """Classify allowed `sts:AssumeRole` principals in a role trust policy.

    The rule behavior classifies role trust relationships as follows:
    compute services are recognized by service prefix, cross-account entries
    are filtered by the current and known account IDs, and wildcard principals
    are split by whether a non-empty Condition exists.
    """
    if not isinstance(document, Mapping):
        raise TrustPolicyError("Trust policy must be a JSON object.")
    raw_statements = document.get("Statement", [])
    if isinstance(raw_statements, Mapping):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list):
        raise TrustPolicyError("Trust policy 'Statement' must be an object or array.")

    exclusions = exclusions or Exclusions()
    categories: dict[str, set[str]] = {
        "AssumableByComputeService": set(),
        "AssumableByCrossAccountPrincipal": set(),
        "AssumableByAnyPrincipal": set(),
        "AssumableByAnyPrincipalWithConditions": set(),
    }
    statement_indexes: dict[str, dict[str, set[int]]] = {
        category: {} for category in categories
    }
    for index, statement in enumerate(raw_statements):
        if not isinstance(statement, Mapping):
            raise TrustPolicyError(f"Trust policy Statement[{index}] must be an object.")
        effect = statement.get("Effect")
        actions = _string_values(statement.get("Action", []), f"Statement[{index}].Action")
        if not isinstance(effect, str) or effect.casefold() != "allow":
            continue
        if not any(action.casefold() == "sts:assumerole" for action in actions):
            continue
        principals = _principal_values(statement.get("Principal"), index)
        conditional = bool(statement.get("Condition"))
        for principal in principals:
            if principal in ANY_PRINCIPALS:
                category = (
                    "AssumableByAnyPrincipalWithConditions"
                    if conditional
                    else "AssumableByAnyPrincipal"
                )
                categories[category].add(principal)
                statement_indexes[category].setdefault(principal, set()).add(index)
                continue
            service_prefix = _compute_service_prefix(principal)
            if service_prefix:
                categories["AssumableByComputeService"].add(service_prefix)
                statement_indexes["AssumableByComputeService"].setdefault(service_prefix, set()).add(index)
            account_id = _account_id(principal)
            if (
                account_id
                and account_id != current_account_id
                and account_id not in exclusions.known_accounts
            ):
                categories["AssumableByCrossAccountPrincipal"].add(principal)
                statement_indexes["AssumableByCrossAccountPrincipal"].setdefault(principal, set()).add(index)

    return DetectionResult(
        findings={category: tuple(sorted(values)) for category, values in categories.items()},
        privilege_escalation_paths=(),
        service_wildcards=(),
        not_action_statements=(),
        finding_statement_indexes={
            category: {
                item: tuple(sorted(indexes)) for item, indexes in items.items()
            }
            for category, items in statement_indexes.items()
        },
    )


def _principal_values(principal: Any, index: int) -> tuple[str, ...]:
    if isinstance(principal, str):
        return (principal,)
    if isinstance(principal, list):
        return _string_values(principal, f"Statement[{index}].Principal")
    if isinstance(principal, Mapping):
        values = []
        for principal_values in principal.values():
            values.extend(_string_values(principal_values, f"Statement[{index}].Principal"))
        return tuple(values)
    if principal is None:
        return ()
    raise TrustPolicyError(f"Trust policy Statement[{index}].Principal has an unsupported structure.")


def _string_values(value: Any, label: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    if value == []:
        return ()
    raise TrustPolicyError(f"{label} must be a string or array of strings.")


def _compute_service_prefix(principal: str) -> str | None:
    if not principal.casefold().endswith(".amazonaws.com"):
        return None
    prefix = principal.split(".", maxsplit=1)[0].casefold()
    return prefix if prefix in COMPUTE_SERVICE_PREFIXES else None


def _account_id(principal: str) -> str | None:
    arn_match = ACCOUNT_ARN.match(principal)
    if arn_match:
        return arn_match.group(1)
    if ACCOUNT_ID.fullmatch(principal):
        return principal
    return None
