"""Conservative, proposal-only IAM policy remediation helpers.

The assessor's findings do not reveal a workload's required permissions. This
module therefore never guesses replacement actions or resource identifiers;
uncertain cases are returned for human review with the source policy intact.
"""

from __future__ import annotations

from copy import deepcopy
from fnmatch import fnmatchcase
from typing import Any, Mapping

from src.parser import PolicyValidationError, parse_policy


STATUSES = {
    "automatic": "automatically_proposed",
    "manual": "requires_manual_review",
    "unsupported": "not_remediable_automatically",
}

_SUPPORTED_TOP_LEVEL = {"Version", "Statement", "Id"}
_SUPPORTED_STATEMENT_FIELDS = {
    "Sid", "Effect", "Action", "NotAction", "Resource", "NotResource",
    "Condition", "Principal", "NotPrincipal",
}


def propose_remediation(
    document: Mapping[str, Any], findings: list[Mapping[str, Any]] | None = None
) -> dict[str, Any]:
    """Return an unchanged-by-default policy plus evidence-linked recommendations."""
    parsed = parse_policy(document)
    unsupported = _unsupported_constructs(document)
    recommendations: list[dict[str, Any]] = []

    for index, statement in enumerate(parsed.statements):
        if statement.effect != "Allow":
            continue
        has_wild_action = any("*" in action or "?" in action for action in statement.actions)
        has_wild_resource = "*" in statement.resources or "?" in " ".join(statement.resources)
        if has_wild_action:
            recommendations.append({
                "id": f"statement-{index}-wildcard-action",
                "status": STATUSES["manual"],
                "statement_index": index,
                "title": "Review wildcard actions",
                "actions": list(statement.actions),
                "explanation": (
                    "The action pattern can authorize multiple present and future API actions. "
                    "The finding catalog does not establish which actions the workload needs, "
                    "so no replacement permission was guessed."
                ),
                "suggestion": "Identify required API calls from workload behavior, then replace the wildcard with that reviewed action set.",
            })
        if has_wild_resource:
            recommendations.append({
                "id": f"statement-{index}-wildcard-resource",
                "status": STATUSES["manual"],
                "statement_index": index,
                "title": "Review broad resource scope",
                "resources": list(statement.resources),
                "explanation": (
                    "The resource pattern is broad. No bucket, account, region, or resource ARN "
                    "is available as evidence, so the proposal does not invent one."
                ),
                "suggestion": "Identify the exact workload resources and replace the wildcard only after verifying the required scope.",
            })

    for finding in findings or []:
        category = str(finding.get("category", "Security finding"))
        items = finding.get("items", [])
        recommendation = str(finding.get("recommendation", "Review the permission in its workload context."))
        if category == "PrivilegeEscalation":
            detail = (
                "A catalogued privilege-escalation path is present. Removing a component may break "
                "a legitimate deployment workflow; review the listed action combination and role scope."
            )
        elif category in {"DataExfiltration", "CredentialsExposure", "ResourceExposure", "NetworkExposure"}:
            detail = (
                "This sensitive permission can have security impact, but the finding alone does not "
                "show that the workload does not need it. No permission was removed."
            )
        else:
            detail = (
                "The detector identified a permission to review, but cannot infer workload necessity "
                "or a safe narrower replacement. No permission was removed."
            )
        recommendations.append({
            "id": f"finding-{len(recommendations)}-{category}",
            "status": STATUSES["manual"],
            "category": category,
            "items": list(items) if isinstance(items, (list, tuple)) else [],
            "explanation": detail,
            "suggestion": recommendation,
        })

    if unsupported:
        recommendations.append({
            "id": "unsupported-policy-constructs",
            "status": STATUSES["unsupported"],
            "title": "Unsupported policy constructs",
            "constructs": unsupported,
            "explanation": "The policy contains constructs outside the safe automatic-remediation subset. It is preserved unchanged.",
            "suggestion": "Review the listed constructs with an IAM specialist before editing this policy.",
        })
    if not recommendations:
        recommendations.append({
            "id": "workload-requirements-not-provided",
            "status": STATUSES["manual"],
            "title": "Workload requirements not provided",
            "explanation": "No catalogued finding gives enough evidence to infer required actions or resource identifiers. An empty finding list is not a safety verdict.",
            "suggestion": "Compare this policy with observed workload API calls and resource inventory before making least-privilege changes.",
        })

    policy_copy = deepcopy(dict(document))
    validation = validate_proposal(document, policy_copy)
    return {
        "status": STATUSES["unsupported"] if unsupported else STATUSES["manual"],
        "original_policy": deepcopy(policy_copy),
        "proposed_policy": policy_copy,
        "changes": [],
        "comparison": compare_policies(policy_copy, policy_copy),
        "findings_addressed": [],
        "findings_requiring_manual_review": recommendations,
        "unsupported_constructs": unsupported,
        "validation": validation,
        "proposal_only": True,
        "message": (
            "No permission changes were justified from the available evidence. "
            "The proposed policy is an unchanged copy pending workload review."
        ),
    }


def compare_policies(original: Mapping[str, Any], proposed: Mapping[str, Any]) -> dict[str, Any]:
    """Describe statement-level differences without claiming findings are resolved."""
    validation = validate_proposal(original, proposed)
    before = original.get("Statement", [])
    after = proposed.get("Statement", [])
    before_list = before if isinstance(before, list) else [before]
    after_list = after if isinstance(after, list) else [after]
    old_actions = _permission_values(before_list, "Action")
    new_actions = _permission_values(after_list, "Action")
    modified: list[dict[str, Any]] = []
    resource_changes: list[dict[str, Any]] = []
    for index in range(max(len(before_list), len(after_list))):
        old = before_list[index] if index < len(before_list) else None
        new = after_list[index] if index < len(after_list) else None
        if old == new:
            continue
        if isinstance(old, Mapping) and isinstance(new, Mapping):
            old_statement_actions = _str_values(old.get("Action"))
            new_statement_actions = _str_values(new.get("Action"))
            modified.append({
                "statement_index": index,
                "actions_removed": sorted(
                    action for action in old_statement_actions
                    if not _pattern_is_covered(action, new_statement_actions, case_insensitive=True)
                ),
                "actions_added": sorted(
                    action for action in new_statement_actions
                    if not _pattern_is_covered(action, old_statement_actions, case_insensitive=True)
                ),
            })
            if old.get("Resource") != new.get("Resource"):
                resource_changes.append({
                    "statement_index": index,
                    "from": old.get("Resource"),
                    "to": new.get("Resource"),
                })
    return {
        "added_permissions": sorted(
            action for action in new_actions if not _pattern_is_covered(action, old_actions, case_insensitive=True)
        ),
        "removed_permissions": sorted(
            action for action in old_actions if not _pattern_is_covered(action, new_actions, case_insensitive=True)
        ),
        "modified_statements": modified,
        "resource_scope_changes": resource_changes,
        "validation": validation,
        "findings_addressed": [],
        "note": "A finding is not marked addressed unless a supported rule verifies the corresponding policy change.",
    }


def validate_proposal(original: Mapping[str, Any], proposed: Mapping[str, Any]) -> dict[str, Any]:
    """Validate syntax, supported structure, Deny/Condition preservation and no expansion."""
    try:
        parse_policy(original)
        parse_policy(proposed)
    except (PolicyValidationError, TypeError) as exc:
        return {"valid": False, "errors": [str(exc)], "remaining_findings": [], "limitations": []}

    errors: list[str] = []
    limitations = _unsupported_constructs(original)
    if not isinstance(proposed, Mapping):
        errors.append("Proposed policy must be an object.")
    else:
        if set(original) != set(proposed) or any(
            original.get(key) != proposed.get(key) for key in set(original) & set(proposed) - {"Statement"}
        ):
            errors.append("Top-level policy metadata must be preserved.")
        original_statements = _as_list(original.get("Statement"))
        proposed_statements = _as_list(proposed.get("Statement"))
        original_denies = [item for item in original_statements if item.get("Effect") == "Deny"]
        proposed_denies = [item for item in proposed_statements if item.get("Effect") == "Deny"]
        if original_denies != proposed_denies:
            errors.append("Explicit Deny statements must be preserved exactly.")
        for index, candidate in enumerate(proposed_statements):
            if not isinstance(candidate, Mapping):
                errors.append(f"Proposed Statement[{index}] is invalid.")
                continue
            if candidate.get("Effect") != "Allow":
                continue
            if not any(_allow_is_non_expanding(candidate, source) for source in original_statements):
                errors.append(f"Proposed Allow Statement[{index}] is not provably a restriction of an original Allow.")
        if limitations and original != proposed:
            errors.append("Changed policy contains unsupported constructs; automatic comparison cannot establish safety.")

    return {
        "valid": not errors,
        "errors": errors,
        "remaining_findings": [],
        "limitations": limitations,
        "detector_rerun_required": True,
        "safety_note": "Structural validation does not prove effective IAM permissions or policy safety.",
    }


def _allow_is_non_expanding(candidate: Mapping[str, Any], source: Mapping[str, Any]) -> bool:
    if candidate == source:
        return True
    if source.get("Effect") != "Allow":
        return False
    if any(candidate.get(key) != source.get(key) for key in ("Condition", "Principal", "NotPrincipal", "NotAction", "NotResource")):
        return False
    if set(candidate) - {"Action", "Resource", "Sid", "Effect", "Condition", "Principal", "NotPrincipal", "NotAction", "NotResource"}:
        return False
    if candidate.get("Sid") != source.get("Sid"):
        return False
    candidate_actions = _str_values(candidate.get("Action"))
    source_actions = _str_values(source.get("Action"))
    candidate_resources = _str_values(candidate.get("Resource"))
    source_resources = _str_values(source.get("Resource"))
    return bool(candidate_actions and source_actions and candidate_resources and source_resources) and all(
        any(fnmatchcase(action.casefold(), pattern.casefold()) for pattern in source_actions)
        for action in candidate_actions
    ) and all(
        any(fnmatchcase(resource, pattern) for pattern in source_resources)
        for resource in candidate_resources
    )


def _unsupported_constructs(document: Mapping[str, Any]) -> list[str]:
    unsupported = sorted(set(document) - _SUPPORTED_TOP_LEVEL)
    statements = _as_list(document.get("Statement"))
    for index, statement in enumerate(statements):
        if not isinstance(statement, Mapping):
            unsupported.append(f"Statement[{index}] is not an object")
            continue
        for key in sorted(set(statement) - _SUPPORTED_STATEMENT_FIELDS):
            unsupported.append(f"Statement[{index}].{key}")
        if "NotAction" in statement or "NotResource" in statement or "Principal" in statement or "NotPrincipal" in statement:
            unsupported.append(f"Statement[{index}] uses complement or principal semantics")
    return sorted(set(unsupported))


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _str_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) and all(isinstance(item, str) for item in value) else []


def _permission_values(statements: list[Any], key: str) -> list[str]:
    values = {item for statement in statements if isinstance(statement, Mapping) for item in _str_values(statement.get(key))}
    return sorted(values)


def _pattern_is_covered(pattern: str, coverage: list[str], *, case_insensitive: bool = False) -> bool:
    value = pattern.casefold() if case_insensitive else pattern
    return any(
        fnmatchcase(value, candidate.casefold() if case_insensitive else candidate)
        for candidate in coverage
    )
