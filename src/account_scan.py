"""Analyze policies and principal attachments from IAM authorization details."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any, Mapping

from src.aws_integration import AwsIntegrationError, validate_authorization_details
from src.detector import detect
from src.exclusions import Exclusions, is_name_excluded
from src.parser import PolicyValidationError, parse_policy
from src.risk import RiskAssessment, classify
from src.trust_policy import TrustPolicyError, detect_trust_policy


class AccountScanError(ValueError):
    """Raised when authorization details cannot be analyzed consistently."""


@dataclass(frozen=True)
class PrincipalReference:
    """An IAM identity to which a policy is attached."""

    principal_type: str
    name: str
    principal_id: str
    arn: str | None = None


@dataclass(frozen=True)
class PolicyAssessment:
    """Risk assessment for one managed or inline policy and its attachments."""

    source: str
    name: str
    policy_id: str | None
    arn: str | None
    attached_to: tuple[PrincipalReference, ...]
    assessment: RiskAssessment
    inherited_by: tuple[PrincipalReference, ...] = ()
    policy_document: Mapping[str, Any] | None = None


def policy_assessment_key(policy: PolicyAssessment) -> str:
    """Return an opaque stable key that distinguishes principal-scoped policy records."""
    identity = {
        "source": policy.source,
        "name": policy.name,
        "policy_id": policy.policy_id,
        "arn": policy.arn,
        "attached_to": sorted(
            (principal.principal_type, principal.principal_id, principal.name)
            for principal in policy.attached_to
        ),
        "inherited_by": sorted(
            (principal.principal_type, principal.principal_id, principal.name)
            for principal in policy.inherited_by
        ),
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return sha256(encoded.encode("utf-8")).hexdigest()


def scan_authorization_details(
    authorization_details: Mapping[str, Any],
    exclusions: Exclusions | None = None,
    *,
    include_conditional: bool = False,
    include_resource_constrained: bool = False,
) -> tuple[PolicyAssessment, ...]:
    """Scan managed and inline policies in a local IAM authorization-details file.

    Managed policy versions are selected by `IsDefaultVersion`, falling back to
    `DefaultVersionId`. Principal and policy exclusions are applied before
    scanning. Trust policies, permissions boundaries, and inherited effective
    permission calculation are outside this first account-scanning pass.
    """
    exclusions = exclusions or Exclusions()
    try:
        details = validate_authorization_details(dict(authorization_details))
    except (AwsIntegrationError, TypeError) as exc:
        raise AccountScanError(str(exc)) from exc

    principals = _read_principals(details, exclusions)
    users_by_group = _users_by_group(principals)
    managed_by_arn = _read_managed_policies(details["Policies"], exclusions)
    results: list[PolicyAssessment] = []

    for arn, managed in managed_by_arn.items():
        attached_to = tuple(
            principal
            for principal, principal_detail in principals
            if any(
                isinstance(reference, Mapping) and reference.get("PolicyArn") == arn
                for reference in principal_detail.get("AttachedManagedPolicies", [])
            )
        )
        inherited_by = _inherited_users(attached_to, users_by_group)
        document = _default_policy_document(managed)
        results.append(
            _assess_policy(
                source="managed",
                name=str(managed.get("PolicyName", "")),
                policy_id=_optional_string(managed.get("PolicyId")),
                arn=arn,
                attached_to=attached_to,
                document=document,
                exclusions=exclusions,
                include_conditional=include_conditional,
                include_resource_constrained=include_resource_constrained,
                inherited_by=inherited_by,
            )
        )

    for principal, principal_detail in principals:
        if principal.principal_type == "Role" and principal_detail.get("AssumeRolePolicyDocument") is not None:
            try:
                trust_findings = detect_trust_policy(
                    principal_detail["AssumeRolePolicyDocument"],
                    current_account_id=_account_id_from_arn(principal.arn),
                    exclusions=exclusions,
                )
            except TrustPolicyError as exc:
                raise AccountScanError(f"Role {principal.name!r} has an invalid trust policy: {exc}") from exc
            trust_assessment = classify(trust_findings)
            if trust_assessment.findings:
                results.append(
                    PolicyAssessment(
                        source="trust",
                        name=f"{principal.name} trust policy",
                        policy_id=None,
                        arn=principal.arn,
                        attached_to=(principal,),
                        assessment=trust_assessment,
                        policy_document=principal_detail["AssumeRolePolicyDocument"],
                    )
                )
        for inline in principal_detail.get(_inline_policy_key(principal.principal_type), []):
            if not isinstance(inline, Mapping):
                raise AccountScanError(f"Inline policy for {principal.name} must be an object.")
            name = inline.get("PolicyName", "")
            document = inline.get("PolicyDocument")
            policy_id = _inline_policy_id(document)
            if is_name_excluded(str(name), exclusions.policies) or exclusions.is_policy_excluded(policy_id):
                continue
            results.append(
                _assess_policy(
                    source="inline",
                    name=str(name),
                    policy_id=policy_id,
                    arn=None,
                    attached_to=(principal,),
                    document=document,
                    exclusions=exclusions,
                    include_conditional=include_conditional,
                    include_resource_constrained=include_resource_constrained,
                    inherited_by=(
                        _inherited_users((principal,), users_by_group)
                        if principal.principal_type == "Group"
                        else ()
                    ),
                )
            )
    return tuple(results)


def _read_principals(
    details: dict[str, list[dict[str, Any]]], exclusions: Exclusions
) -> list[tuple[PrincipalReference, dict[str, Any]]]:
    principal_fields = (
        ("User", "UserDetailList", "UserName", "UserId"),
        ("Group", "GroupDetailList", "GroupName", "GroupId"),
        ("Role", "RoleDetailList", "RoleName", "RoleId"),
    )
    results = []
    for principal_type, field, name_key, id_key in principal_fields:
        for detail in details[field]:
            name = _required_string(detail, name_key, field)
            principal_id = _required_string(detail, id_key, field)
            path = detail.get("Path", "/")
            if principal_type == "Role" and is_name_excluded(str(path), "/aws-service-role*"):
                continue
            if (
                exclusions.is_principal_excluded(name, principal_type)
                or exclusions.is_principal_excluded(principal_id, principal_type)
                or exclusions.is_principal_excluded(str(path), principal_type)
            ):
                continue
            principal = PrincipalReference(principal_type, name, principal_id, _optional_string(detail.get("Arn")))
            results.append((principal, detail))
    return results


def _users_by_group(
    principals: list[tuple[PrincipalReference, dict[str, Any]]],
) -> dict[str, tuple[PrincipalReference, ...]]:
    """Map group names to users whose authorization details list that group."""
    groups: dict[str, list[PrincipalReference]] = {}
    for principal, detail in principals:
        if principal.principal_type != "User":
            continue
        group_names = detail.get("GroupList", [])
        if not isinstance(group_names, list):
            raise AccountScanError(f"User {principal.name!r} has an invalid GroupList.")
        for group_name in group_names:
            if not isinstance(group_name, str):
                raise AccountScanError(f"User {principal.name!r} has an invalid GroupList entry.")
            groups.setdefault(group_name, []).append(principal)
    return {name: tuple(users) for name, users in groups.items()}


def _inherited_users(
    attached_to: tuple[PrincipalReference, ...],
    users_by_group: dict[str, tuple[PrincipalReference, ...]],
) -> tuple[PrincipalReference, ...]:
    """List users receiving a group policy through IAM group membership."""
    return tuple(
        user
        for group in attached_to
        if group.principal_type == "Group"
        for user in users_by_group.get(group.name, ())
    )


def _read_managed_policies(
    policies: list[dict[str, Any]], exclusions: Exclusions
) -> dict[str, dict[str, Any]]:
    results = {}
    for policy in policies:
        name = _required_string(policy, "PolicyName", "Policies")
        policy_id = _required_string(policy, "PolicyId", "Policies")
        arn = _required_string(policy, "Arn", "Policies")
        path = str(policy.get("Path", "/"))
        if any(exclusions.is_policy_excluded(value) for value in (name, policy_id, arn, path)):
            continue
        results[arn] = policy
    return results


def _default_policy_document(policy: dict[str, Any]) -> Any:
    versions = policy.get("PolicyVersionList", [])
    if not isinstance(versions, list):
        raise AccountScanError(f"Policy {policy.get('PolicyName', '')!r} has an invalid PolicyVersionList.")
    default_version_id = policy.get("DefaultVersionId")
    default = next((version for version in versions if isinstance(version, Mapping) and version.get("IsDefaultVersion") is True), None)
    if default is None:
        default = next(
            (version for version in versions if isinstance(version, Mapping) and version.get("VersionId") == default_version_id),
            None,
        )
    if default is None or "Document" not in default:
        raise AccountScanError(f"Managed policy {policy.get('PolicyName', '')!r} has no default document version.")
    return default["Document"]


def _assess_policy(
    *,
    source: str,
    name: str,
    policy_id: str | None,
    arn: str | None,
    attached_to: tuple[PrincipalReference, ...],
    document: Any,
    exclusions: Exclusions,
    include_conditional: bool,
    include_resource_constrained: bool,
    inherited_by: tuple[PrincipalReference, ...] = (),
) -> PolicyAssessment:
    if document is None:
        raise AccountScanError(f"Policy {name!r} has no policy document.")
    try:
        parsed = parse_policy(document)
    except PolicyValidationError as exc:
        raise AccountScanError(f"Policy {name!r} is invalid: {exc}") from exc
    findings = detect(
        parsed,
        include_conditional=include_conditional,
        include_resource_constrained=include_resource_constrained,
        include_actions=exclusions.include_actions,
    )
    findings = exclusions.filter_detection(findings)
    return PolicyAssessment(
        source=source,
        name=name,
        policy_id=policy_id,
        arn=arn,
        attached_to=attached_to,
        assessment=classify(findings),
        inherited_by=inherited_by,
        policy_document=parsed.raw,
    )


def _inline_policy_key(principal_type: str) -> str:
    return {"User": "UserPolicyList", "Group": "GroupPolicyList", "Role": "RolePolicyList"}[principal_type]


def _required_string(value: Mapping[str, Any], key: str, source: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item:
        raise AccountScanError(f"{source} entry requires a non-empty '{key}'.")
    return item


def _optional_string(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _inline_policy_id(document: Any) -> str:
    """Return a stable ID derived from the normalized inline document."""
    return sha256(json.dumps(document).encode("utf-8")).hexdigest()


def _account_id_from_arn(arn: str | None) -> str | None:
    if not arn:
        return None
    parts = arn.split(":")
    if len(parts) > 4 and len(parts[4]) == 12 and parts[4].isdigit():
        return parts[4]
    return None
