"""Group detector findings and assign documented risk levels."""

from __future__ import annotations

from dataclasses import dataclass

from src.action_metadata import action_access_levels
from src.detector import DetectionResult


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}


@dataclass(frozen=True)
class RiskDefinition:
    """Human-readable meaning and impact of a detector category."""

    severity: str
    trigger: str
    potential_impact: str
    recommendation: str
    item_type: str = "actions"
    explanation: str = ""


@dataclass(frozen=True)
class RiskFinding:
    """One risk category grouping its matched actions, paths, or services."""

    category: str
    severity: str
    items: tuple[str, ...]
    trigger: str
    potential_impact: str
    recommendation: str
    item_type: str
    item_access_levels: tuple[tuple[str, tuple[str, ...]], ...] = ()
    explanation: str = ""


@dataclass(frozen=True)
class RiskAssessment:
    """Risk findings ordered from highest to lowest severity."""

    findings: tuple[RiskFinding, ...]
    analysis_notes: tuple[str, ...] = ()
    finding_statement_indexes: dict[str, dict[str, tuple[int, ...]]] | None = None

    @property
    def item_count(self) -> int:
        """Count matched actions, paths, and services across all categories."""
        return sum(len(finding.items) for finding in self.findings)

    @property
    def unique_action_count(self) -> int:
        """Count distinct IAM actions, independent of intentional category overlap."""
        return len({item for finding in self.findings if finding.item_type == "actions" for item in finding.items})


# Trust categories are added from role trust policies by account_scan.py.
RISK_DEFINITIONS: dict[str, RiskDefinition] = {
    "PrivilegeEscalation": RiskDefinition(
        severity="high",
        trigger="A known privilege-escalation signature is fully present in the allowed action set.",
        potential_impact="A principal may gain additional permissions or execute code with a more privileged role.",
        recommendation="Remove or break the listed action combination; constrain iam:PassRole to required roles and services where it is involved.",
        item_type="escalation paths",
        explanation="The listed permission combination matches a known route for gaining additional permissions or using a more privileged role.",
    ),
    "DataExfiltration": RiskDefinition(
        severity="medium",
        trigger="A catalogued sensitive read action matches the detector's resource-scope rules. Conditions are retained but not evaluated.",
        potential_impact="The principal may read data or secrets outside its intended scope.",
        recommendation="Restrict the action to required buckets, parameters, or secrets. Separately review conditions because this tool does not evaluate their AWS semantics.",
        explanation="This permission can read sensitive data or secrets; the actual reach depends on resources, conditions, and other AWS controls.",
    ),
    "ResourceExposure": RiskDefinition(
        severity="high",
        trigger="A reviewed action can alter a resource policy, ACL, public-access control, or ownership/access-control setting; deletion effects may depend on the policy being removed.",
        potential_impact="A permission change may expose resources to unintended principals, remove a restrictive Deny, revoke intended access, or change ownership and ACL assumptions.",
        recommendation="Before changing or deleting a resource policy, inspect existing Allow and Deny statements and preserve required safeguards. Scope policies and ACL grants to intended principals and resources; review ownership-control changes, ACL dependencies, and public-access guardrails.",
        explanation="These actions can change resource policies, ACLs, public-access settings, or ownership controls. Removing a policy may increase or reduce access depending on its contents.",
    ),
    "ServiceWildcard": RiskDefinition(
        severity="medium",
        trigger="An Allow statement grants every action in a service, or uses the global action wildcard.",
        potential_impact="The principal may gain more capabilities than its task requires, including future service actions.",
        recommendation="Replace the service wildcard with the smallest explicit action set needed for the workload.",
        item_type="services",
        explanation="A service wildcard grants every action in the named service, including capabilities the workload may not need.",
    ),
    "CredentialsExposure": RiskDefinition(
        severity="high",
        trigger="A catalogued API action can return credentials, tokens, or access material.",
        potential_impact="Exposed credentials may enable access as the affected identity or to connected services.",
        recommendation="Remove credential-returning actions unless essential; prefer short-lived role credentials and narrowly scoped identities.",
        explanation="This API action can return credentials, tokens, or other access material.",
    ),
    "InfrastructureModification": RiskDefinition(
        severity="low",
        trigger="A reviewed control-plane action can create, remove, or change cloud service configuration.",
        potential_impact="The principal may change or remove service configuration outside its intended scope, disrupting dependent access or workflows.",
        recommendation="Limit these control-plane actions to required operations and resource ARNs. Before removing Access Grants resources or registrations, identify affected grantees and dependent workflows; review supported conditions.",
        explanation="These actions can create, remove, or change cloud service configuration and may affect dependent resources or access workflows.",
    ),
    "DataModification": RiskDefinition(
        severity="medium",
        trigger="A reviewed data-plane action can mutate application data or object-level retention and ownership state.",
        potential_impact="The principal may alter or delete stored data, or change protections governing object retention, legal holds, or ownership.",
        recommendation="Restrict mutations to required objects or records. Preserve approved retention and legal-hold settings, and use versioning, backups, and deletion safeguards for content changes.",
        explanation="These actions can change or delete application data, or alter object retention, legal-hold, or ownership state.",
    ),
    "TaggingModification": RiskDefinition(
        severity="low",
        trigger="A reviewed action can change resource tags used for inventory, ownership, or attribute-based access control (ABAC).",
        potential_impact="Changed tags may affect governance or access decisions when policies rely on those tags.",
        recommendation="Limit tag keys and values to approved schemas; review ABAC policies that consume the affected tags.",
        explanation="Changing tags can affect inventory and access decisions when policies use those tags for attribute-based access control.",
    ),
    "NetworkExposure": RiskDefinition(
        severity="high",
        trigger="A reviewed action can change network rules that govern inbound or outbound reachability.",
        potential_impact="A network resource may become reachable from unintended address ranges or destinations.",
        recommendation="Restrict network-rule changes to approved security groups or network ACLs and narrow permitted protocols, ports, and peer ranges.",
        explanation="These actions can change which network peers, protocols, or ports are allowed to reach a resource.",
    ),
    "AssumableByComputeService": RiskDefinition(
        severity="low",
        trigger="A role trust statement allows sts:AssumeRole to a recognized AWS compute service.",
        potential_impact="If a workload using the role is compromised, the role's permissions may be exposed.",
        recommendation="Confirm the service must assume this role, limit the role's identity permissions, and add supported source restrictions.",
        item_type="services",
        explanation="The role's trust policy allows the named AWS compute service to request role credentials, subject to AWS authorization checks.",
    ),
    "AssumableByCrossAccountPrincipal": RiskDefinition(
        severity="medium",
        trigger="A role trust statement allows sts:AssumeRole to a principal in another account.",
        potential_impact="An external account may assume the role, subject to the trust and identity policies.",
        recommendation="Restrict the principal to the exact external role, verify ownership, and require an external ID when appropriate.",
        item_type="principals",
        explanation="The role's trust policy names a principal from another AWS account that may request role access, subject to applicable controls.",
    ),
    "AssumableByAnyPrincipal": RiskDefinition(
        severity="critical",
        trigger="A role trust statement allows sts:AssumeRole to '*' or arn:aws:iam::*:root without conditions.",
        potential_impact="Any AWS principal may be able to assume the role and inherit its permissions.",
        recommendation="Remove the wildcard principal and trust only the specific accounts, roles, or services that require access.",
        item_type="principals",
        explanation="The role's trust policy contains a wildcard principal without a condition, creating a broad trust relationship.",
    ),
    "AssumableByAnyPrincipalWithConditions": RiskDefinition(
        severity="medium",
        trigger="A role trust statement allows a wildcard principal but also includes a Condition.",
        potential_impact="A broad trust grant may still be reachable if conditions are too permissive or misconfigured.",
        recommendation="Replace the wildcard principal with explicit principals; independently validate every condition key and allowed value.",
        item_type="principals",
        explanation="The role's trust policy contains a wildcard principal and conditions. Their effectiveness depends on AWS condition semantics and values.",
    ),
}


def classify(detection: DetectionResult) -> RiskAssessment:
    """Attach severity and explanatory context to non-empty detector results."""
    grouped: list[RiskFinding] = []
    items_by_category = dict(detection.findings)
    items_by_category["PrivilegeEscalation"] = detection.privilege_escalation_paths
    items_by_category["ServiceWildcard"] = detection.service_wildcards

    for category, definition in RISK_DEFINITIONS.items():
        items = items_by_category.get(category, ())
        if items:
            grouped.append(
                RiskFinding(
                    category=category,
                    severity=definition.severity,
                    items=tuple(items),
                    trigger=definition.trigger,
                    potential_impact=definition.potential_impact,
                    recommendation=definition.recommendation,
                    item_type=definition.item_type,
                    explanation=definition.explanation,
                    item_access_levels=(
                        tuple((item, action_access_levels(item)) for item in items)
                        if definition.item_type == "actions"
                        else ()
                    ),
                )
            )

    grouped.sort(key=lambda finding: (SEVERITY_ORDER[finding.severity], tuple(RISK_DEFINITIONS).index(finding.category)))
    notes = tuple(
        f"Statement[{index}] uses NotAction and was expanded using Policy Sentry IAM action metadata."
        for index in detection.not_action_statements
    ) + tuple(
        f"[UNSUPPORTED] Statement[{index}] uses Allow with NotResource; resource-complement analysis is unsupported and findings may be incomplete."
        for index in detection.not_resource_statements
    ) + detection.analysis_notes
    return RiskAssessment(
        findings=tuple(grouped),
        analysis_notes=notes,
        finding_statement_indexes=detection.finding_statement_indexes,
    )
