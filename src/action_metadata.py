"""Access the pinned Policy Sentry IAM action database."""

from __future__ import annotations

from functools import lru_cache
from typing import Iterable

from policy_sentry.analysis.expand import determine_actions_to_expand, get_expanded_policy
from policy_sentry.querying.actions import get_action_data, get_actions_matching_arn
from policy_sentry.querying.all import get_all_actions, get_all_service_prefixes


# The Service Authorization Reference lists these S3 control actions under
# both Permissions management and Write. Policy Sentry's bundled action data
# currently exposes only one of those labels for some versions of the catalog.
# This small, reviewed overlay keeps the report metadata aligned with AWS's
# published access-level column; it does not affect risk classification.
_AWS_SAR_ACCESS_LEVEL_OVERRIDES = frozenset(
    {
        "s3:deleteaccessgrant",
        "s3:deleteaccessgrantsinstance",
        "s3:deleteaccessgrantslocation",
        "s3:deleteaccessgrantsinstanceresourcepolicy",
        "s3:deleteaccesspointpolicy",
        "s3:deleteaccesspointpolicyforobjectlambda",
        "s3:deletebucketpolicy",
        "s3:putaccessgrantsinstanceresourcepolicy",
        "s3:putaccesspointpolicy",
        "s3:putaccesspointpolicyforobjectlambda",
        "s3:putbucketpolicy",
        "s3:putbucketacl",
        "s3:putobjectacl",
        "s3:putbucketownershipcontrols",
    }
)


def expand_actions(patterns: Iterable[str]) -> tuple[str, ...]:
    """Expand IAM action wildcards using Policy Sentry's bundled database."""
    return tuple(determine_actions_to_expand(list(patterns)))


def expand_policy_document(document: dict) -> dict:
    """Expand wildcard actions in a policy, preserving Policy Sentry semantics."""
    return get_expanded_policy(document)


def actions_matching_resources(resources: Iterable[str]) -> tuple[str, ...]:
    """Return actions that Policy Sentry associates with any of the supplied ARNs."""
    actions = {
        action
        for resource in resources
        for action in get_actions_matching_arn(resource)
    }
    return tuple(sorted(actions, key=str.casefold))


@lru_cache(maxsize=65536)
def action_is_restrictable(action: str) -> bool:
    """Check whether one IAM action supports resource ARN scoping."""
    service, separator, name = action.partition(":")
    if not separator or service not in all_service_prefixes():
        return False

    records = get_action_data(service, name)
    if not records or not records.get(service):
        return False
    resource_formats = records[service]
    if len(resource_formats) == 1:
        return resource_formats[0].get("resource_arn_format") != "*"
    return True


def split_restrictable_actions(actions: Iterable[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split expanded actions into ARN-restrictable and wildcard-only groups."""
    restrictable = set()
    unrestrictable = set()
    for action in set(actions):
        (restrictable if action_is_restrictable(action) else unrestrictable).add(action)
    return (
        tuple(sorted(restrictable, key=str.casefold)),
        tuple(sorted(unrestrictable, key=str.casefold)),
    )


def actions_at_access_level(actions: Iterable[str], access_level: str) -> tuple[str, ...]:
    """Keep expanded actions assigned the requested Policy Sentry access level."""
    from policy_sentry.querying.actions import remove_actions_not_matching_access_level

    return tuple(remove_actions_not_matching_access_level(list(actions), access_level))


def action_access_levels(action: str) -> tuple[str, ...]:
    """Return AWS access-summary labels as metadata, not security conclusions."""
    if action.casefold() in _AWS_SAR_ACCESS_LEVEL_OVERRIDES:
        return ("Permissions management", "Write")
    levels = ("Read", "Write", "List", "Permissions management", "Tagging")
    return tuple(level for level in levels if actions_at_access_level((action,), level))


@lru_cache(maxsize=1)
def all_actions_lowercase() -> frozenset[str]:
    """All action names in the bundled database, normalized for matching."""
    return frozenset(action.casefold() for action in get_all_actions())


@lru_cache(maxsize=1)
def all_service_prefixes() -> frozenset[str]:
    """All known AWS service prefixes in the bundled database."""
    return frozenset(get_all_service_prefixes())
