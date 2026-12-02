"""Identify actions exposed to broad principals in resource-based policies."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


CONDITION_KEY_CATEGORIES = {
    "aws:sourcearn": "arn",
    "aws:principalarn": "arn",
    "aws:sourceowner": "account",
    "aws:sourceaccount": "account",
    "aws:principalaccount": "account",
    "aws:principalorgid": "organization",
    "aws:principalorgpaths": "organization",
    "kms:calleraccount": "account",
    "aws:userid": "userid",
    "aws:sourceip": "cidr",
    "aws:sourcevpc": "vpc",
    "aws:sourcevpce": "vpce",
    "saml:aud": "saml-endpoint",
}
RELEVANT_CONDITION_OPERATOR = re.compile(
    r"((ForAllValues|ForAnyValue):)?(ARN(Equals|Like)|String(Equals|Like)(IgnoreCase)?|IpAddress)(IfExists)?",
    re.IGNORECASE,
)


class ResourcePolicyError(ValueError):
    """Raised when a resource policy has an unsupported structure."""


class ResourcePolicyDocument:
    """A lightweight reader for resource policies and their exposed actions."""

    def __init__(self, policy: Mapping[str, Any]) -> None:
        if not isinstance(policy, Mapping):
            raise ResourcePolicyError("Resource policy must be a JSON object.")
        raw_statements = policy.get("Statement", [])
        if isinstance(raw_statements, Mapping):
            raw_statements = [raw_statements]
        if not isinstance(raw_statements, list):
            raise ResourcePolicyError("Resource policy 'Statement' must be an object or array.")
        self.policy = policy
        self.statements = tuple(
            ResourceStatement(statement, index) for index, statement in enumerate(raw_statements)
        )

    @property
    def internet_accessible_actions(self) -> list[str]:
        """Return actions in statements whose principals/conditions are broadly accessible."""
        result = []
        for statement in self.statements:
            result.extend(statement.internet_accessible_actions)
        return result


class ResourceStatement:
    """Normalize one resource policy statement and inspect its constraints."""

    def __init__(self, statement: Mapping[str, Any], index: int = 0) -> None:
        if not isinstance(statement, Mapping):
            raise ResourcePolicyError(f"Resource policy Statement[{index}] must be an object.")
        self.statement = statement
        self.effect = statement.get("Effect", "")
        self.actions = _strings(statement.get("Action", []), f"Statement[{index}].Action")
        self.principals = _principals(statement.get("Principal"), index)
        self.conditions = _condition_entries(statement.get("Condition"), index)

    @property
    def internet_accessible_actions(self) -> list[str]:
        if self.effect.casefold() == "deny":
            return []
        if any(_condition_is_broad(category, value) for category, value in self.conditions):
            return list(self.actions)
        if self.conditions:
            return []
        if any(_arn_is_broad(principal) for principal in self.principals):
            return list(self.actions)
        return []


def _strings(value: Any, label: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    if value == []:
        return ()
    raise ResourcePolicyError(f"{label} must be a string or array of strings.")


def _principals(value: Any, index: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        return _strings(value, f"Statement[{index}].Principal")
    if isinstance(value, Mapping):
        principals = []
        for principal_type in ("AWS", "Federated", "Service"):
            if principal_type in value:
                principals.extend(_strings(value[principal_type], f"Statement[{index}].Principal.{principal_type}"))
        return tuple(principals)
    raise ResourcePolicyError(f"Statement[{index}].Principal has an unsupported structure.")


def _condition_entries(condition: Any, index: int) -> tuple[tuple[str, Any], ...]:
    if condition is None:
        return ()
    if not isinstance(condition, Mapping):
        raise ResourcePolicyError(f"Statement[{index}].Condition must be an object.")
    entries = []
    for operator, context in condition.items():
        if not isinstance(operator, str) or not RELEVANT_CONDITION_OPERATOR.match(operator):
            continue
        if not isinstance(context, Mapping):
            raise ResourcePolicyError(f"Statement[{index}].Condition operator values must be objects.")
        for key, value in context.items():
            category = CONDITION_KEY_CATEGORIES.get(str(key).casefold())
            if category is None:
                continue
            values = value if isinstance(value, list) else [value]
            entries.extend((category, item) for item in values)
    return tuple(entries)


def _condition_is_broad(category: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if category == "arn":
        return _arn_is_broad(value)
    if category == "cidr":
        return value.endswith("/0")
    if category == "organization":
        return "o-*" in value
    if category == "userid":
        return value.find("*") != len(value) - 1
    return "*" in value


def _arn_is_broad(value: str) -> bool:
    if value == "*":
        return True
    if not value.startswith("arn:"):
        return False
    parts = value.split(":", maxsplit=5)
    if len(parts) != 6:
        return "*" in value
    _, _, service, region, account, _ = parts
    if service == "s3":
        return False
    if not account and not service:
        return True
    return account == "*"
