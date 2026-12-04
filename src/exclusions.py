"""Validate exclusion settings and filter policy findings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from src.detector import DEFAULT_ACTIONS_TO_INCLUDE, DetectionResult, PRIVILEGE_ESCALATION_PATHS


SUPPORTED_KEYS = frozenset(
    {"policies", "roles", "users", "groups", "include-actions", "exclude-actions", "known-accounts"}
)
PRINCIPAL_KEYS = {"user": "users", "group": "groups", "role": "roles"}

DEFAULT_POLICIES = (
    "AWSServiceRoleFor*",
    "*ServiceRolePolicy",
    "*ServiceLinkedRolePolicy",
    "AdministratorAccess",
    "service-role*",
    "aws-service-role*",
    "/service-role*",
    "/aws-service-role*",
    "MyRole",
)
class ExclusionsValidationError(ValueError):
    """Raised when an exclusion configuration is invalid or unreadable."""


@dataclass(frozen=True)
class Exclusions:
    """Validated exclusions with case-insensitive matching."""

    policies: tuple[str, ...] = DEFAULT_POLICIES
    roles: tuple[str, ...] = ("service-role*", "aws-service-role*")
    users: tuple[str, ...] = ("",)
    groups: tuple[str, ...] = ("",)
    include_actions: tuple[str, ...] = DEFAULT_ACTIONS_TO_INCLUDE
    exclude_actions: tuple[str, ...] = ("",)
    known_accounts: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, config: Mapping[str, Any]) -> Exclusions:
        """Validate the supported optional list fields."""
        if not isinstance(config, Mapping):
            raise ExclusionsValidationError("Exclusions configuration must be a mapping.")
        unknown_keys = set(config) - SUPPORTED_KEYS
        if unknown_keys:
            raise ExclusionsValidationError(f"Unknown exclusion field(s): {', '.join(sorted(unknown_keys))}.")
        parsed: dict[str, tuple[str, ...]] = {}
        for key in SUPPORTED_KEYS:
            value = config.get(key, [])
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise ExclusionsValidationError(f"Exclusions field '{key}' must be an array of strings.")
            parsed[key.replace("-", "_")] = tuple(value)
        parsed["known_accounts"] = tuple(account for account in parsed["known_accounts"] if account.strip())
        return cls(**parsed)

    def is_action_always_included(self, action: str) -> bool:
        return _contains_exact(action, self.include_actions)

    def is_action_always_excluded(self, action: str) -> bool:
        return is_name_excluded(action, self.exclude_actions)

    def is_policy_excluded(self, policy_name: str) -> bool:
        return is_name_excluded(policy_name, self.policies)

    def is_principal_excluded(self, principal: str, principal_type: str) -> bool:
        """Test a User, Group, or Role name against its matching exclusion list."""
        try:
            key = PRINCIPAL_KEYS[principal_type.casefold()]
        except (AttributeError, KeyError) as exc:
            raise ExclusionsValidationError("Principal type must be User, Group, or Role.") from exc
        return is_name_excluded(principal, getattr(self, key))

    def allowed_actions(self, actions: list[str] | tuple[str, ...]) -> tuple[str, ...]:
        """Filter excluded actions; include-actions entries override exclusions."""
        allowed = []
        seen = set()
        for action in actions:
            if _contains_exact(action, self.include_actions) or not self.is_action_always_excluded(action):
                if action not in seen:
                    allowed.append(action)
                    seen.add(action)
        return tuple(allowed)

    def filter_detection(self, result: DetectionResult) -> DetectionResult:
        """Remove excluded action findings and escalation paths requiring them."""
        filtered_findings = {
            category: self.allowed_actions(actions) for category, actions in result.findings.items()
        }
        excluded_paths = {
            name
            for name, required in PRIVILEGE_ESCALATION_PATHS.items()
            if any(
                self.is_action_always_excluded(action) and not _contains_exact(action, self.include_actions)
                for action in required
            )
        }
        paths = tuple(name for name in result.privilege_escalation_paths if name not in excluded_paths)
        wildcards = tuple(
            wildcard
            for wildcard in result.service_wildcards
            if not self.is_action_always_excluded("*" if wildcard == "*" else f"{wildcard}:*")
        )
        statement_indexes = result.finding_statement_indexes or {}
        filtered_indexes = {
            category: {
                item: indexes for item, indexes in items.items()
                if item in filtered_findings.get(category, ())
            }
            for category, items in statement_indexes.items()
            if category not in {"ServiceWildcard", "PrivilegeEscalation"}
        }
        filtered_indexes["ServiceWildcard"] = {
            item: indexes for item, indexes in statement_indexes.get("ServiceWildcard", {}).items()
            if item in wildcards
        }
        filtered_indexes["PrivilegeEscalation"] = {
            item: indexes for item, indexes in statement_indexes.get("PrivilegeEscalation", {}).items()
            if item in paths
        }
        return DetectionResult(
            findings=filtered_findings,
            privilege_escalation_paths=paths,
            service_wildcards=wildcards,
            not_action_statements=result.not_action_statements,
            not_resource_statements=result.not_resource_statements,
            analysis_notes=result.analysis_notes,
            finding_statement_indexes=filtered_indexes,
        )


def is_name_excluded(name: str, exclusions: str | list[str] | tuple[str, ...]) -> bool:
    """Match exact names or leading/trailing `*` patterns.

    Wildcards are supported only as a prefix or suffix. Empty entries are
    ignored.
    """
    patterns = [exclusions] if isinstance(exclusions, str) else exclusions
    candidate = name.casefold()
    for pattern in patterns:
        if not pattern:
            continue
        normalized = pattern.casefold()
        if normalized == candidate:
            return True
        if normalized.endswith("*") and candidate.startswith(normalized[:-1]):
            return True
        if normalized.startswith("*") and candidate.endswith(normalized[1:]):
            return True
    return False


def load_exclusions(path: str | Path) -> Exclusions:
    """Load a JSON config or the list-only YAML format used for exclusions.

    A tiny list-YAML reader avoids a runtime dependency. It intentionally
    supports the simple `key:` / `- item` structure used by exclusion files, not all
    YAML features such as anchors or nested mappings.
    """
    config_path = Path(path)
    try:
        content = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ExclusionsValidationError(f"Could not read exclusions file {config_path}: {exc}") from exc
    try:
        return parse_exclusions(content)
    except ExclusionsValidationError as exc:
        raise ExclusionsValidationError(f"Invalid exclusions file {config_path}: {exc}") from exc


def parse_exclusions(content: str) -> Exclusions:
    """Parse exclusions from YAML/JSON text using the existing validation rules."""
    if not isinstance(content, str):
        raise ExclusionsValidationError("Exclusions content must be text.")
    # Text decoded from UTF-8 files created by some editors may retain this BOM.
    content = content.removeprefix("\ufeff")
    try:
        stripped = content.lstrip()
        if stripped.startswith("{"):
            config = json.loads(content)
        else:
            config = _parse_simple_yaml(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ExclusionsValidationError(f"Invalid exclusions YAML/JSON: {exc}") from exc
    return Exclusions.from_mapping(config)


def _contains_exact(value: str, patterns: tuple[str, ...]) -> bool:
    return value.casefold() in {pattern.casefold() for pattern in patterns}


def _parse_simple_yaml(content: str) -> dict[str, list[str]]:
    """Parse flat YAML keys whose values are arrays of scalar strings."""
    result: dict[str, list[str]] = {}
    current_key: str | None = None
    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line == "---":
            continue
        if raw_line[:1].isspace():
            if not line.startswith("-") or current_key is None:
                raise ValueError(f"unexpected indentation or list item at line {line_number}")
            item_text = _without_yaml_comment(line[1:].strip())
            result[current_key].append(_parse_yaml_scalar(item_text, line_number))
            continue
        if not line.endswith(":"):
            raise ValueError(f"expected a list key ending with ':' at line {line_number}")
        current_key = line[:-1].strip()
        if not current_key or current_key in result:
            raise ValueError(f"empty or duplicate key at line {line_number}")
        result[current_key] = []
    return result


def _without_yaml_comment(value: str) -> str:
    """Remove a YAML comment marker when it is outside a quoted scalar."""
    quote: str | None = None
    for index, char in enumerate(value):
        if quote:
            if char == quote and (index == 0 or value[index - 1] != "\\"):
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value


def _parse_yaml_scalar(value: str, line_number: int) -> str:
    if not value:
        raise ValueError(f"empty list values are not supported at line {line_number}")
    if value.startswith('"'):
        try:
            scalar = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid quoted string at line {line_number}") from exc
        if not isinstance(scalar, str):
            raise ValueError(f"list item must be a string at line {line_number}")
        return scalar
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            raise ValueError(f"invalid quoted string at line {line_number}")
        return value[1:-1].replace("''", "'")
    return value
