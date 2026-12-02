"""Load and structurally validate AWS IAM policy documents."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


class PolicyValidationError(ValueError):
    """Raised when a policy document does not have a supported IAM structure."""


@dataclass(frozen=True)
class Statement:
    """A normalized view of one policy statement, retaining its original fields."""

    effect: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_actions: tuple[str, ...]
    not_resources: tuple[str, ...]
    condition: Mapping[str, Any] | None
    raw: Mapping[str, Any]

    @property
    def has_condition(self) -> bool:
        return bool(self.condition)

    @property
    def has_resource_wildcard(self) -> bool:
        """Whether any resource pattern contains IAM wildcard characters."""
        return any("*" in resource or "?" in resource for resource in self.resources)

    @property
    def has_fully_unrestricted_resource(self) -> bool:
        """Whether Resource contains the global wildcard, not merely a wildcard ARN."""
        return "*" in self.resources

    @property
    def has_wildcard_arn(self) -> bool:
        """Whether a non-global ARN pattern includes wildcard characters."""
        return any(
            resource != "*" and ("*" in resource or "?" in resource)
            for resource in self.resources
        )

    @property
    def resource_wildcard_scope(self) -> str:
        """Classify wildcard scope without treating ARN patterns as global '*'."""
        if self.has_fully_unrestricted_resource:
            return "unrestricted"
        if not self.has_wildcard_arn:
            return "specific"
        for resource in self.resources:
            if not self._resource_is_broad_wildcard(resource):
                continue
            return "broad"
        return "scoped"

    @property
    def has_broad_s3_bucket_wildcard(self) -> bool:
        """Whether an S3 ARN wildcard spans bucket names, not just object keys."""
        for resource in self.resources:
            if not resource.startswith("arn:"):
                continue
            parts = resource.split(":", 5)
            if len(parts) == 6 and parts[2] == "s3":
                bucket = parts[5].split("/", 1)[0]
                if "*" in bucket or "?" in bucket:
                    return True
        return False

    @staticmethod
    def _resource_is_broad_wildcard(resource: str) -> bool:
        if not resource.startswith("arn:"):
            return True
        parts = resource.split(":", 5)
        if len(parts) < 6:
            return True
        partition, service, region, account, resource_id = parts[1:]
        if any("*" in value or "?" in value for value in (partition, service, region, account)):
            return True
        # S3's bucket name is the first component of its resource identifier;
        # a wildcard there spans buckets, while bucket/* is bucket-scoped.
        if service == "s3":
            bucket = resource_id.split("/", 1)[0]
            return "*" in bucket or "?" in bucket
        return False

    @property
    def has_action_wildcard(self) -> bool:
        """Whether any Action pattern contains IAM wildcard characters."""
        return any("*" in action or "?" in action for action in self.actions)


@dataclass(frozen=True)
class Policy:
    """A validated IAM policy with statements in a consistent tuple form."""

    version: str | None
    statements: tuple[Statement, ...]
    raw: Mapping[str, Any]


def load_policy(path: str | Path) -> Policy:
    """Read a UTF-8 JSON policy file and validate its structure."""
    policy_path = Path(path)
    try:
        with policy_path.open(encoding="utf-8") as policy_file:
            document = json.load(policy_file)
    except json.JSONDecodeError as exc:
        raise PolicyValidationError(
            f"Invalid JSON in {policy_path} at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except OSError as exc:
        raise PolicyValidationError(f"Could not read policy file {policy_path}: {exc}") from exc
    return parse_policy(document)


def parse_policy(document: Any) -> Policy:
    """Validate an IAM policy mapping and normalize its Statement field.

    IAM permits one statement object as shorthand for a one-element Statement
    array. `NotAction` and `NotResource` are retained without expansion; the
    detector expands `NotAction` and warns when an Allow statement uses the
    unsupported `NotResource` complement.
    """
    if not isinstance(document, Mapping):
        raise PolicyValidationError("Policy document must be a JSON object.")

    version = document.get("Version")
    if version is not None and not isinstance(version, str):
        raise PolicyValidationError("Policy 'Version' must be a string when provided.")

    if "Statement" not in document:
        raise PolicyValidationError("Policy is missing required 'Statement'.")
    raw_statements = document["Statement"]
    if isinstance(raw_statements, Mapping):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list) or not raw_statements:
        raise PolicyValidationError("Policy 'Statement' must be a non-empty object or array.")

    statements = tuple(_parse_statement(item, index) for index, item in enumerate(raw_statements))
    return Policy(version=version, statements=statements, raw=document)


def _parse_statement(value: Any, index: int) -> Statement:
    label = f"Statement[{index}]"
    if not isinstance(value, Mapping):
        raise PolicyValidationError(f"{label} must be a JSON object.")

    effect = value.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise PolicyValidationError(f"{label} requires Effect equal to 'Allow' or 'Deny'.")

    actions = _string_list(value, "Action", label)
    not_actions = _string_list(value, "NotAction", label)
    if bool(actions) == bool(not_actions):
        raise PolicyValidationError(f"{label} must contain exactly one of 'Action' or 'NotAction'.")

    resources = _string_list(value, "Resource", label)
    not_resources = _string_list(value, "NotResource", label)
    if resources and not_resources:
        raise PolicyValidationError(f"{label} cannot contain both 'Resource' and 'NotResource'.")
    # Identity policies normally name a Resource; resource/trust policies may
    # omit it and instead identify a Principal. Preserve either shape here.
    if not resources and not not_resources and "Principal" not in value:
        raise PolicyValidationError(f"{label} requires 'Resource', 'NotResource', or 'Principal'.")

    condition = value.get("Condition")
    if condition is not None:
        _validate_condition(condition, label)

    return Statement(
        effect=effect,
        actions=actions,
        resources=resources,
        not_actions=not_actions,
        not_resources=not_resources,
        condition=condition,
        raw=value,
    )


def _string_list(statement: Mapping[str, Any], key: str, label: str) -> tuple[str, ...]:
    """Normalize a string or non-empty list of strings; absent keys become empty."""
    if key not in statement:
        return ()
    value = statement[key]
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list):
        values = value
    else:
        raise PolicyValidationError(f"{label} '{key}' must be a string or array of strings.")
    if not values or any(not isinstance(item, str) or not item.strip() for item in values):
        raise PolicyValidationError(f"{label} '{key}' must contain non-empty strings.")
    return tuple(values)


def _validate_condition(condition: Any, label: str) -> None:
    """Validate basic IAM condition shape without claiming to evaluate semantics."""
    if not isinstance(condition, Mapping) or not condition:
        raise PolicyValidationError(f"{label} 'Condition' must be a non-empty JSON object.")
    for operator, entries in condition.items():
        if not isinstance(operator, str) or not operator.strip() or not isinstance(entries, Mapping) or not entries:
            raise PolicyValidationError(
                f"{label} 'Condition' must map non-empty operator names to non-empty key objects."
            )
        for key, expected in entries.items():
            if not isinstance(key, str) or not key.strip():
                raise PolicyValidationError(f"{label} 'Condition' keys must be non-empty strings.")
            if not _is_json_scalar(expected) and not isinstance(expected, list):
                raise PolicyValidationError(
                    f"{label} 'Condition' values must be scalar JSON values or arrays of scalar values."
                )
            values = expected if isinstance(expected, list) else [expected]
            if not values or any(not _is_json_scalar(item) for item in values):
                raise PolicyValidationError(
                    f"{label} 'Condition' values must be scalar JSON values or arrays of scalar values."
                )


def _is_json_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool))
