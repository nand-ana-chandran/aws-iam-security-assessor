"""Read AWS IAM authorization details through an injected or boto3 client."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Protocol


class AwsIntegrationError(RuntimeError):
    """Raised when IAM authorization details cannot be retrieved or saved."""


class IamClient(Protocol):
    """Small boto3-compatible interface used by the read-only collector."""

    def get_paginator(self, operation_name: str) -> Any: ...


FILTERS = ("User", "Group", "Role", "LocalManagedPolicy", "AWSManagedPolicy")


def create_iam_client(profile: str | None = None, region: str = "us-east-1") -> IamClient:
    """Create a boto3 IAM client lazily; this does not call an AWS API.

    Boto3 is optional for offline use and must be installed separately to use
    this helper. Actual account access occurs only when collection is invoked.
    """
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise AwsIntegrationError("AWS collection requires boto3 and botocore to be installed.") from exc
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        config = Config(connect_timeout=5, retries={"max_attempts": 10})
        return session.client("iam", config=config)
    except Exception as exc:
        raise AwsIntegrationError(f"Could not create an IAM client for profile {profile!r}: {exc}") from exc


def create_assumed_role_iam_client(
    account_id: str,
    role_name: str,
    *,
    profile: str | None = None,
    region: str = "us-east-1",
) -> IamClient:
    """Assume a read-only target-account role and return its IAM client.

    This function performs the STS call only when explicitly invoked. Tests
    should inject fake clients rather than calling it with real credentials.
    """
    if not isinstance(account_id, str) or len(account_id) != 12 or not account_id.isdigit():
        raise AwsIntegrationError("Target account ID must contain exactly 12 digits.")
    if not isinstance(role_name, str) or not re.fullmatch(r"[\w+=,.@-]{1,64}", role_name, flags=re.ASCII):
        raise AwsIntegrationError("Target role name must use IAM role-name characters and be at most 64 characters.")
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise AwsIntegrationError("Cross-account collection requires boto3 and botocore to be installed.") from exc

    try:
        config = Config(connect_timeout=5, retries={"max_attempts": 10})
        source_session = boto3.Session(profile_name=profile, region_name=region)
        sts_client = source_session.client("sts", config=config)
        response = sts_client.assume_role(
            RoleArn=f"arn:aws:iam::{account_id}:role/{role_name}",
            RoleSessionName="aws-iam-security-assessor",
        )
        credentials = response["Credentials"]
        assumed_session = boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=region,
        )
        return assumed_session.client("iam", config=config)
    except Exception as exc:
        raise AwsIntegrationError(
            f"Could not assume role {role_name!r} in account {account_id}: {exc}"
        ) from exc


def get_authorization_details(
    iam_client: IamClient,
    *,
    include_non_default_policy_versions: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Collect paginated user, group, role, and attached policy details.

    The only API operation requested is IAM's read-only
    `GetAccountAuthorizationDetails`. Supplying a client makes this function
    testable offline; it never creates credentials or a client on its own.
    """
    results: dict[str, list[dict[str, Any]]] = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    destinations = {
        "User": "UserDetailList",
        "Group": "GroupDetailList",
        "Role": "RoleDetailList",
    }
    try:
        paginator = iam_client.get_paginator("get_account_authorization_details")
        for filter_name in FILTERS:
            for page in paginator.paginate(Filter=[filter_name]):
                if not isinstance(page, dict):
                    raise AwsIntegrationError("IAM returned an authorization-details page that is not an object.")
                destination = destinations.get(filter_name)
                if destination:
                    results[destination].extend(_list_field(page, destination))
                else:
                    for policy in _list_field(page, "Policies"):
                        if policy.get("AttachmentCount", 0) > 0:
                            if filter_name == "AWSManagedPolicy" and not include_non_default_policy_versions:
                                results["Policies"].append(_default_version_only(policy))
                            else:
                                results["Policies"].append(policy)
    except AwsIntegrationError:
        raise
    except Exception as exc:
        raise AwsIntegrationError(f"Failed to retrieve IAM authorization details: {exc}") from exc
    return results


def validate_authorization_details(value: Any) -> dict[str, list[dict[str, Any]]]:
    """Validate the four top-level collections expected by the collector."""
    required = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
    if not isinstance(value, dict):
        raise AwsIntegrationError("Authorization details must be a JSON object.")
    normalized: dict[str, list[dict[str, Any]]] = {}
    for key in required:
        entries = value.get(key)
        if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
            raise AwsIntegrationError(f"Authorization details field '{key}' must be an array of objects.")
        normalized[key] = entries
    return normalized


def write_authorization_details(value: dict[str, list[dict[str, Any]]], output_path: str | Path) -> Path:
    """Validate and save authorization details as indented UTF-8 JSON."""
    validated = validate_authorization_details(value)
    path = Path(output_path)
    try:
        with path.open("x", encoding="utf-8") as output_file:
            output_file.write(json.dumps(validated, indent=2, default=str) + "\n")
    except OSError as exc:
        raise AwsIntegrationError(f"Could not write authorization details to {path}: {exc}") from exc
    return path


def _list_field(page: dict[str, Any], field: str) -> list[dict[str, Any]]:
    value = page.get(field, [])
    if not isinstance(value, list) or any(not isinstance(entry, dict) for entry in value):
        raise AwsIntegrationError(f"IAM response field '{field}' must be an array of objects.")
    return value


def _default_version_only(policy: dict[str, Any]) -> dict[str, Any]:
    """Keep policy metadata and only the version named by DefaultVersionId."""
    version_id = policy.get("DefaultVersionId")
    versions = policy.get("PolicyVersionList") or []
    selected = [version for version in versions if version.get("VersionId") == version_id]
    fields = (
        "PolicyName",
        "PolicyId",
        "Arn",
        "Path",
        "DefaultVersionId",
        "AttachmentCount",
        "PermissionsBoundaryUsageCount",
        "IsAttachable",
        "CreateDate",
        "UpdateDate",
    )
    return {**{field: policy.get(field) for field in fields}, "PolicyVersionList": selected}
