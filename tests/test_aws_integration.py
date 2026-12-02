"""Offline tests for the read-only AWS authorization-details adapter."""

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from src.aws_integration import (
    AwsIntegrationError,
    create_assumed_role_iam_client,
    get_authorization_details,
    validate_authorization_details,
    write_authorization_details,
)


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages
        self.filters = []

    def paginate(self, *, Filter):
        self.filters.append(Filter)
        return self.pages.get(tuple(Filter), [])


class FakeIamClient:
    def __init__(self, pages=None, error=None):
        self.paginator = FakePaginator(pages or {})
        self.error = error
        self.operation = None

    def get_paginator(self, operation_name):
        self.operation = operation_name
        if self.error:
            raise self.error
        return self.paginator


class GetAuthorizationDetailsTests(unittest.TestCase):
    def test_assumed_role_client_rejects_invalid_target_identifiers(self):
        with self.assertRaisesRegex(AwsIntegrationError, "12 digits"):
            create_assumed_role_iam_client("123", "AuditRole")
        with self.assertRaisesRegex(AwsIntegrationError, "role-name characters"):
            create_assumed_role_iam_client("123456789012", "path/AuditRole")

    def test_assumed_role_client_uses_sts_credentials_without_live_aws(self):
        sessions = []
        assume_role_calls = []
        iam_client = object()

        class FakeConfig:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        class FakeStsClient:
            def assume_role(self, **kwargs):
                assume_role_calls.append(kwargs)
                return {
                    "Credentials": {
                        "AccessKeyId": "FAKEKEY",
                        "SecretAccessKey": "FAKESECRET",
                        "SessionToken": "FAKETOKEN",
                    }
                }

        class FakeSession:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                sessions.append(self)

            def client(self, service, *, config):
                if service == "sts":
                    return FakeStsClient()
                self.iam_config = config
                return iam_client

        boto3_module = types.ModuleType("boto3")
        boto3_module.Session = FakeSession
        botocore_module = types.ModuleType("botocore")
        botocore_module.__path__ = []
        config_module = types.ModuleType("botocore.config")
        config_module.Config = FakeConfig
        with patch.dict(
            sys.modules,
            {"boto3": boto3_module, "botocore": botocore_module, "botocore.config": config_module},
        ):
            client = create_assumed_role_iam_client("123456789012", "AuditRole", profile="source")

        self.assertIs(client, iam_client)
        self.assertEqual(sessions[0].kwargs, {"profile_name": "source", "region_name": "us-east-1"})
        self.assertEqual(
            assume_role_calls,
            [
                {
                    "RoleArn": "arn:aws:iam::123456789012:role/AuditRole",
                    "RoleSessionName": "aws-iam-security-assessor",
                }
            ],
        )
        self.assertEqual(
            sessions[1].kwargs,
            {
                "aws_access_key_id": "FAKEKEY",
                "aws_secret_access_key": "FAKESECRET",
                "aws_session_token": "FAKETOKEN",
                "region_name": "us-east-1",
            },
        )

    def test_collects_paginated_principals_and_attached_policies(self):
        aws_policy = {
            "PolicyName": "ReadOnly",
            "PolicyId": "ANPAEXAMPLE",
            "Arn": "arn:aws:iam::aws:policy/ReadOnly",
            "Path": "/",
            "DefaultVersionId": "v2",
            "AttachmentCount": 1,
            "PolicyVersionList": [
                {"VersionId": "v1", "Document": {"Statement": []}},
                {"VersionId": "v2", "Document": {"Statement": []}},
            ],
        }
        pages = {
            ("User",): [{"UserDetailList": [{"UserName": "alice"}]}, {"UserDetailList": [{"UserName": "bob"}]}],
            ("Group",): [{"GroupDetailList": [{"GroupName": "developers"}]}],
            ("Role",): [{"RoleDetailList": [{"RoleName": "worker"}]}],
            ("LocalManagedPolicy",): [
                {
                    "Policies": [
                        {
                            "PolicyName": "CustomerAttached",
                            "AttachmentCount": 2,
                            "PolicyVersionList": [{"VersionId": "v1"}, {"VersionId": "v2"}],
                        }
                    ]
                },
                {"Policies": [{"PolicyName": "CustomerUnused", "AttachmentCount": 0}]},
            ],
            ("AWSManagedPolicy",): [{"Policies": [aws_policy]}],
        }
        client = FakeIamClient(pages)
        data = get_authorization_details(client)
        self.assertEqual(client.operation, "get_account_authorization_details")
        self.assertEqual(
            client.paginator.filters,
            [["User"], ["Group"], ["Role"], ["LocalManagedPolicy"], ["AWSManagedPolicy"]],
        )
        self.assertEqual([item["UserName"] for item in data["UserDetailList"]], ["alice", "bob"])
        self.assertEqual(data["GroupDetailList"][0]["GroupName"], "developers")
        self.assertEqual(data["RoleDetailList"][0]["RoleName"], "worker")
        self.assertEqual([p["PolicyName"] for p in data["Policies"]], ["CustomerAttached", "ReadOnly"])
        self.assertEqual(
            data["Policies"][0]["PolicyVersionList"],
            [{"VersionId": "v1"}, {"VersionId": "v2"}],
        )
        self.assertEqual(data["Policies"][1]["PolicyVersionList"], [aws_policy["PolicyVersionList"][1]])

    def test_can_retain_non_default_managed_policy_versions(self):
        policy = {
            "PolicyName": "ReadOnly",
            "AttachmentCount": 1,
            "DefaultVersionId": "v2",
            "PolicyVersionList": [{"VersionId": "v1"}, {"VersionId": "v2"}],
        }
        client = FakeIamClient({("AWSManagedPolicy",): [{"Policies": [policy]}]})
        data = get_authorization_details(client, include_non_default_policy_versions=True)
        self.assertEqual(data["Policies"][0], policy)

    def test_wraps_client_and_response_errors(self):
        with self.assertRaisesRegex(AwsIntegrationError, "Failed to retrieve"):
            get_authorization_details(FakeIamClient(error=RuntimeError("offline failure")))
        malformed = FakeIamClient({("User",): [{"UserDetailList": "not-a-list"}]})
        with self.assertRaisesRegex(AwsIntegrationError, "UserDetailList"):
            get_authorization_details(malformed)

    def test_validates_local_authorization_details_shape(self):
        empty = {key: [] for key in ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")}
        self.assertEqual(validate_authorization_details(empty), empty)
        with self.assertRaises(AwsIntegrationError):
            validate_authorization_details({"UserDetailList": []})
        with self.assertRaises(AwsIntegrationError):
            validate_authorization_details({**empty, "Policies": ["bad"]})

    def test_writes_local_data_as_json_without_aws_access(self):
        data = {key: [] for key in ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "authorization-details.json"
            result = write_authorization_details(data, path)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), data)
        self.assertEqual(result, path)


if __name__ == "__main__":
    unittest.main()
