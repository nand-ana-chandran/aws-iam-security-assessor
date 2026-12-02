"""Tests for exclusion file loading, matching, validation, and result filtering."""

import json
import tempfile
import unittest
from pathlib import Path

from src.detector import detect
from src.exclusions import (
    Exclusions,
    ExclusionsValidationError,
    is_name_excluded,
    load_exclusions,
    parse_exclusions,
)
from src.parser import parse_policy


class ExclusionMatchingTests(unittest.TestCase):
    def test_default_configuration_contains_expected_exclusions(self):
        defaults = Exclusions()
        self.assertTrue(defaults.is_policy_excluded("AdministratorAccess"))
        self.assertTrue(defaults.is_policy_excluded("/aws-service-role/example"))
        self.assertTrue(defaults.is_principal_excluded("service-role/example", "Role"))
        self.assertEqual(
            defaults.include_actions,
            (
                "s3:GetObject",
                "ssm:GetParameter",
                "ssm:GetParameters",
                "ssm:GetParametersByPath",
                "secretsmanager:GetSecretValue",
                "rds:CopyDBSnapshot",
                "rds:CreateDBSnapshot",
            ),
        )

    def test_explicit_empty_mapping_replaces_defaults(self):
        self.assertFalse(Exclusions.from_mapping({}).is_policy_excluded("AdministratorAccess"))

    def test_exact_prefix_suffix_and_case_insensitive_matches(self):
        self.assertTrue(is_name_excluded("AdministratorAccess", ["administratoraccess"]))
        self.assertTrue(is_name_excluded("AWSServiceRoleForLambda", ["awsservicerolefor*"]))
        self.assertTrue(is_name_excluded("ExampleServiceRolePolicy", ["*servicerolepolicy"]))
        self.assertFalse(is_name_excluded("TeamAdmin", ["Admin*"]))

    def test_principal_and_policy_exclusions_use_correct_list(self):
        exclusions = Exclusions.from_mapping(
            {"policies": ["*service-role-policy"], "roles": ["deploy-*"], "users": ["alice"], "groups": ["ops"]}
        )
        self.assertTrue(exclusions.is_policy_excluded("analytics-service-role-policy"))
        self.assertTrue(exclusions.is_principal_excluded("Deploy-Production", "Role"))
        self.assertTrue(exclusions.is_principal_excluded("ALICE", "user"))
        self.assertTrue(exclusions.is_principal_excluded("Ops", "Group"))
        with self.assertRaises(ExclusionsValidationError):
            exclusions.is_principal_excluded("alice", "service")

    def test_include_actions_override_exclusions_and_dedupe(self):
        exclusions = Exclusions.from_mapping(
            {"include-actions": ["s3:GetObject"], "exclude-actions": ["s3:*"]}
        )
        self.assertEqual(
            exclusions.allowed_actions(["s3:GetObject", "s3:GetObject", "s3:PutObject"]),
            ("s3:GetObject",),
        )
        self.assertTrue(exclusions.is_action_always_included("S3:getobject"))
        self.assertTrue(exclusions.is_action_always_excluded("s3:PutObject"))

    def test_known_account_empty_values_are_removed(self):
        exclusions = Exclusions.from_mapping({"known-accounts": ["123456789012", "", "   "]})
        self.assertEqual(exclusions.known_accounts, ("123456789012",))

    def test_rejects_unknown_or_malformed_fields(self):
        for config in (
            {"typo": []},
            {"roles": "ops"},
            {"groups": ["ops", 2]},
            [],
        ):
            with self.subTest(config=config), self.assertRaises(ExclusionsValidationError):
                Exclusions.from_mapping(config)

    def test_empty_patterns_are_ignored(self):
        self.assertFalse(is_name_excluded("anything", [""]))


class ExclusionFileTests(unittest.TestCase):
    def test_parses_yaml_text_with_and_without_utf8_bom(self):
        content = 'exclude-actions:\n  - "s3:GetObject"\ninclude-actions:\n'
        plain = parse_exclusions(content)
        with_bom = parse_exclusions("\ufeff" + content)
        self.assertEqual(plain.exclude_actions, ("s3:GetObject",))
        self.assertEqual(with_bom, plain)

    def test_parses_yaml_text_and_rejects_invalid_configurations(self):
        self.assertEqual(
            parse_exclusions("include-actions:\n  - s3:GetObject\nexclude-actions:\n  - s3:GetObject\n")
            .allowed_actions(["s3:GetObject"]),
            ("s3:GetObject",),
        )
        for content in (
            "exclude-actions: [s3:GetObject]\n",
            "exclude-action:\n  - s3:GetObject\n",
        ):
            with self.subTest(content=content), self.assertRaises(ExclusionsValidationError):
                parse_exclusions(content)

    def test_loads_simple_yaml_and_quoted_comments(self):
        content = """# Exclusions
policies:
  - "AdministratorAccess" # intentional
  - 'Team''s Policy'
roles:
  - deploy-*
exclude-actions:
  - "s3:Delete*"
include-actions:
  - "s3:GetObject"
known-accounts:
  - "123456789012"
users:
groups:
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exclusions.yml"
            path.write_text(content, encoding="utf-8")
            exclusions = load_exclusions(path)
        self.assertEqual(exclusions.policies, ("AdministratorAccess", "Team's Policy"))
        self.assertEqual(exclusions.roles, ("deploy-*",))
        self.assertEqual(exclusions.exclude_actions, ("s3:Delete*",))
        self.assertEqual(exclusions.known_accounts, ("123456789012",))

    def test_loads_json_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exclusions.json"
            path.write_text(json.dumps({"users": ["alice"]}), encoding="utf-8")
            self.assertTrue(load_exclusions(path).is_principal_excluded("Alice", "User"))

    def test_rejects_yaml_features_outside_supported_subset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exclusions.yml"
            path.write_text("roles: [admin]\n", encoding="utf-8")
            with self.assertRaisesRegex(ExclusionsValidationError, "Invalid exclusions file"):
                load_exclusions(path)

    def test_rejects_missing_file(self):
        with self.assertRaisesRegex(ExclusionsValidationError, "Could not read"):
            load_exclusions("no-such-exclusions-file.yml")


class DetectionFilterTests(unittest.TestCase):
    def test_filters_actions_and_paths_and_preserves_not_action_notice(self):
        policy = parse_policy(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
                    {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"},
                    {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
                    {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::protected/*"},
                ]
            }
        )
        result = detect(policy)
        filtered = Exclusions.from_mapping({"exclude-actions": ["s3:GetObject", "iam:PassRole"]}).filter_detection(result)
        self.assertEqual(
            filtered.findings["DataExfiltration"],
            (
                "rds:copydbsnapshot",
                "rds:createdbsnapshot",
                "secretsmanager:getsecretvalue",
                "ssm:getparameter",
                "ssm:getparameters",
                "ssm:getparametersbypath",
            ),
        )
        self.assertNotIn("CreateEC2WithExistingIP", filtered.privilege_escalation_paths)
        self.assertEqual(filtered.not_action_statements, (2,))
        self.assertEqual(filtered.not_resource_statements, (3,))


if __name__ == "__main__":
    unittest.main()
