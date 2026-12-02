"""Tests for policy loading, structural validation, and normalization."""

import json
import tempfile
import unittest
from pathlib import Path

from src.parser import PolicyValidationError, load_policy, parse_policy


class ParsePolicyTests(unittest.TestCase):
    def test_normalizes_string_fields_and_preserves_condition(self):
        policy = parse_policy(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::sample/*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                },
            }
        )
        statement = policy.statements[0]
        self.assertEqual(policy.version, "2012-10-17")
        self.assertEqual(statement.actions, ("s3:GetObject",))
        self.assertEqual(statement.resources, ("arn:aws:s3:::sample/*",))
        self.assertTrue(statement.has_condition)
        self.assertTrue(statement.has_resource_wildcard)
        self.assertFalse(statement.has_fully_unrestricted_resource)

    def test_accepts_lists_and_multiple_statements(self):
        policy = parse_policy(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"},
                    {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
                ]
            }
        )
        self.assertEqual(len(policy.statements), 2)
        self.assertEqual(policy.statements[0].actions, ("s3:GetObject", "s3:ListBucket"))
        self.assertTrue(policy.statements[0].has_resource_wildcard)
        self.assertTrue(policy.statements[0].has_fully_unrestricted_resource)
        self.assertEqual(policy.statements[1].effect, "Deny")

    def test_distinguishes_global_broad_arn_and_specific_resource_scopes(self):
        cases = (
            ("*", True, False, "unrestricted"),
            ("arn:aws:s3:::*/*", False, True, "broad"),
            ("arn:aws:s3:::example-bucket/*", False, True, "scoped"),
            ("arn:aws:ec2:us-east-1:123456789012:instance/*", False, True, "scoped"),
            ("arn:aws:s3:::example-bucket/object-1", False, False, "specific"),
        )
        for resource, unrestricted, wildcard_arn, scope in cases:
            with self.subTest(resource=resource):
                statement = parse_policy({"Statement": {
                    "Effect": "Allow", "Action": "s3:GetObject", "Resource": resource,
                }}).statements[0]
                self.assertEqual(statement.has_fully_unrestricted_resource, unrestricted)
                self.assertEqual(statement.has_wildcard_arn, wildcard_arn)
                self.assertEqual(statement.resource_wildcard_scope, scope)

    def test_keeps_not_action_and_not_resource_without_expanding(self):
        statement = parse_policy(
            {
                "Statement": {
                    "Effect": "Allow",
                    "NotAction": ["iam:*", "organizations:*"] ,
                    "NotResource": "arn:aws:s3:::protected/*",
                }
            }
        ).statements[0]
        self.assertEqual(statement.not_actions, ("iam:*", "organizations:*"))
        self.assertEqual(statement.not_resources, ("arn:aws:s3:::protected/*",))
        self.assertEqual(statement.actions, ())

    def test_accepts_resource_policy_with_principal_and_no_resource(self):
        statement = parse_policy(
            {
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                    "Action": "sts:AssumeRole",
                }
            }
        ).statements[0]
        self.assertEqual(statement.actions, ("sts:AssumeRole",))
        self.assertEqual(statement.resources, ())

    def test_detects_action_wildcards(self):
        statement = parse_policy(
            {"Statement": {"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"}}
        ).statements[0]
        self.assertTrue(statement.has_action_wildcard)

    def test_rejects_non_object_policy(self):
        with self.assertRaisesRegex(PolicyValidationError, "JSON object"):
            parse_policy([])

    def test_rejects_missing_statement(self):
        with self.assertRaisesRegex(PolicyValidationError, "missing required 'Statement'"):
            parse_policy({"Version": "2012-10-17"})

    def test_rejects_empty_statement_array(self):
        with self.assertRaisesRegex(PolicyValidationError, "non-empty"):
            parse_policy({"Statement": []})

    def test_rejects_invalid_effect(self):
        with self.assertRaisesRegex(PolicyValidationError, "Effect"):
            parse_policy({"Statement": {"Effect": "Permit", "Action": "s3:GetObject", "Resource": "*"}})

    def test_requires_exactly_one_action_form(self):
        for fields in ({}, {"Action": "s3:GetObject", "NotAction": "s3:DeleteObject"}):
            with self.subTest(fields=fields), self.assertRaisesRegex(PolicyValidationError, "exactly one"):
                parse_policy({"Statement": {"Effect": "Allow", "Resource": "*", **fields}})

    def test_rejects_wrong_field_types_and_empty_values(self):
        cases = [
            {"Effect": "Allow", "Action": 1, "Resource": "*"},
            {"Effect": "Allow", "Action": [""], "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": []},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": []},
        ]
        for statement in cases:
            with self.subTest(statement=statement), self.assertRaises(PolicyValidationError):
                parse_policy({"Statement": statement})

    def test_condition_shape_is_validated_but_unknown_semantics_are_retained(self):
        valid = parse_policy({"Statement": {
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
        }})
        self.assertTrue(valid.statements[0].has_condition)
        for condition in (
            [], {}, {"StringEquals": []}, {"StringEquals": {"aws:PrincipalOrgID": {"nested": "x"}}},
            {"StringEquals": {"aws:PrincipalOrgID": []}},
        ):
            with self.subTest(condition=condition), self.assertRaises(PolicyValidationError):
                parse_policy({"Statement": {
                    "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": condition,
                }})

    def test_rejects_conflicting_or_missing_resource_forms(self):
        cases = [
            {"Effect": "Allow", "Action": "s3:GetObject"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "NotResource": "x"},
        ]
        for statement in cases:
            with self.subTest(statement=statement), self.assertRaises(PolicyValidationError):
                parse_policy({"Statement": statement})

    def test_loads_file_and_reports_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"Statement": {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}}), encoding="utf-8")
            self.assertEqual(load_policy(path).statements[0].actions, ("s3:ListBucket",))
            path.write_text("{bad json", encoding="utf-8")
            with self.assertRaisesRegex(PolicyValidationError, "Invalid JSON"):
                load_policy(path)


if __name__ == "__main__":
    unittest.main()
