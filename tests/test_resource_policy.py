"""Tests for broad-principal resource-policy analysis."""

import unittest

from src.resource_policy import ResourcePolicyDocument, ResourcePolicyError


def resource_policy(principal, actions=("sns:Publish",), effect="Allow", **extra):
    return {
        "Statement": {
            "Effect": effect,
            "Principal": principal,
            "Action": list(actions),
            "Resource": "*",
            **extra,
        }
    }


class ResourcePolicyTests(unittest.TestCase):
    def test_detects_wildcard_principal_case(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Principal": {"AWS": "*"},
                    "Effect": "Allow",
                    "Action": ["SNS:Subscribe", "SNS:Publish"],
                    "Resource": "*",
                }
            ],
        }
        self.assertEqual(
            ResourcePolicyDocument(policy).internet_accessible_actions,
            ["SNS:Subscribe", "SNS:Publish"],
        )

    def test_flags_wildcard_principal_actions(self):
        result = ResourcePolicyDocument(resource_policy({"AWS": "*"})).internet_accessible_actions
        self.assertEqual(result, ["sns:Publish"])

    def test_accepts_principal_string_list_and_mixed_mapping(self):
        cases = [
            "*",
            ["arn:aws:iam::123456789012:root", "*"],
            {"AWS": ["arn:aws:iam::123456789012:root", "*"], "Service": "lambda.amazonaws.com"},
        ]
        for principal in cases:
            with self.subTest(principal=principal):
                self.assertEqual(
                    ResourcePolicyDocument(resource_policy(principal)).internet_accessible_actions,
                    ["sns:Publish"],
                )

    def test_deny_and_specific_principal_are_not_public(self):
        denied = resource_policy("*", effect="Deny")
        specific = resource_policy({"AWS": "arn:aws:iam::123456789012:root"})
        self.assertEqual(ResourcePolicyDocument(denied).internet_accessible_actions, [])
        self.assertEqual(ResourcePolicyDocument(specific).internet_accessible_actions, [])

    def test_known_limiting_conditions_suppress_public_finding(self):
        conditions = [
            {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            {"IpAddress": {"aws:SourceIp": "10.0.0.0/16"}},
            {"ArnEquals": {"aws:SourceArn": "arn:aws:iam::123456789012:role/worker"}},
            {"StringLike": {"aws:userid": "AROA12345678901234567:*"}},
            {"StringEquals": {"aws:SourceVpc": "vpc-123"}},
        ]
        for condition in conditions:
            with self.subTest(condition=condition):
                policy = resource_policy("*", Condition=condition)
                self.assertEqual(ResourcePolicyDocument(policy).internet_accessible_actions, [])

    def test_broad_condition_values_are_reported_even_with_specific_principal(self):
        conditions = [
            {"StringLike": {"aws:SourceArn": "arn:aws:iam::*:role/*"}},
            {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
            {"StringLike": {"aws:PrincipalOrgID": "o-*"}},
            {"StringLike": {"aws:userid": "AROA*123"}},
            {"StringLike": {"aws:SourceVpc": "*"}},
        ]
        for condition in conditions:
            with self.subTest(condition=condition):
                policy = resource_policy(
                    "arn:aws:iam::123456789012:root", Condition=condition
                )
                self.assertEqual(ResourcePolicyDocument(policy).internet_accessible_actions, ["sns:Publish"])

    def test_weak_unrecognized_condition_does_not_constrain_wildcard_principal(self):
        policy = resource_policy("*", Condition={"DateGreaterThan": {"aws:CurrentTime": "2030-01-01T00:00:00Z"}})
        self.assertEqual(ResourcePolicyDocument(policy).internet_accessible_actions, ["sns:Publish"])

    def test_arn_condition_with_wildcard_s3_account_is_treated_as_limited(self):
        policy = resource_policy(
            "*", Condition={"ArnLike": {"aws:SourceArn": "arn:aws:s3:::example-bucket/*"}}
        )
        self.assertEqual(ResourcePolicyDocument(policy).internet_accessible_actions, [])

    def test_rejects_invalid_policy_and_statement_shapes(self):
        with self.assertRaises(ResourcePolicyError):
            ResourcePolicyDocument([])
        with self.assertRaises(ResourcePolicyError):
            ResourcePolicyDocument({"Statement": ["bad"]})
        with self.assertRaises(ResourcePolicyError):
            ResourcePolicyDocument(resource_policy({"AWS": 42}))


if __name__ == "__main__":
    unittest.main()
