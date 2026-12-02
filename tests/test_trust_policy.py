"""Tests for IAM role trust-policy principal classification."""

import unittest

from src.exclusions import Exclusions
from src.risk import classify
from src.trust_policy import COMPUTE_SERVICE_PREFIXES, TrustPolicyError, detect_trust_policy


def trust(principal, action="sts:AssumeRole", effect="Allow", **extra):
    return {"Statement": {"Effect": effect, "Principal": principal, "Action": action, **extra}}


class TrustPolicyTests(unittest.TestCase):
    def test_compute_service_prefixes_are_supported(self):
        self.assertEqual(COMPUTE_SERVICE_PREFIXES, frozenset({"ec2", "eks", "ecs-tasks", "lambda"}))

    def test_recognizes_compute_services_from_supported_principal_shapes(self):
        document = {
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com", "AWS": "123456789012"}, "Action": "sts:AssumeRole"},
                {"Effect": "Allow", "Principal": {"Service": ["ecs-tasks.amazonaws.com", "ec2.amazonaws.com"]}, "Action": ["sts:AssumeRole"]},
            ]
        }
        result = detect_trust_policy(document)
        self.assertEqual(result.findings["AssumableByComputeService"], ("ec2", "ecs-tasks", "lambda"))

    def test_filters_same_account_and_known_accounts_from_cross_account_results(self):
        document = trust(
            {
                "AWS": [
                    "arn:aws:iam::123456789012:root",
                    "arn:aws:iam::210987654321:role/external",
                    "arn:aws:iam::999999999999:user/partner",
                    "555555555555",
                ]
            }
        )
        exclusions = Exclusions.from_mapping({"known-accounts": ["999999999999"]})
        result = detect_trust_policy(document, current_account_id="123456789012", exclusions=exclusions)
        self.assertEqual(
            result.findings["AssumableByCrossAccountPrincipal"],
            ("555555555555", "arn:aws:iam::210987654321:role/external"),
        )

    def test_flags_wildcard_principal_without_condition_as_critical(self):
        assessment = classify(detect_trust_policy(trust("*")))
        self.assertEqual(assessment.findings[0].category, "AssumableByAnyPrincipal")
        self.assertEqual(assessment.findings[0].severity, "critical")

    def test_separates_wildcard_principal_with_condition(self):
        assessment = classify(
            detect_trust_policy(
                trust("*", Condition={"StringEquals": {"sts:ExternalId": "example"}})
            )
        )
        self.assertEqual(assessment.findings[0].category, "AssumableByAnyPrincipalWithConditions")
        self.assertEqual(assessment.findings[0].severity, "medium")

    def test_requires_allow_and_exact_assume_role_action(self):
        statements = [
            trust("*", effect="Deny")["Statement"],
            trust("*", action="sts:AssumeRoleWithSAML")["Statement"],
            trust("*", action="sts:*")["Statement"],
        ]
        result = detect_trust_policy({"Statement": statements})
        self.assertFalse(any(result.findings.values()))

    def test_ignores_non_compute_service_principals(self):
        result = detect_trust_policy(trust({"Service": "events.amazonaws.com"}))
        self.assertEqual(result.findings["AssumableByComputeService"], ())

    def test_rejects_invalid_principal_shapes(self):
        with self.assertRaises(TrustPolicyError):
            detect_trust_policy(trust({"AWS": 123}))
        with self.assertRaises(TrustPolicyError):
            detect_trust_policy({"Statement": ["bad"]})


if __name__ == "__main__":
    unittest.main()
