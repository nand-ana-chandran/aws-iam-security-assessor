"""Tests for risk grouping, context, and severity prioritization."""

import unittest

from src.detector import detect
from src.parser import parse_policy
from src.risk import RISK_DEFINITIONS, classify
from src.trust_policy import detect_trust_policy


class ClassifyTests(unittest.TestCase):
    def test_category_order_and_severity_are_stable(self):
        self.assertEqual(
            list(RISK_DEFINITIONS),
            [
                "PrivilegeEscalation",
                "DataExfiltration",
                "ResourceExposure",
                "ServiceWildcard",
                "CredentialsExposure",
                "InfrastructureModification",
                "DataModification",
                "TaggingModification",
                "NetworkExposure",
                "AssumableByComputeService",
                "AssumableByCrossAccountPrincipal",
                "AssumableByAnyPrincipal",
                "AssumableByAnyPrincipalWithConditions",
            ],
        )
        severity_map = {name: definition.severity for name, definition in RISK_DEFINITIONS.items()}
        self.assertEqual(severity_map["DataModification"], "medium")
        self.assertEqual(severity_map["TaggingModification"], "low")
        self.assertEqual(severity_map["NetworkExposure"], "high")

    def test_equal_severity_trust_findings_follow_documented_order(self):
        result = detect_trust_policy(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::210987654321:root"},
                        "Action": "sts:AssumeRole",
                    },
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "example"}},
                    },
                ]
            }
        )
        assessment = classify(result)
        self.assertEqual(
            [finding.category for finding in assessment.findings],
            ["AssumableByCrossAccountPrincipal", "AssumableByAnyPrincipalWithConditions"],
        )

    def test_groups_categories_and_orders_by_severity(self):
        policy = parse_policy(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                    {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": "*"},
                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                    {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"},
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                ]
            }
        )
        assessment = classify(detect(policy))
        self.assertEqual(
            [finding.category for finding in assessment.findings],
            ["PrivilegeEscalation", "ResourceExposure", "DataExfiltration", "ServiceWildcard", "DataModification", "InfrastructureModification", "TaggingModification"],
        )
        self.assertEqual(
            [finding.severity for finding in assessment.findings],
            ["high", "high", "medium", "medium", "medium", "low", "low"],
        )

    def test_includes_trigger_impact_and_grouped_items(self):
        assessment = classify(
            detect(
                parse_policy(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "ssm:GetParameter"],
                            "Resource": "*",
                        }
                    }
                )
            )
        )
        finding = assessment.findings[0]
        self.assertEqual(finding.category, "DataExfiltration")
        self.assertEqual(finding.item_type, "actions")
        self.assertEqual(len(finding.items), 2)
        self.assertTrue(finding.trigger)
        self.assertTrue(finding.potential_impact)
        self.assertTrue(finding.recommendation)
        self.assertEqual(assessment.item_count, 2)

    def test_returns_no_risk_findings_for_empty_detection(self):
        policy = parse_policy(
            {"Statement": {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::example"}}
        )
        assessment = classify(detect(policy))
        self.assertEqual(assessment.findings, ())
        self.assertEqual(assessment.item_count, 0)

    def test_every_risk_category_has_a_remediation_recommendation(self):
        self.assertTrue(all(definition.recommendation.strip() for definition in RISK_DEFINITIONS.values()))

    def test_explains_escalation_methods_as_paths(self):
        policy = parse_policy(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                    {"Effect": "Allow", "Action": "lambda:CreateFunction", "Resource": "*"},
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"},
                ]
            }
        )
        finding = classify(detect(policy)).findings[0]
        self.assertEqual(finding.category, "PrivilegeEscalation")
        self.assertEqual(finding.item_type, "escalation paths")
        self.assertIn("PassExistingRoleToNewLambdaThenInvoke", finding.items)


if __name__ == "__main__":
    unittest.main()
