"""Regression coverage for security impacts distinct from AWS access levels."""

import json
from pathlib import Path
import unittest

from src.account_scan import scan_authorization_details
from src.detector import detect
from src.parser import parse_policy
from src.report import render_account_html, render_html, to_account_json_data, to_json_data
from src.risk import classify


def _policy(actions):
    return {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": actions, "Resource": "*"}}


def _account(document):
    return {
        "UserDetailList": [{
            "UserName": "synthetic-user", "UserId": "AIDASYNTHTIC",
            "Arn": "arn:aws:iam::123456789012:user/synthetic-user", "Path": "/",
            "GroupList": [], "AttachedManagedPolicies": [],
            "UserPolicyList": [{"PolicyName": "SyntheticPolicy", "PolicyDocument": document}],
        }],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": [],
    }


class ImpactClassificationTests(unittest.TestCase):
    def assert_categories(self, action, expected, excluded=()):
        document = _policy(action)
        single = classify(detect(parse_policy(document)))
        categories = {finding.category for finding in single.findings}
        for category in expected:
            self.assertIn(category, categories, action)
        for category in excluded:
            self.assertNotIn(category, categories, action)

        account = scan_authorization_details(_account(document))
        self.assertEqual(len(account), 1)
        account_categories = {finding.category for finding in account[0].assessment.findings}
        self.assertEqual(account_categories, categories)

    def test_five_s3_data_plane_actions_are_data_modification(self):
        for action in (
            "s3:PutObject", "s3:DeleteObject", "s3:RestoreObject",
            "s3:AbortMultipartUpload", "s3:ReplicateObject",
        ):
            with self.subTest(action=action):
                self.assert_categories(action, {"DataModification"}, {"InfrastructureModification", "ResourceExposure"})

    def test_s3_copy_and_multipart_operations_are_not_infrastructure_changes(self):
        for action in ("s3:CopyObject", "s3:CreateMultipartUpload"):
            with self.subTest(action=action):
                self.assert_categories(action, {"DataModification"}, {"InfrastructureModification"})

    def test_control_plane_changes_remain_infrastructure_modification(self):
        for action in ("s3:CreateBucket", "s3:PutBucketVersioning", "ec2:CreateVolume"):
            with self.subTest(action=action):
                self.assert_categories(action, {"InfrastructureModification"}, {"DataModification"})

    def test_tag_only_action_is_tagging_modification(self):
        for action in ("s3:PutBucketTagging", "s3:PutObjectTagging", "ec2:CreateTags"):
            with self.subTest(action=action):
                self.assert_categories(action, {"TaggingModification"}, {"InfrastructureModification", "DataModification"})

    def test_bucket_policy_and_acl_actions_are_resource_exposure(self):
        for action in (
            "s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl",
            "s3:PutObjectVersionAcl", "s3:PutBucketPublicAccessBlock",
            "s3:PutAccessPointPublicAccessBlock", "s3:PutAccountPublicAccessBlock",
            "s3:PutBucketOwnershipControls", "s3:PutBucketABAC",
        ):
            with self.subTest(action=action):
                self.assert_categories(action, {"ResourceExposure"}, {"InfrastructureModification", "DataModification"})

    def test_access_grants_removal_actions_revoke_or_remove_access_configuration(self):
        for action in (
            "s3:DeleteAccessGrant", "s3:DeleteAccessGrantsInstance",
            "s3:DeleteAccessGrantsLocation", "s3:DeleteAccessGrantsInstanceResourcePolicy",
        ):
            with self.subTest(action=action):
                self.assert_categories(
                    action, {"InfrastructureModification"}, {"ResourceExposure"}
                )

    def test_resource_policy_deletion_remains_policy_state_dependent_exposure(self):
        for action in (
            "s3:DeleteAccessPointPolicy",
            "s3:DeleteAccessPointPolicyForObjectLambda",
            "s3:DeleteBucketPolicy",
        ):
            with self.subTest(action=action):
                self.assert_categories(action, {"ResourceExposure"}, {"InfrastructureModification"})

    def test_reviewed_policy_and_acl_writes_remain_resource_exposure(self):
        for action in (
            "s3:PutAccessGrantsInstanceResourcePolicy", "s3:PutAccessPointPolicy",
            "s3:PutAccessPointPolicyForObjectLambda", "s3:PutBucketPolicy",
            "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:PutBucketOwnershipControls",
        ):
            with self.subTest(action=action):
                self.assert_categories(action, {"ResourceExposure"}, {"InfrastructureModification"})

    def test_category_overlap_is_preserved_when_service_wildcard_has_multiple_impacts(self):
        self.assert_categories(
            "s3:*", {"ServiceWildcard", "ResourceExposure", "DataModification"}
        )

    def test_other_permission_grant_actions_remain_resource_exposure(self):
        for action in ("lambda:AddPermission", "iam:AddUserToGroup", "kms:CreateGrant"):
            with self.subTest(action=action):
                self.assert_categories(action, {"ResourceExposure"}, {"InfrastructureModification"})

    def test_reviewed_object_governance_actions_keep_data_modification_with_specific_context(self):
        for action, expected_note in (
            ("s3:PutObjectLegalHold", "legal hold ON or OFF"),
            ("s3:PutObjectRetention", "governance-mode retention separately requires"),
        ):
            with self.subTest(action=action):
                self.assert_categories(action, {"DataModification"}, {"ResourceExposure", "InfrastructureModification"})
                result = classify(detect(parse_policy(_policy(action))))
                finding = next(f for f in result.findings if f.category == "DataModification")
                self.assertIn("retention and legal-hold settings", finding.recommendation)
                self.assertTrue(any(expected_note in note for note in result.analysis_notes))

    def test_bucket_ownership_controls_are_resource_exposure_with_acl_context(self):
        self.assert_categories("s3:PutBucketOwnershipControls", {"ResourceExposure"}, {"InfrastructureModification"})
        result = classify(detect(parse_policy(_policy("s3:PutBucketOwnershipControls"))))
        finding = next(f for f in result.findings if f.category == "ResourceExposure")
        self.assertIn("ownership-control changes", finding.recommendation)
        self.assertTrue(any("whether ACLs are honored" in note for note in result.analysis_notes))

    def test_access_grants_identity_center_association_remains_control_plane_config(self):
        self.assert_categories("s3:AssociateAccessGrantsIdentityCenter", {"InfrastructureModification"}, {"ResourceExposure"})
        result = classify(detect(parse_policy(_policy("s3:AssociateAccessGrantsIdentityCenter"))))
        self.assertTrue(any("does not create an object-level grant" in note for note in result.analysis_notes))

    def test_governance_bypass_is_data_governance_impact_not_exposure(self):
        self.assert_categories("s3:BypassGovernanceRetention", {"DataModification"}, {"ResourceExposure", "InfrastructureModification"})
        assessment = classify(detect(parse_policy(_policy("s3:BypassGovernanceRetention"))))
        self.assertTrue(any("Object Lock governance-mode retention" in note for note in assessment.analysis_notes))

    def test_object_owner_override_is_data_ownership_impact_not_exposure(self):
        self.assert_categories("s3:ObjectOwnerOverrideToBucketOwner", {"DataModification"}, {"ResourceExposure", "InfrastructureModification"})
        assessment = classify(detect(parse_policy(_policy("s3:ObjectOwnerOverrideToBucketOwner"))))
        self.assertTrue(any("object-ownership impact" in note for note in assessment.analysis_notes))

    def test_security_group_ingress_is_network_exposure(self):
        self.assert_categories(
            "ec2:AuthorizeSecurityGroupIngress",
            {"NetworkExposure"},
            {"InfrastructureModification", "ResourceExposure"},
        )
        result = classify(detect(parse_policy(_policy("ec2:AuthorizeSecurityGroupIngress"))))
        finding = next(f for f in result.findings if f.category == "NetworkExposure")
        self.assertEqual(finding.severity, "high")
        self.assertIn("network-rule changes", finding.recommendation)
        self.assertIn("peer ranges", finding.recommendation)

    def test_json_html_and_account_reports_show_metadata_and_unique_counts(self):
        document = _policy([
            "s3:PutObject", "s3:PutBucketPolicy", "iam:CreateAccessKey",
            "s3:CreateBucket", "s3:PutBucketTagging", "ec2:AuthorizeSecurityGroupIngress",
        ])
        assessment = classify(detect(parse_policy(document)))
        data = to_json_data(assessment)
        self.assertGreater(data["summary"]["category_match_count"], data["summary"]["unique_action_count"])
        self.assertEqual(data["summary"]["indicators_by_severity"], {"high": 4, "medium": 1, "low": 2})
        object_finding = next(f for f in data["findings"] if f["category"] == "DataModification")
        self.assertEqual(object_finding["action_metadata"][0]["aws_access_levels"], ["Write"])
        self.assertIn("category_match_count", data["summary"])
        self.assertIn("unique_action_count", data["summary"])
        html = render_html(assessment)
        self.assertIn("AWS access level: Write", html)
        self.assertIn("category matches", html)
        self.assertIn("Unique IAM actions", html)
        for category in ("DataModification", "InfrastructureModification", "TaggingModification", "NetworkExposure"):
            self.assertIn(category, html)
        network_json = next(f for f in data["findings"] if f["category"] == "NetworkExposure")
        self.assertEqual(network_json["severity"], "high")
        self.assertIn("peer ranges", network_json["recommendation"])

        account_results = scan_authorization_details(_account(document))
        account_data = to_account_json_data(account_results)
        self.assertGreater(account_data["summary"]["category_match_count"], account_data["summary"]["unique_action_count"])
        self.assertEqual(account_data["summary"]["indicators_by_severity"], {"high": 4, "medium": 1, "low": 2})
        account_findings = account_data["policies"][0]["assessment"]["findings"]
        for category in ("DataModification", "InfrastructureModification", "TaggingModification", "NetworkExposure"):
            self.assertIn(category, {finding["category"] for finding in account_findings})
        self.assertTrue(all(finding.get("action_metadata") is not None for finding in account_findings if finding["item_type"] == "actions"))
        account_html = render_account_html(account_results)
        self.assertIn("AWS access level: Write", account_html)
        self.assertIn("category matches", account_html)
        self.assertIn("peer ranges", account_html)

    def test_synthetic_authorization_details_fixture_keeps_read_findings_and_principal_links(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "authorization-details.json"
        authorization_details = json.loads(fixture.read_text(encoding="utf-8"))
        assessments = scan_authorization_details(authorization_details)
        self.assertEqual([item.name for item in assessments], ["ExampleRead", "InlineSecretRead"])
        self.assertEqual([principal.name for principal in assessments[0].attached_to], ["example-reader"])
        self.assertEqual([principal.name for principal in assessments[1].attached_to], ["example-reader"])
        for item in assessments:
            self.assertEqual({finding.category for finding in item.assessment.findings}, {"DataExfiltration"})
            self.assertNotIn("InfrastructureModification", {finding.category for finding in item.assessment.findings})
        report = to_account_json_data(assessments, "authorization-details.json")
        self.assertEqual(report["summary"]["category_match_count"], 2)
        self.assertEqual(report["summary"]["unique_action_count"], 2)
        self.assertEqual(report["summary"]["indicators_by_severity"], {"medium": 2})
        action_metadata = [
            metadata
            for policy in report["policies"]
            for finding in policy["assessment"]["findings"]
            for metadata in finding["action_metadata"]
        ]
        self.assertEqual(len(action_metadata), 2)
        self.assertTrue(all(metadata["aws_access_levels"] == ["Read"] for metadata in action_metadata))
        html = render_account_html(assessments, "authorization-details.json")
        self.assertIn("example-reader", html)
        self.assertIn("AWS access level: Read", html)
        self.assertIn("category matches", html)
        self.assertIn("Unique IAM actions", html)
        self.assertIn("not a definitive AWS effective-permission decision", html)
        self.assertTrue(report["limitations"])


if __name__ == "__main__":
    unittest.main()
