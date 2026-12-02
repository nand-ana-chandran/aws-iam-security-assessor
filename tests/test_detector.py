"""Behavioral tests for the offline risk detector."""

import hashlib
import json
import unittest

from src.detector import (
    CREDENTIALS_EXPOSURE_ACTIONS,
    DATA_EXFILTRATION_ACTIONS,
    PRIVILEGE_ESCALATION_PATHS,
    detect,
)
from src.action_metadata import all_service_prefixes
from src.parser import parse_policy


def policy(*statements):
    return parse_policy({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


class DetectTests(unittest.TestCase):
    def test_detects_unrestricted_sensitive_reads(self):
        result = detect(
            policy(
                allow(["s3:GetObject", "ssm:GetParameter", "secretsmanager:GetSecretValue"]),
            )
        )
        self.assertEqual(
            result.findings["DataExfiltration"],
            ("s3:getobject", "secretsmanager:getsecretvalue", "ssm:getparameter"),
        )

    def test_detects_credential_returning_action(self):
        result = detect(policy(allow("ecr:GetAuthorizationToken")))
        self.assertEqual(result.findings["CredentialsExposure"], ("ecr:getauthorizationtoken",))

    def test_detects_infrastructure_modification(self):
        result = detect(policy(allow("ec2:AuthorizeSecurityGroupIngress")))
        self.assertEqual(result.findings["NetworkExposure"], ("ec2:authorizesecuritygroupingress",))
        self.assertEqual(result.findings["InfrastructureModification"], ())

    def test_sensitive_read_actions_are_not_infrastructure_modification(self):
        result = detect(policy(allow(["s3:GetObject", "secretsmanager:GetSecretValue"])))
        self.assertEqual(
            result.findings["DataExfiltration"],
            ("s3:getobject", "secretsmanager:getsecretvalue"),
        )
        self.assertEqual(result.findings["InfrastructureModification"], ())

    def test_infrastructure_write_actions_remain_infrastructure_modification(self):
        result = detect(policy(allow(["ec2:CreateVolume", "s3:CreateBucket", "s3:PutObject"])))
        self.assertEqual(
            result.findings["InfrastructureModification"],
            ("ec2:createvolume", "s3:createbucket"),
        )
        self.assertEqual(result.findings["DataModification"], ("s3:putobject",))
        self.assertEqual(result.findings["NetworkExposure"], ())

    def test_specific_resource_constraints_suppress_resource_exposure(self):
        result = detect(policy(allow("s3:PutBucketPolicy", "arn:aws:s3:::example-bucket")))
        self.assertEqual(result.findings["ResourceExposure"], ())

    def test_matches_user_scoped_access_key_policy(self):
        result = detect(
            policy(
                allow(
                    [
                        "ecr:GetAuthorizationToken",
                        "ecr:BatchCheckLayerAvailability",
                        "ecr:GetDownloadUrlForLayer",
                        "ecr:GetRepositoryPolicy",
                        "ecr:DescribeRepositories",
                        "ecr:ListImages",
                        "ecr:DescribeImages",
                        "ecr:BatchGetImage",
                        "ecr:InitiateLayerUpload",
                        "ecr:UploadLayerPart",
                        "ecr:CompleteLayerUpload",
                        "ecr:PutImage",
                    ]
                ),
                allow(
                    [
                        "iam:CreateAccessKey",
                        "iam:DeleteAccessKey",
                        "iam:ListAccessKeys",
                        "iam:UpdateAccessKey",
                    ],
                    "arn:aws:iam::*:user/${aws:username}",
                ),
            )
        )
        self.assertEqual(result.findings["CredentialsExposure"], ("ecr:getauthorizationtoken",))
        self.assertEqual(
            result.findings["DataModification"],
            (
                "ecr:completelayerupload",
                "ecr:initiatelayerupload",
                "ecr:putimage",
                "ecr:uploadlayerpart",
            ),
        )
        self.assertEqual(result.findings["ResourceExposure"], ())
        self.assertEqual(result.privilege_escalation_paths, ())

    def test_unrestricted_create_access_key_matches_expected_categories(self):
        result = detect(policy(allow("iam:CreateAccessKey")))
        self.assertNotIn("iam:createaccesskey", result.findings["ResourceExposure"])
        self.assertNotIn("iam:createaccesskey", result.findings["InfrastructureModification"])
        self.assertIn("iam:createaccesskey", result.findings["CredentialsExposure"])
        self.assertIn("CreateAccessKey", result.privilege_escalation_paths)

    def test_separates_unrestricted_access_key_and_data_read_categories(self):
        result = detect(policy(allow(["s3:GetObject", "iam:CreateAccessKey"])))
        self.assertEqual(result.findings["DataExfiltration"], ("s3:getobject",))
        self.assertEqual(result.findings["ResourceExposure"], ())
        self.assertEqual(result.findings["CredentialsExposure"], ("iam:createaccesskey",))
        self.assertEqual(result.findings["InfrastructureModification"], ())
        self.assertEqual(result.privilege_escalation_paths, ("CreateAccessKey",))

    def test_detects_privilege_path_across_statements(self):
        result = detect(
            policy(
                allow("iam:PassRole"),
                allow(["ec2:RunInstances", "ec2:DescribeInstances"]),
            )
        )
        self.assertIn("CreateEC2WithExistingIP", result.privilege_escalation_paths)

    def test_catalog_contains_59_privilege_escalation_signatures(self):
        self.assertEqual(len(PRIVILEGE_ESCALATION_PATHS), 59)

    def test_escalation_catalog_has_stable_fingerprint(self):
        canonical_catalog = json.dumps(
            {name: sorted(actions) for name, actions in sorted(PRIVILEGE_ESCALATION_PATHS.items())},
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        self.assertEqual(
            hashlib.sha256(canonical_catalog).hexdigest(),
            "ed9edd55653676f82c585a8e24aa355020ac369d1b41cad38daa6e3f88e4f493",
        )

    def test_sensitive_action_catalogs_have_stable_fingerprints(self):
        canonical_catalogs = json.dumps(
            {
                "data_exfiltration": sorted(DATA_EXFILTRATION_ACTIONS),
                "credentials_exposure": sorted(CREDENTIALS_EXPOSURE_ACTIONS),
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        self.assertEqual(
            hashlib.sha256(canonical_catalogs).hexdigest(),
            "81a0b9ee5e0eff722445e26e280e931eac74bacb5e5a097fe981fc333bd92e89",
        )

    def test_detects_codebuild_role_pass_path(self):
        result = detect(
            policy(
                allow("iam:PassRole"),
                allow(["codebuild:CreateProject", "codebuild:StartBuild"]),
            )
        )
        self.assertIn("PassExistingRoleToNewCodeBuildProjectThenBuild", result.privilege_escalation_paths)

    def test_detects_combined_access_key_path(self):
        result = detect(policy(allow(["iam:CreateAccessKey", "iam:DeleteAccessKey"])))
        self.assertIn("CreateAndRotateAccessKey", result.privilege_escalation_paths)

    def test_exact_deny_covers_all_allowed_resource_scope(self):
        result = detect(
            policy(
                allow(["s3:GetObject", "s3:PutObject"]),
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*"},
            )
        )
        self.assertEqual(result.findings["DataExfiltration"], ())
        self.assertIn("s3:putobject", result.findings["DataModification"])

    def test_global_deny_covers_all_scoped_allow_resources(self):
        result = detect(
            policy(
                allow("s3:GetObject", ["arn:aws:s3:::one/*", "arn:aws:s3:::two/*"]),
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*"},
            ),
            include_resource_constrained=True,
        )
        self.assertEqual(result.findings["DataExfiltration"], ())

    def test_scoped_deny_does_not_suppress_allow_on_other_resources(self):
        result = detect(
            policy(
                allow("s3:GetObject", ["arn:aws:s3:::one/*", "arn:aws:s3:::two/*"]),
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::one/*"},
            ),
            include_resource_constrained=True,
        )
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])
        self.assertTrue(any("indeterminate" in note for note in result.analysis_notes))

    def test_different_allow_and_deny_conditions_are_indeterminate(self):
        result = detect(
            policy(
                allow("s3:GetObject", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-one"}}),
                {
                    "Effect": "Deny", "Action": "s3:GetObject", "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-two"}},
                },
            )
        )
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])
        self.assertTrue(any("indeterminate" in note for note in result.analysis_notes))

    def test_deny_covering_only_part_of_resource_scope_keeps_finding(self):
        result = detect(
            policy(
                allow("s3:GetObject", ["arn:aws:s3:::one/*", "arn:aws:s3:::two/*"]),
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": ["arn:aws:s3:::one/*"]},
            ),
            include_resource_constrained=True,
        )
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])

    def test_condition_does_not_hide_finding_without_semantic_evaluation(self):
        result = detect(
            policy(
                allow(
                    "s3:GetObject",
                    Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                )
            )
        )
        self.assertEqual(result.findings["DataExfiltration"], ("s3:getobject",))
        self.assertTrue(any("CONDITIONAL" in note for note in result.analysis_notes))

    def test_can_include_conditioned_findings_when_requested(self):
        result = detect(
            policy(
                allow(
                    "s3:GetObject",
                    Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                )
            ),
            include_conditional=True,
        )
        self.assertEqual(result.findings["DataExfiltration"], ("s3:getobject",))

    def test_specific_resource_arn_suppresses_data_read_finding(self):
        result = detect(policy(allow("s3:GetObject", "arn:aws:s3:::example-bucket/reports/*")))
        self.assertEqual(result.findings["DataExfiltration"], ())

    def test_wildcard_arn_resources_keep_sensitive_read_finding(self):
        result = detect(policy(allow("s3:GetObject", "arn:aws:s3:::*/*")))
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])
        self.assertTrue(any("broad wildcard ARN" in note for note in result.analysis_notes))

    def test_bucket_scoped_object_wildcard_is_not_globally_unrestricted(self):
        result = detect(policy(allow("s3:GetObject", "arn:aws:s3:::example-bucket/*")))
        self.assertNotIn("s3:getobject", result.findings["DataExfiltration"])
        self.assertTrue(any("scoped wildcard ARN" in note for note in result.analysis_notes))

    def test_can_include_resource_scoped_actions_for_all_risky_mode(self):
        document = policy(
            allow(
                "s3:GetObject",
                "arn:aws:s3:::example-bucket/reports/*",
                Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            )
        )
        result = detect(
            document,
            include_conditional=True,
            include_resource_constrained=True,
        )
        self.assertEqual(result.findings["DataExfiltration"], ("s3:getobject",))

    def test_all_risky_mode_keeps_read_and_write_categories_distinct(self):
        result = detect(
            policy(
                allow(
                    ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
                    "arn:aws:iam::111122223333:role/MyRole",
                ),
                allow("s3:GetObject", "arn:aws:s3:::mybucket/*"),
                allow("s3:PutBucketAcl", "arn:aws:s3:::mybucket"),
                allow("iam:UpdateAccessKey", "arn:aws:iam::111122223333:user/MyUser"),
                allow(
                    "ec2:AuthorizeSecurityGroupIngress",
                    "arn:aws:ec2:us-east-1:111122223333:security-group/sg-12345678",
                ),
            ),
            include_conditional=True,
            include_resource_constrained=True,
        )
        self.assertEqual(
            result.findings["ResourceExposure"],
            ("iam:updateassumerolepolicy", "s3:putbucketacl"),
        )
        self.assertEqual(result.findings["DataExfiltration"], ("s3:getobject",))
        self.assertEqual(result.findings["CredentialsExposure"], ("iam:updateaccesskey", "sts:assumerole"))
        self.assertEqual(result.findings["InfrastructureModification"], ())
        self.assertEqual(result.privilege_escalation_paths, ("UpdateRolePolicyToAssumeIt",))

    def test_action_pattern_matches_known_catalog_actions(self):
        result = detect(policy(allow("s3:Get*")))
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])

    def test_reports_service_wildcards(self):
        result = detect(policy(allow(["s3:*", "ec2:DescribeInstances"])))
        self.assertEqual(result.service_wildcards, ("s3",))

    def test_global_wildcard_reports_all_database_service_prefixes(self):
        result = detect(policy(allow("*")))
        self.assertEqual(result.service_wildcards, tuple(sorted(all_service_prefixes())))

    def test_not_action_is_expanded_against_all_actions(self):
        result = detect(
            policy(
                {
                    "Effect": "Allow",
                    "NotAction": "iam:*",
                    "Resource": "*",
                }
            )
        )
        self.assertEqual(result.not_action_statements, (0,))
        self.assertIn("s3:getobject", result.findings["DataExfiltration"])

    def test_allow_not_resource_statement_is_marked_as_unsupported(self):
        result = detect(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "NotResource": "arn:aws:s3:::protected/*",
                }
            )
        )
        self.assertEqual(result.not_resource_statements, (0,))
        denied_result = detect(
            policy(
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "NotResource": "arn:aws:s3:::protected/*",
                }
            )
        )
        self.assertEqual(denied_result.not_resource_statements, ())

    def test_resource_scoped_write_is_not_flagged_unless_all_risky_mode_is_enabled(self):
        result = detect(policy(allow("s3:PutBucket*", "arn:aws:s3:::example-bucket")))
        self.assertNotIn("s3:putbucketpolicy", result.findings["ResourceExposure"])
        result = detect(
            policy(allow("s3:PutBucket*", "arn:aws:s3:::example-bucket")),
            include_resource_constrained=True,
        )
        self.assertIn("s3:putbucketpolicy", result.findings["ResourceExposure"])

    def test_access_level_metadata_covers_actions_outside_local_sensitive_lists(self):
        result = detect(policy(allow("ec2:CreateVolume")))
        self.assertIn("ec2:createvolume", result.findings["InfrastructureModification"])

    def test_not_action_with_specific_resource_expands_but_keeps_resource_scope(self):
        result = detect(
            policy(
                {
                    "Effect": "Allow",
                    "NotAction": "s3:DeleteObject",
                    "Resource": "arn:aws:s3:::example-bucket/*",
                }
            )
        )
        self.assertEqual(result.not_action_statements, (0,))
        self.assertNotIn("s3:getobject", result.findings["DataExfiltration"])


if __name__ == "__main__":
    unittest.main()
