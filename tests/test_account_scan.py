"""Offline tests for account authorization-details scanning."""

from hashlib import sha256
import json
import unittest

from src.account_scan import AccountScanError, policy_assessment_key, scan_authorization_details
from src.exclusions import Exclusions


def policy_document(action, resource="*"):
    return {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": action, "Resource": resource}}


def account_data():
    managed_arn = "arn:aws:iam::123456789012:policy/CustomerRead"
    return {
        "UserDetailList": [
            {
                "UserName": "alice",
                "UserId": "AIDAALICE",
                "Arn": "arn:aws:iam::123456789012:user/alice",
                "Path": "/",
                "GroupList": ["developers"],
                "AttachedManagedPolicies": [{"PolicyArn": managed_arn}],
                "UserPolicyList": [
                    {"PolicyName": "AliceInline", "PolicyDocument": policy_document("ecr:GetAuthorizationToken")}
                ],
            }
        ],
        "GroupDetailList": [
            {
                "GroupName": "developers",
                "GroupId": "AGROUP",
                "Path": "/",
                "AttachedManagedPolicies": [{"PolicyArn": managed_arn}],
                "GroupPolicyList": [
                    {"PolicyName": "GroupInline", "PolicyDocument": policy_document("s3:GetObject")}
                ],
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": "worker",
                "RoleId": "AROA123",
                "Arn": "arn:aws:iam::123456789012:role/worker",
                "Path": "/",
                "AttachedManagedPolicies": [{"PolicyArn": managed_arn}],
                "RolePolicyList": [],
            }
        ],
        "Policies": [
            {
                "PolicyName": "CustomerRead",
                "PolicyId": "ANPACUSTOMER",
                "Arn": managed_arn,
                "Path": "/",
                "DefaultVersionId": "v2",
                "AttachmentCount": 2,
                "PolicyVersionList": [
                    {"VersionId": "v1", "IsDefaultVersion": False, "Document": policy_document("s3:PutObject")},
                    {"VersionId": "v2", "IsDefaultVersion": True, "Document": policy_document("s3:GetObject")},
                ],
            },
            {
                "PolicyName": "Unused",
                "PolicyId": "ANPAUNUSED",
                "Arn": "arn:aws:iam::123456789012:policy/Unused",
                "Path": "/",
                "DefaultVersionId": "v1",
                "AttachmentCount": 0,
                "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": policy_document("s3:PutObject")}],
            },
        ],
    }


class AccountScanTests(unittest.TestCase):
    def test_scans_managed_and_inline_policies_and_links_principals(self):
        results = scan_authorization_details(account_data())
        self.assertEqual([(item.source, item.name) for item in results], [
            ("managed", "CustomerRead"),
            ("managed", "Unused"),
            ("inline", "AliceInline"),
            ("inline", "GroupInline"),
        ])
        managed = results[0]
        self.assertEqual({principal.name for principal in managed.attached_to}, {"alice", "worker", "developers"})
        self.assertEqual([principal.name for principal in managed.inherited_by], ["alice"])
        self.assertEqual([principal.name for principal in results[3].inherited_by], ["alice"])
        self.assertEqual(managed.assessment.findings[0].category, "DataExfiltration")
        self.assertEqual(results[2].assessment.findings[0].category, "CredentialsExposure")
        self.assertEqual(results[3].assessment.findings[0].category, "DataExfiltration")
        self.assertEqual(results[1].attached_to, ())
        self.assertEqual(results[1].assessment.findings[0].items, ("s3:putobject",))

    def test_uses_default_managed_policy_version(self):
        result = scan_authorization_details(account_data())[0]
        self.assertEqual(result.assessment.findings[0].items, ("s3:getobject",))
        self.assertNotEqual(result.assessment.findings[0].items, ("s3:putobject",))

    def test_account_scan_separates_sensitive_reads_from_infrastructure_writes(self):
        data = account_data()
        data["UserDetailList"][0]["UserPolicyList"] = [
            {"PolicyName": "SecretRead", "PolicyDocument": policy_document("secretsmanager:GetSecretValue")}
        ]
        results = {item.name: item for item in scan_authorization_details(data)}

        for policy_name in ("CustomerRead", "SecretRead"):
            categories = {finding.category for finding in results[policy_name].assessment.findings}
            self.assertIn("DataExfiltration", categories)
            self.assertNotIn("InfrastructureModification", categories)

        write_categories = {finding.category for finding in results["Unused"].assessment.findings}
        self.assertIn("DataModification", write_categories)
        self.assertNotIn("InfrastructureModification", write_categories)

    def test_excludes_principals_and_policy_names(self):
        exclusions = Exclusions.from_mapping({"users": ["alice"], "policies": ["GroupInline"]})
        results = scan_authorization_details(account_data(), exclusions)
        names = [result.name for result in results]
        self.assertEqual(names, ["CustomerRead", "Unused"])
        attached_names = [principal.name for principal in results[0].attached_to]
        self.assertEqual(attached_names, ["developers", "worker"])
        self.assertEqual(results[0].inherited_by, ())

    def test_excludes_managed_policy_by_arn(self):
        data = account_data()
        exclusions = Exclusions.from_mapping({"policies": ["*policy/CustomerRead"]})
        results = scan_authorization_details(data, exclusions)
        self.assertEqual([result.name for result in results if result.source == "managed"], ["Unused"])

    def test_excludes_inline_policy_by_stable_document_id(self):
        inline_document = account_data()["UserDetailList"][0]["UserPolicyList"][0]["PolicyDocument"]
        inline_id = sha256(json.dumps(inline_document).encode("utf-8")).hexdigest()
        exclusions = Exclusions.from_mapping({"policies": [inline_id]})
        results = scan_authorization_details(account_data(), exclusions)
        self.assertNotIn("AliceInline", [result.name for result in results])
        group_policy = next(result for result in results if result.name == "GroupInline")
        self.assertEqual(group_policy.policy_id, sha256(json.dumps(policy_document("s3:GetObject")).encode("utf-8")).hexdigest())

    def test_same_inline_document_has_same_id_across_principals(self):
        data = account_data()
        shared_document = policy_document("s3:GetObject")
        data["UserDetailList"][0]["UserPolicyList"] = [
            {"PolicyName": "SharedForAlice", "PolicyDocument": shared_document}
        ]
        data["RoleDetailList"][0]["RolePolicyList"] = [
            {"PolicyName": "SharedForWorker", "PolicyDocument": shared_document}
        ]
        shared_results = [
            result for result in scan_authorization_details(data)
            if result.name in {"SharedForAlice", "SharedForWorker"}
        ]
        self.assertEqual(len(shared_results), 2)
        self.assertEqual(shared_results[0].policy_id, shared_results[1].policy_id)
        self.assertEqual(
            {result.attached_to[0].name for result in shared_results},
            {"alice", "worker"},
        )
        self.assertNotEqual(
            policy_assessment_key(shared_results[0]),
            policy_assessment_key(shared_results[1]),
        )
        self.assertEqual(shared_results[0].policy_document, shared_results[1].policy_document)

    def test_conditioned_policy_findings_are_retained_and_annotated(self):
        data = account_data()
        data["UserDetailList"][0]["UserPolicyList"] = [
            {
                "PolicyName": "Conditional",
                "PolicyDocument": {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                    }
                },
            }
        ]
        result = next(item for item in scan_authorization_details(data) if item.name == "Conditional")
        self.assertEqual(result.assessment.findings[0].category, "DataExfiltration")
        self.assertTrue(any("CONDITIONAL" in note for note in result.assessment.analysis_notes))
        included = next(item for item in scan_authorization_details(data, include_conditional=True) if item.name == "Conditional")
        self.assertEqual(included.assessment.findings[0].category, "DataExfiltration")

    def test_can_include_conditioned_and_resource_scoped_findings(self):
        data = account_data()
        data["Policies"][0]["PolicyVersionList"][1]["Document"] = {
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::example-bucket/reports/*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            }
        }
        default = scan_authorization_details(data)
        inclusive = scan_authorization_details(
            data,
            include_conditional=True,
            include_resource_constrained=True,
        )
        self.assertEqual(default[0].assessment.findings, ())
        self.assertTrue(any("CONDITIONAL" in note for note in default[0].assessment.analysis_notes))
        self.assertEqual(inclusive[0].assessment.findings[0].items, ("s3:getobject",))

    def test_scans_role_trust_policy_and_filters_current_account(self):
        data = account_data()
        data["RoleDetailList"][0]["AssumeRolePolicyDocument"] = {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root", "Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        }
        results = scan_authorization_details(data)
        trust_result = next(result for result in results if result.source == "trust")
        self.assertEqual(trust_result.attached_to[0].name, "worker")
        self.assertEqual(
            [finding.category for finding in trust_result.assessment.findings],
            ["AssumableByComputeService"],
        )

    def test_omits_immutable_aws_service_roles_by_default(self):
        data = account_data()
        role = data["RoleDetailList"][0]
        role["Path"] = "/aws-service-role/lambda.amazonaws.com/"
        role["AssumeRolePolicyDocument"] = {
            "Statement": {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        }
        results = scan_authorization_details(data)
        self.assertFalse(any("worker" in result.name for result in results))
        self.assertNotIn("worker", [p.name for result in results for p in result.attached_to])

    def test_rejects_managed_policy_without_a_default_version(self):
        data = account_data()
        data["Policies"][0]["PolicyVersionList"] = []
        with self.assertRaisesRegex(AccountScanError, "no default document version"):
            scan_authorization_details(data)

    def test_rejects_malformed_account_shape(self):
        with self.assertRaises(AccountScanError):
            scan_authorization_details({"UserDetailList": []})

    def test_adds_policy_context_to_invalid_documents(self):
        data = account_data()
        data["UserDetailList"][0]["UserPolicyList"] = [
            {"PolicyName": "BrokenInline", "PolicyDocument": {"Statement": []}}
        ]
        with self.assertRaisesRegex(AccountScanError, "BrokenInline"):
            scan_authorization_details(data)


if __name__ == "__main__":
    unittest.main()
