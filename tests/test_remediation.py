"""Safety tests for proposal-only policy remediation."""

import unittest

from src.remediation import compare_policies, propose_remediation, validate_proposal


def policy(action="s3:*", resource="*", **statement_fields):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource, **statement_fields}
    return {"Version": "2012-10-17", "Statement": [statement]}


class RemediationTests(unittest.TestCase):
    def test_wildcard_action_is_manual_and_never_guessed(self):
        original = policy()
        proposal = propose_remediation(original)
        self.assertEqual(proposal["status"], "requires_manual_review")
        self.assertEqual(proposal["proposed_policy"], original)
        self.assertEqual(proposal["changes"], [])
        self.assertTrue(any("wildcard-action" in item["id"] for item in proposal["findings_requiring_manual_review"]))

    def test_wildcard_resource_is_manual_and_arn_is_not_invented(self):
        original = policy(action="s3:GetObject")
        proposal = propose_remediation(original)
        self.assertEqual(proposal["proposed_policy"], original)
        self.assertTrue(any("wildcard-resource" in item["id"] for item in proposal["findings_requiring_manual_review"]))

    def test_sensitive_finding_does_not_remove_permission(self):
        original = policy(action="secretsmanager:GetSecretValue", resource="arn:aws:secretsmanager:us-east-1:123456789012:secret:demo")
        proposal = propose_remediation(original, [{"category": "CredentialsExposure", "items": ["secretsmanager:getsecretvalue"]}])
        self.assertEqual(proposal["proposed_policy"], original)
        self.assertIn("requires_manual_review", {item["status"] for item in proposal["findings_requiring_manual_review"]})

    def test_privilege_escalation_explains_action_combination_without_removal(self):
        original = policy(action=["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
        proposal = propose_remediation(original, [{"category": "PrivilegeEscalation", "items": ["PassExistingRoleToNewLambdaThenInvoke"]}])
        item = next(item for item in proposal["findings_requiring_manual_review"] if item.get("category") == "PrivilegeEscalation")
        self.assertIn("combination", item["explanation"])
        self.assertEqual(proposal["proposed_policy"], original)

    def test_conditions_and_explicit_deny_are_preserved(self):
        original = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
                {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
            ],
        }
        proposal = propose_remediation(original)
        self.assertEqual(proposal["proposed_policy"], original)
        self.assertTrue(proposal["validation"]["valid"])
        altered = {**original, "Statement": [original["Statement"][0]]}
        result = validate_proposal(original, altered)
        self.assertFalse(result["valid"])
        self.assertTrue(any("Deny" in error for error in result["errors"]))

    def test_unsupported_complement_is_marked_not_remediable(self):
        original = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "NotAction": "iam:Delete*", "NotResource": "arn:aws:s3:::locked"}],
        }
        proposal = propose_remediation(original)
        self.assertEqual(proposal["status"], "not_remediable_automatically")
        self.assertTrue(proposal["unsupported_constructs"])
        self.assertEqual(proposal["proposed_policy"], original)

    def test_invalid_generated_document_is_rejected(self):
        result = validate_proposal(policy(), {"Statement": []})
        self.assertFalse(result["valid"])
        self.assertTrue(result["errors"])

    def test_policy_restriction_is_accepted_but_expansion_rejected(self):
        original = policy(action="s3:Get*", resource="arn:aws:s3:::example/*")
        narrowed = policy(action="s3:GetObject", resource="arn:aws:s3:::example/reports/*")
        expanded = policy(action="s3:PutObject", resource="*")
        self.assertTrue(validate_proposal(original, narrowed)["valid"])
        self.assertFalse(validate_proposal(original, expanded)["valid"])

    def test_conditions_cannot_be_removed_or_weakened(self):
        original = policy(action="s3:GetObject", resource="*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-demo"}})
        changed = policy(action="s3:GetObject", resource="*")
        self.assertFalse(validate_proposal(original, changed)["valid"])

    def test_comparison_does_not_claim_findings_addressed(self):
        original = policy()
        report = compare_policies(original, original)
        self.assertEqual(report["findings_addressed"], [])
        self.assertEqual(report["removed_permissions"], [])
        self.assertIn("not marked addressed", report["note"])


if __name__ == "__main__":
    unittest.main()
