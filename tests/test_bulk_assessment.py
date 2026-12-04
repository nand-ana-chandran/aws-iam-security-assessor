"""Coverage for independent bulk policy validation, assessment, and reports."""

import json
import unittest

from src.bulk_assessment import (
    MAX_POLICY_FILES,
    MAX_POLICY_FILE_BYTES,
    MAX_TOTAL_POLICY_BYTES,
    BulkAssessmentError,
    assess_bulk_policies,
)
from src.report import render_bulk_html


def upload(filename, policy):
    return {"filename": filename, "content": json.dumps(policy)}


class BulkAssessmentTests(unittest.TestCase):
    def test_assesses_multiple_valid_policies_and_aggregates_severity(self):
        result = assess_bulk_policies([
            upload("read.json", {"PolicyName": "Read", "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}),
            upload("network.json", {"PolicyName": "Network", "Statement": {"Effect": "Allow", "Action": "ec2:AuthorizeSecurityGroupIngress", "Resource": "*"}}),
        ])
        self.assertEqual(result["summary"]["policies_uploaded"], 2)
        self.assertEqual(result["summary"]["policies_analysed"], 2)
        self.assertEqual(result["summary"]["policies_failed"], 0)
        self.assertGreaterEqual(result["summary"]["total_findings"], 2)
        self.assertIn("high", result["summary"]["findings_by_severity"])
        self.assertEqual([policy["filename"] for policy in result["policies"]], ["read.json", "network.json"])

    def test_each_upload_failure_is_reported_without_dropping_valid_policy(self):
        result = assess_bulk_policies([
            upload("valid.json", {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}),
            {"filename": "empty.json", "content": "  \n"},
            {"filename": "invalid-json.json", "content": "{oops"},
            {"filename": "missing-statement.json", "content": json.dumps({"Version": "2012-10-17"})},
        ])
        self.assertEqual(result["summary"]["policies_uploaded"], 4)
        self.assertEqual(result["summary"]["policies_analysed"], 1)
        self.assertEqual(result["summary"]["policies_failed"], 3)
        self.assertEqual(
            {item["failure_code"] for item in result["policies"] if item["status"] == "failed"},
            {"empty_file", "invalid_json", "invalid_policy"},
        )

    def test_duplicate_policy_is_validated_then_reported_as_failed(self):
        doc = {"PolicyName": "Same", "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
        result = assess_bulk_policies([
            upload("first.json", doc),
            {"filename": "copy.json", "content": json.dumps(doc, indent=4)},
        ])
        self.assertEqual(result["summary"]["policies_analysed"], 1)
        self.assertEqual(result["summary"]["policies_failed"], 1)
        duplicate = result["policies"][1]
        self.assertEqual(duplicate["failure_code"], "duplicate")
        self.assertEqual(duplicate["duplicate_of"], "policy-1")
        self.assertEqual(duplicate["filename"], "copy.json")

    def test_finding_is_associated_with_policy_filename_and_statement_number(self):
        result = assess_bulk_policies([upload("two-statements.json", {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"},
            ]
        })])
        findings = result["policies"][0]["assessment"]["findings"]
        data_read = next(item for item in findings if item["category"] == "DataExfiltration")
        data_write = next(item for item in findings if item["category"] == "DataModification")
        self.assertEqual(data_read["policy_filename"], "two-statements.json")
        self.assertEqual(data_read["statement_numbers"], [2])
        self.assertEqual(data_write["statement_numbers"], [3])
        self.assertEqual(data_read["statement_association"], "matched")

    def test_statement_provenance_excludes_same_action_with_nonmatching_resource_scope(self):
        result = assess_bulk_policies([upload("scoped-and-global.json", {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::synthetic-bucket/private/*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            ]
        })])
        finding = next(item for item in result["policies"][0]["assessment"]["findings"] if item["category"] == "DataExfiltration")
        self.assertEqual(finding["statement_numbers"], [2])

    def test_service_wildcard_provenance_points_to_wildcard_statement(self):
        result = assess_bulk_policies([upload("service-wildcard.json", {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            ]
        })])
        finding = next(item for item in result["policies"][0]["assessment"]["findings"] if item["category"] == "ServiceWildcard")
        self.assertEqual(finding["statement_numbers"], [2])

    def test_principal_values_are_retained_when_present(self):
        result = assess_bulk_policies([upload("resource-policy.json", {
            "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Principal": {"AWS": ["arn:aws:iam::123456789012:role/synthetic-reader"]}}
        })])
        self.assertIn("arn:aws:iam::123456789012:role/synthetic-reader", result["policies"][0]["principals"])

    def test_html_report_contains_valid_findings_and_failed_files_safely(self):
        result = assess_bulk_policies([
            upload("<policy>.json", {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}),
            {"filename": "broken.json", "content": "{"},
        ])
        html = render_bulk_html(result)
        self.assertIn("Bulk IAM policy assessment", html)
        self.assertIn("<policy>.json", result["policies"][0]["filename"])
        self.assertIn("&lt;policy&gt;.json", html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("Statement(s): 1", html)
        finding = result["policies"][0]["assessment"]["findings"][0]
        self.assertEqual(finding["title"], "Sensitive data access")
        self.assertEqual(finding["affected_statements"][0]["statement"]["Action"], "s3:GetObject")
        self.assertIn("Why this is risky:", html)
        self.assertIn("Potential impact:", html)
        self.assertIn("Recommended corrective action:", html)
        self.assertIn("Policy statement 1", html)
        self.assertIn("broken.json", html)
        self.assertIn("Invalid JSON", html)
        self.assertNotIn("<policy>.json", html)

    def test_batch_limits_are_explicit_and_per_file_size_is_a_failure(self):
        with self.assertRaises(BulkAssessmentError) as raised:
            assess_bulk_policies([{"filename": f"{index}.json", "content": "{}"} for index in range(MAX_POLICY_FILES + 1)])
        self.assertEqual(raised.exception.status_code, 413)
        result = assess_bulk_policies([{"filename": "large.json", "content": " " * (MAX_POLICY_FILE_BYTES + 1)}])
        self.assertEqual(result["policies"][0]["failure_code"], "file_too_large")
        bad_type = assess_bulk_policies([{"filename": "notes.txt", "content": "{}"}])
        self.assertEqual(bad_type["policies"][0]["failure_code"], "unsupported_file_type")
        total_files = [
            {"filename": f"file-{index}.json", "content": " " * MAX_POLICY_FILE_BYTES}
            for index in range(MAX_TOTAL_POLICY_BYTES // MAX_POLICY_FILE_BYTES + 1)
        ]
        with self.assertRaises(BulkAssessmentError) as total_raised:
            assess_bulk_policies(total_files)
        self.assertEqual(total_raised.exception.status_code, 413)


if __name__ == "__main__":
    unittest.main()
