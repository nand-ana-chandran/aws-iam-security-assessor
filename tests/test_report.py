"""Tests for the standalone HTML report."""

import json
import re
import tempfile
import unittest
from pathlib import Path

from src.account_scan import PolicyAssessment, PrincipalReference, scan_authorization_details
from src.detector import detect
from src.parser import parse_policy
from src.report import (
    render_account_html,
    render_html,
    render_json,
    to_json_data,
    write_html_report,
    write_json_report,
)
from src.risk import classify


def make_assessment(action):
    policy = parse_policy(
        {"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}}
    )
    return classify(detect(policy))


class HtmlReportTests(unittest.TestCase):
    def test_renders_findings_and_summary(self):
        html = render_html(make_assessment("s3:GetObject"), "read-policy")
        self.assertIn("read-policy", html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("Medium", html)
        self.assertIn("s3:getobject", html)
        self.assertIn("Risk description:", html)
        self.assertIn("Recommended action:", html)
        self.assertIn("required buckets, parameters, or secrets", html)
        self.assertIn("1 category match", html)
        self.assertIn("AWS access level: Read", html)
        self.assertNotIn("<script", html)

    def test_single_policy_report_has_executive_summary_priorities_and_print_details(self):
        policy = parse_policy({"Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:PutBucketTagging", "Resource": "*"},
        ]})
        assessment = classify(detect(policy))
        html = render_html(assessment, "executive-policy")
        self.assertIn("Executive summary", html)
        self.assertIn("Single Policy scan", html)
        self.assertRegex(html, re.compile(r"Assessment date: \d{4}-\d{2}-\d{2}"))
        self.assertIn("Risk categories", html)
        self.assertIn("Unique IAM actions", html)
        self.assertIn("Category matches", html)
        self.assertIn('aria-label="High: 1 category matches"', html)
        self.assertIn('aria-label="Medium: 1 category matches"', html)
        self.assertIn('aria-label="Low: 1 category matches"', html)
        self.assertIn("<table>", html)
        self.assertIn("Priority recommendations", html)
        self.assertLess(html.index("ResourceExposure:"), html.index("DataModification:"))
        self.assertLess(html.index("DataModification:"), html.index("TaggingModification:"))
        self.assertIn("<details class=\"finding", html)
        self.assertIn("AWS access level: Write", html)
        self.assertIn("Assessment methodology and limitations", html)
        self.assertIn("@media print", html)
        self.assertEqual(assessment.item_count, 3)
        self.assertEqual(assessment.unique_action_count, 3)
        context_html = render_html(make_assessment("s3:BypassGovernanceRetention"))
        self.assertIn("Action-context notes", context_html)
        self.assertIn("Object Lock governance-mode retention", context_html)

    def test_action_context_notes_are_routed_to_their_category_once(self):
        assessment = make_assessment("s3:*")
        html = render_html(assessment)
        service_start = html.index("<summary>ServiceWildcard")
        service_end = html.index("</details>", service_start)
        service_section = html[service_start:service_end]
        note = "s3:bypassgovernanceretention can bypass S3 Object Lock governance-mode retention"
        self.assertNotIn(note, service_section)
        self.assertEqual(html.count(note), 1)
        data_start = html.index("<summary>DataModification")
        data_end = html.index("</details>", data_start)
        self.assertIn(note, html[data_start:data_end])
        self.assertNotIn('id="notes-heading"', html)
        conditional_policy = parse_policy({
            "Statement": {
                "Effect": "Allow", "Action": "s3:PutObjectRetention", "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            }
        })
        conditional_html = render_html(classify(detect(conditional_policy)))
        self.assertIn("[CONDITIONAL]", conditional_html)
        self.assertEqual(conditional_html.count("sets or changes an object&#x27;s retention configuration"), 1)

    def test_account_report_routes_action_context_once_and_keeps_global_limits(self):
        document = {
            "Statement": {
                "Effect": "Allow", "Action": ["s3:*", "s3:PutObjectRetention"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            }
        }
        policies = scan_authorization_details({
            "UserDetailList": [{
                "UserName": "synthetic-user", "UserId": "AIDASYNTHTIC",
                "Arn": "arn:aws:iam::123456789012:user/synthetic-user", "Path": "/",
                "GroupList": [], "AttachedManagedPolicies": [],
                "UserPolicyList": [{"PolicyName": "SyntheticPolicy", "PolicyDocument": document}],
            }],
            "GroupDetailList": [], "RoleDetailList": [], "Policies": [],
        })
        html = render_account_html(policies, "synthetic-account.json")
        note = "s3:putobjectretention sets or changes an object&#x27;s retention configuration"
        self.assertEqual(html.count(note), 1)
        service_start = html.index("<summary>ServiceWildcard")
        service_end = html.index("</details>", service_start)
        self.assertNotIn(note, html[service_start:service_end])
        data_start = html.index("<summary>DataModification")
        data_end = html.index("</details>", data_start)
        self.assertIn(note, html[data_start:data_end])
        notes_start = html.find('<section class="report-section" aria-labelledby="notes-heading">')
        if notes_start >= 0:
            notes_section = html[notes_start:html.index("</section>", notes_start)]
            self.assertNotIn(note, notes_section)
        self.assertIn("[CONDITIONAL]", html)

    def test_account_report_has_aggregate_summary_and_preserves_policy_context(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "authorization-details.json"
        policies = scan_authorization_details(json.loads(fixture.read_text(encoding="utf-8")))
        html = render_account_html(policies, "synthetic-account.json")
        self.assertIn("Account-Level scan", html)
        self.assertIn("2 policy document(s)", html)
        self.assertIn("2 category matches", html)
        self.assertIn("<strong>2</strong><span>Unique IAM actions</span>", html)
        self.assertIn('aria-label="Medium: 2 category matches"', html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("Managed policy: ExampleRead", html)
        self.assertIn("Inline policy: InlineSecretRead", html)
        self.assertIn("User example-reader", html)
        self.assertIn("AWS access level: Read", html)
        self.assertIn("Recommended action:", html)
        self.assertIn("Analysis status by policy", html)
        self.assertIn("Assessment methodology and limitations", html)
        self.assertIn("@media print", html)
        safe_policy = PolicyAssessment(
            source="managed",
            name="ReadOnlyInventory",
            policy_id=None,
            arn=None,
            attached_to=(),
            assessment=make_assessment("s3:ListBucket"),
        )
        with_safe_policy = render_account_html((*policies, safe_policy), "synthetic-account.json")
        self.assertIn("ReadOnlyInventory", with_safe_policy)
        self.assertIn("No catalogued findings", with_safe_policy)
        self.assertIn("Scanned policy inventory", with_safe_policy)

    def test_escapes_policy_name_and_finding_items(self):
        html = render_html(make_assessment("bad<script>:*"), "<img src=x onerror=alert(1)>")
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertIn("bad&lt;script&gt;", html)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<script>", html)

    def test_renders_empty_state(self):
        policy = parse_policy(
            {"Statement": {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::example"}}
        )
        html = render_html(classify(detect(policy)))
        self.assertIn("No catalogued risks were detected.", html)
        self.assertIn("No catalogued risk findings were detected", html)
        self.assertIn("0 risk categories", html)
        self.assertIn("not a definitive AWS effective-permission decision", html)

    def test_writes_a_standalone_utf8_file(self):
        assessment = make_assessment("ecr:GetAuthorizationToken")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            returned_path = write_html_report(assessment, path, "policy-α")
            content = path.read_text(encoding="utf-8")
        self.assertEqual(returned_path, path)
        self.assertIn("policy-α", content)
        self.assertIn("CredentialsExposure", content)
        self.assertIn("<meta name=\"viewport\"", content)

    def test_json_has_versioned_summary_findings_and_limits(self):
        assessment = make_assessment("s3:GetObject")
        data = to_json_data(assessment, "policy-α")
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["policy"]["name"], "policy-α")
        self.assertEqual(data["summary"]["risk_category_count"], 1)
        self.assertEqual(data["summary"]["indicator_count"], 1)
        self.assertEqual(data["summary"]["category_match_count"], 1)
        self.assertEqual(data["summary"]["unique_action_count"], 1)
        self.assertEqual(data["summary"]["indicators_by_severity"], {"medium": 1})
        self.assertEqual(data["findings"][0]["category"], "DataExfiltration")
        self.assertEqual(data["findings"][0]["items"], ["s3:getobject"])
        self.assertIn("recommendation", data["findings"][0])
        self.assertTrue(data["limitations"])
        self.assertIn("not a definitive", data["assessment_basis"])
        self.assertEqual(data["finding_statuses"], ["catalog_rule_match"])

    def test_condition_only_status_is_conditional_not_indeterminate_in_json_and_html(self):
        policy = parse_policy({"Statement": {
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-one"}},
        }})
        self._assert_statuses_in_json_and_html(policy, ["catalog_rule_match", "conditional"])

    def test_scoped_deny_overlap_is_indeterminate_in_json_and_html(self):
        policy = parse_policy({"Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::other/*"},
        ]})
        self._assert_statuses_in_json_and_html(policy, ["catalog_rule_match", "indeterminate"])

    def test_unsupported_construct_status_is_explicit_in_json_and_html(self):
        policy = parse_policy({"Statement": {
            "Effect": "Allow", "Action": "s3:GetObject",
            "NotResource": "arn:aws:s3:::protected/*",
        }})
        self._assert_statuses_in_json_and_html(policy, ["no_catalogued_match", "unsupported"])

    def test_condition_and_unresolved_deny_report_both_statuses_in_json_and_html(self):
        policy = parse_policy({"Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-one"}}},
            {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-two"}}},
        ]})
        self._assert_statuses_in_json_and_html(
            policy, ["catalog_rule_match", "conditional", "indeterminate"]
        )

    def test_ordinary_catalog_match_has_no_uncertainty_status_in_json_and_html(self):
        policy = parse_policy({"Statement": {
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
        }})
        self._assert_statuses_in_json_and_html(policy, ["catalog_rule_match"])

    def _assert_statuses_in_json_and_html(self, policy, expected):
        assessment = classify(detect(policy))
        data = to_json_data(assessment)
        html = render_html(assessment)
        self.assertEqual(data["finding_statuses"], expected)
        self.assertIn("Finding status", html)
        for status in expected:
            self.assertIn(f"<code>{status}</code>", html)
        self.assertEqual(
            "indeterminate" in expected,
            any("[INDETERMINATE]" in note for note in data["analysis_notes"]),
        )

    def test_report_writer_refuses_to_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_json_report(make_assessment("s3:GetObject"), path)
            self.assertEqual(path.read_text(encoding="utf-8"), "keep")

    def test_json_round_trip_and_file_output(self):
        assessment = make_assessment("ecr:GetAuthorizationToken")
        report_text = render_json(assessment, "policy-α")
        expected = json.loads(report_text)
        self.assertEqual(expected["policy"]["name"], "policy-α")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            returned_path = write_json_report(assessment, path, "policy-α")
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), expected)
        self.assertEqual(returned_path, path)

    def test_reports_expanded_not_action_in_both_formats(self):
        policy = parse_policy(
            {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}
        )
        assessment = classify(detect(policy))
        self.assertIn("Statement[0] uses NotAction", render_html(assessment))
        self.assertIn("Statement[0] uses NotAction", render_json(assessment))

    def test_warns_when_allow_not_resource_analysis_is_incomplete(self):
        policy = parse_policy(
            {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "NotResource": "arn:aws:s3:::protected/*",
                }
            }
        )
        assessment = classify(detect(policy))
        note = "Statement[0] uses Allow with NotResource"
        self.assertIn(note, render_html(assessment))
        self.assertIn(note, render_json(assessment))
        self.assertIn("unsupported", to_json_data(assessment)["finding_statuses"])

    def test_renders_account_policies_principals_and_escapes_values(self):
        policy = PolicyAssessment(
            source="inline",
            name="<SensitivePolicy>",
            policy_id="ANPAEXAMPLE",
            arn="arn:aws:iam::123456789012:policy/example",
            attached_to=(PrincipalReference("Group", "developers", "AGROUP"),),
            assessment=make_assessment("s3:GetObject"),
            inherited_by=(PrincipalReference("User", "bob", "AIDABOB"),),
        )
        html = render_account_html((policy,), "account<&>.json")
        self.assertIn("IAM account assessment", html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("&lt;SensitivePolicy&gt;", html)
        self.assertIn("developers", html)
        self.assertIn("Users inheriting this group policy: bob", html)
        self.assertIn("account&lt;&amp;&gt;.json", html)
        self.assertNotIn("<SensitivePolicy>", html)


if __name__ == "__main__":
    unittest.main()
