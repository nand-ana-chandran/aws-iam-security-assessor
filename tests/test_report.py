"""Tests for the standalone HTML report."""

import json
import re
import tempfile
import unittest
from pathlib import Path

from src.account_scan import PolicyAssessment, PrincipalReference, scan_authorization_details
from src.bulk_assessment import assess_bulk_policies
from src.detector import detect
from src.parser import parse_policy
from src.report import (
    render_account_html,
    render_bulk_html,
    render_html,
    render_json,
    to_account_json_data,
    to_json_data,
    write_html_report,
    write_json_report,
)
from src.risk import RISK_DEFINITIONS, RiskAssessment, RiskFinding, classify


def make_assessment(action):
    policy = parse_policy(
        {"Statement": {"Effect": "Allow", "Action": action, "Resource": "*"}}
    )
    return classify(detect(policy))


class HtmlReportTests(unittest.TestCase):
    def test_finding_explanation_json_and_html_include_proven_statement_safely(self):
        document = {"Version": "2012-10-17", "Statement": [{
            "Sid": "<script>alert(1)</script>", "Effect": "Allow",
            "Action": "s3:GetObject", "Resource": "*",
        }]}
        assessment = classify(detect(parse_policy(document)))
        report = to_json_data(assessment, "synthetic-read", document)
        finding = report["findings"][0]
        self.assertEqual(finding["title"], "Sensitive data access")
        self.assertTrue(finding["explanation"])
        self.assertTrue(finding["potential_impact"])
        self.assertTrue(finding["recommendation"])
        self.assertEqual(finding["affected_resources"], ["*"])
        self.assertEqual(finding["affected_statements"][0]["statement_number"], 1)
        self.assertEqual(finding["remediation_guidance"]["status"], "proposal_not_generated")
        self.assertTrue(finding["remediation_guidance"]["review_required"])
        html = render_html(assessment, "synthetic-read", document)
        self.assertIn("Why this is risky:", html)
        self.assertIn("Potential impact:", html)
        self.assertIn("Recommended corrective action:", html)
        self.assertIn("Policy statement 1", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_unknown_category_and_missing_policy_metadata_use_safe_fallbacks(self):
        finding = RiskFinding("FutureCategory", "low", ("example:item",), "matched", "impact", "review it", "actions")
        assessment = RiskAssessment((finding,))
        record = to_json_data(assessment)["findings"][0]
        self.assertEqual(record["title"], "FutureCategory")
        self.assertEqual(record["affected_statements"], [])
        self.assertEqual(record["affected_resources"], [])
        self.assertTrue(record["explanation"])
        self.assertEqual(set(RISK_DEFINITIONS), {
            "PrivilegeEscalation", "DataExfiltration", "ResourceExposure", "ServiceWildcard",
            "CredentialsExposure", "InfrastructureModification", "DataModification",
            "TaggingModification", "NetworkExposure", "AssumableByComputeService",
            "AssumableByCrossAccountPrincipal", "AssumableByAnyPrincipal",
            "AssumableByAnyPrincipalWithConditions",
        })
        for definition in RISK_DEFINITIONS.values():
            self.assertTrue(definition.trigger)
            self.assertTrue(definition.explanation)
            self.assertTrue(definition.potential_impact)
            self.assertTrue(definition.recommendation)

    def test_all_catalogued_categories_serialize_explanation_impact_and_guidance(self):
        for category, definition in RISK_DEFINITIONS.items():
            finding = RiskFinding(
                category, definition.severity, ("synthetic-item",), definition.trigger,
                definition.potential_impact, definition.recommendation, definition.item_type,
            )
            serialized = to_json_data(RiskAssessment((finding,)))['findings'][0]
            with self.subTest(category=category):
                self.assertTrue(serialized["title"])
                self.assertEqual(serialized["explanation"], definition.explanation)
                self.assertEqual(serialized["potential_impact"], definition.potential_impact)
                self.assertEqual(serialized["recommendation"], definition.recommendation)
                self.assertEqual(serialized["remediation_guidance"]["status"], "proposal_not_generated")

    def test_account_html_and_json_include_policy_specific_statement_excerpts(self):
        document = {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
        policy = PolicyAssessment(
            source="inline", name="synthetic-inline", policy_id=None, arn=None,
            attached_to=(PrincipalReference("User", "synthetic-reader", "USERID"),),
            assessment=classify(detect(parse_policy(document))), policy_document=document,
        )
        data = to_account_json_data((policy,))
        finding = data["policies"][0]["assessment"]["findings"][0]
        self.assertEqual(finding["affected_statements"][0]["statement"]["Action"], "s3:GetObject")
        self.assertEqual(finding["affected_principals"][0]["name"], "synthetic-reader")
        html = render_account_html((policy,))
        self.assertIn("Policy statement 1", html)
        self.assertIn("synthetic-reader", html)

    def test_renders_findings_and_summary(self):
        html = render_html(make_assessment("s3:GetObject"), "read-policy")
        self.assertIn("read-policy", html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("Medium", html)
        self.assertIn("s3:getobject", html)
        self.assertIn("Why this is risky:", html)
        self.assertIn("Recommended corrective action:", html)
        self.assertIn("required buckets, parameters, or secrets", html)
        self.assertIn("1 category match", html)
        self.assertIn("AWS access level: Read", html)
        self.assertNotIn("<script", html)

    def test_single_policy_report_has_compact_summary_and_category_grouped_details(self):
        policy = parse_policy({"Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:PutBucketTagging", "Resource": "*"},
        ]})
        assessment = classify(detect(policy))
        html = render_html(assessment, "executive-policy")
        self.assertIn("Executive summary", html)
        self.assertIn("Single Policy scan", html)
        self.assertRegex(html, re.compile(r"Report generated: \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC"))
        self.assertIn("Risk categories", html)
        self.assertIn("Unique IAM actions", html)
        self.assertIn("Category matches", html)
        self.assertIn('aria-label="Severity distribution: Critical 0, High 1, Medium 1, Low 1"', html)
        self.assertIn("33.3%", html)
        self.assertIn("Risk category distribution", html)
        self.assertIn("<table>", html)
        self.assertNotIn("Priority recommendations", html)
        self.assertIn("ResourceExposure", html)
        self.assertIn("DataModification", html)
        self.assertIn("TaggingModification", html)
        self.assertIn("Recommended corrective action:", html)
        self.assertIn("<details class=\"finding", html)
        self.assertIn("AWS access level: Write", html)
        self.assertIn("Assessment methodology and limitations", html)
        self.assertIn("@media print", html)
        self.assertIn("counter(page)", html)
        self.assertNotIn("Remediation proposal review", html)
        self.assertIn('<details class="technical-list"><summary>Detected actions', html)
        self.assertEqual(assessment.item_count, 3)
        self.assertEqual(assessment.unique_action_count, 3)
        context_html = render_html(make_assessment("s3:BypassGovernanceRetention"))
        self.assertIn("Related technical notes (1)", context_html)
        self.assertIn("Object Lock governance-mode retention", context_html)

    def test_wildcard_counts_match_json_html_summary_and_category_table(self):
        document = json.loads((Path(__file__).resolve().parents[1] / "examples" / "wildcard-policy.json").read_text(encoding="utf-8"))
        assessment = classify(detect(parse_policy(document)))
        data = to_json_data(assessment, "wildcard-policy", document)
        html = render_html(assessment, "wildcard-policy", document)

        self.assertEqual(data["summary"]["category_match_count"], 86)
        self.assertEqual(data["summary"]["unique_action_count"], 85)
        self.assertEqual(data["summary"]["indicators_by_severity"], {"high": 20, "medium": 12, "low": 54})
        self.assertIn('aria-label="Severity distribution: Critical 0, High 20, Medium 12, Low 54"', html)
        self.assertRegex(html, r'<th scope="row">ResourceExposure</th>.*?<td class="number">20</td>')
        self.assertIn('<strong>86</strong><span>Category matches</span>', html)
        self.assertIn('<strong>85</strong><span>Unique IAM actions</span>', html)

    def test_shared_policy_statement_is_rendered_once_for_all_matching_categories(self):
        document = json.loads((Path(__file__).resolve().parents[1] / "examples" / "wildcard-policy.json").read_text(encoding="utf-8"))
        assessment = classify(detect(parse_policy(document)))
        html = render_html(assessment, "wildcard-policy", document)

        self.assertIn("Shared policy evidence", html)
        self.assertEqual(html.count('&quot;Action&quot;: &quot;s3:*&quot;'), 1)
        self.assertEqual(html.count('<details class="finding'), 6)
        self.assertEqual(html.count("Policy statement 1 is shown once in Shared policy evidence."), 6)
        for category in (
            "ResourceExposure", "DataExfiltration", "ServiceWildcard",
            "DataModification", "InfrastructureModification", "TaggingModification",
        ):
            with self.subTest(category=category):
                self.assertIn(category, html)

    def test_shared_statement_evidence_is_deduplicated_for_bulk_and_account_reports(self):
        document = json.loads((Path(__file__).resolve().parents[1] / "examples" / "wildcard-policy.json").read_text(encoding="utf-8"))
        bulk_report = assess_bulk_policies([{"filename": "wildcard-policy.json", "content": json.dumps(document)}])
        bulk_html = render_bulk_html(bulk_report)
        account_details = {
            "UserDetailList": [{
                "UserName": "synthetic-user", "UserId": "AIDASYNTHTIC",
                "Arn": "arn:aws:iam::123456789012:user/synthetic-user", "Path": "/",
                "GroupList": [], "AttachedManagedPolicies": [],
                "UserPolicyList": [{"PolicyName": "SyntheticWildcard", "PolicyDocument": document}],
            }],
            "GroupDetailList": [], "RoleDetailList": [], "Policies": [],
        }
        account_policies = scan_authorization_details(account_details)
        account_html = render_account_html(account_policies, "synthetic-account.json")

        for report_name, html in (("bulk", bulk_html), ("account", account_html)):
            with self.subTest(report=report_name):
                self.assertEqual(html.count('&quot;Action&quot;: &quot;s3:*&quot;'), 1)
                self.assertEqual(html.count('<details class="finding'), 6)
                self.assertIn("Policy statement 1 is shown once in Shared policy evidence.", html)

    def test_action_context_notes_are_routed_to_their_category_once(self):
        assessment = make_assessment("s3:*")
        html = render_html(assessment)
        service_start = html.index("ServiceWildcard")
        service_end = html.index("</details>", service_start)
        service_section = html[service_start:service_end]
        note = "s3:bypassgovernanceretention can bypass S3 Object Lock governance-mode retention"
        self.assertNotIn(note, service_section)
        self.assertEqual(html.count(note), 1)
        data_start = html.index("Data modification")
        data_end = html.index("</section>", data_start)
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
        service_start = html.index("Broad service permissions")
        service_end = html.index("</details>", service_start)
        self.assertNotIn(note, html[service_start:service_end])
        note_position = html.index(note)
        data_start = html.rindex('<section class="category-detail">', 0, note_position)
        data_end = html.index("</section>", note_position)
        self.assertIn("DataModification", html[data_start:data_end])
        notes_start = html.find('<section class="report-section" aria-labelledby="notes-heading">')
        if notes_start >= 0:
            notes_section = html[notes_start:html.index("</section>", notes_start)]
            self.assertNotIn(note, notes_section)
        self.assertIn("[CONDITIONAL]", html)

    def test_account_report_has_aggregate_summary_and_preserves_policy_context(self):
        fixture = Path(__file__).resolve().parents[1] / "examples" / "authorization-details.json"
        policies = scan_authorization_details(json.loads(fixture.read_text(encoding="utf-8")))
        html = render_account_html(policies, "synthetic-account.json")
        json_data = to_account_json_data(policies, "synthetic-account.json")
        severity = json_data["summary"]["indicators_by_severity"]
        self.assertIn(
            f'aria-label="Severity distribution: Critical {severity.get("critical", 0)}, High {severity.get("high", 0)}, Medium {severity.get("medium", 0)}, Low {severity.get("low", 0)}"',
            html,
        )
        self.assertIn(f'<strong>{json_data["summary"]["category_match_count"]}</strong><span>Category matches</span>', html)
        self.assertIn(f'<strong>{json_data["summary"]["unique_action_count"]}</strong><span>Unique IAM actions</span>', html)
        self.assertIn("Account-Level scan", html)
        self.assertIn("2 policy document(s)", html)
        self.assertIn('<strong>2</strong><span>Policy records</span>', html)
        self.assertIn('<strong>2</strong><span>Successfully analyzed</span>', html)
        self.assertIn('<strong>1</strong><span>Affected principals</span>', html)
        self.assertIn("2 category matches", html)
        self.assertIn("<strong>2</strong><span>Unique IAM actions</span>", html)
        self.assertIn('aria-label="Severity distribution: Critical 0, High 0, Medium 2, Low 0"', html)
        self.assertIn("DataExfiltration", html)
        self.assertIn("Managed policy: ExampleRead", html)
        self.assertIn("Inline policy: InlineSecretRead", html)
        self.assertIn("User example-reader", html)
        self.assertIn("AWS access level: Read", html)
        self.assertIn("Recommended corrective action:", html)
        self.assertIn("Analysis status by policy", html)
        self.assertIn("Assessment methodology and limitations", html)
        self.assertIn("Affected principals", html)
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

    def test_bulk_report_renders_every_finding_and_policy_wise_severity_chart(self):
        report = assess_bulk_policies([
            {
                "filename": "mixed-risk.json",
                "content": json.dumps({"Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
                    {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
                ]}),
            },
            {
                "filename": "safe-policy.json",
                "content": json.dumps({"Statement": {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::example"}}),
            },
            {"filename": "invalid.json", "content": "{"},
        ])
        html = render_bulk_html(report)
        severity = report["summary"]["findings_by_severity"]
        self.assertIn(
            f'aria-label="Severity distribution: Critical {severity["critical"]}, High {severity["high"]}, Medium {severity["medium"]}, Low {severity["low"]}"',
            html,
        )
        self.assertIn(f'<strong>{report["summary"]["category_match_count"]}</strong><span>Category matches</span>', html)
        self.assertIn("Policy-wise severity comparison", html)
        self.assertIn('aria-label="mixed-risk.json:', html)
        self.assertIn('aria-label="safe-policy.json: Critical 0, High 0, Medium 0, Low 0; 0 category matches"', html)
        self.assertIn("Critical: 0 · High: 2 · Medium: 2 · Low: 0", html)
        self.assertIn("iam:createaccesskey", html)
        self.assertIn("s3:getobject", html)
        self.assertIn("s3:putobject", html)
        self.assertIn("Files not analyzed", html)
        self.assertIn("Successfully analyzed", html)
        self.assertIn("Failed analyses", html)
        self.assertIn('<strong>3</strong><span>Policy records</span>', html)
        self.assertIn('<strong>2</strong><span>Successfully analyzed</span>', html)
        self.assertIn('<strong>1</strong><span>Failed analyses</span>', html)
        self.assertIn("Detected actions (", html)

    def test_bulk_report_empty_and_missing_optional_data_remains_renderable(self):
        html = render_bulk_html({"policies": [
            {"filename": "invalid.json", "status": "failed", "failure_code": "invalid_json", "error": "Invalid JSON"},
        ]})
        self.assertIn("No successfully analyzed policy data is available for comparison", html)
        self.assertIn("No policy was successfully analyzed", html)
        self.assertIn("Files not analyzed", html)
        empty_html = render_bulk_html({"summary": {}, "policies": []})
        self.assertIn("No category matches were recorded", empty_html)
        self.assertIn("No risk-category data is available", empty_html)
        self.assertIn('<strong>0</strong><span>Category matches</span>', empty_html)

    def test_category_chart_sorts_matches_and_escapes_untrusted_labels(self):
        assessment = RiskAssessment((
            RiskFinding("<script>HighRisk</script>", "high", ("one", "two"), "trigger", "impact", "review", "actions"),
            RiskFinding("SmallerRisk", "medium", ("three",), "trigger", "impact", "review", "actions"),
        ))
        html = render_html(assessment)
        labels = re.findall(r'class="category-bar-label">(.*?)</span>', html)
        self.assertEqual(labels[:2], ["&lt;script&gt;HighRisk&lt;/script&gt;", "SmallerRisk"])
        self.assertNotIn("<script>HighRisk</script>", html)

    def test_json_report_remains_machine_readable_without_visualization_fields(self):
        data = to_json_data(make_assessment("s3:GetObject"))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertNotIn("charts", data)
        self.assertNotIn("visualizations", data)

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
        self.assertIn('aria-label="Severity distribution: Critical 0, High 0, Medium 0, Low 0"', html)
        self.assertIn("0.0%", html)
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
