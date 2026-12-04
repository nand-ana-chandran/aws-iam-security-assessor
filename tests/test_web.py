"""Offline handler tests for the optional local web API."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from fastapi import HTTPException
    from starlette.requests import Request
    from src.account_scan import policy_assessment_key, scan_authorization_details
    from src.assessment import assess_policy
    from src.exclusions import parse_exclusions
    from src.parser import parse_policy
    from src.report import render_account_html, render_html
    from src.web import (
        WEB_BUILD,
        account_html_report_endpoint,
        account_remediation_proposal_endpoint,
        account_scan_endpoint,
        assessment_history_endpoint,
        bulk_html_report_endpoint,
        bulk_scan_endpoint,
        app,
        clear_assessment_history_endpoint,
        compare_assessment_history_endpoint,
        delete_assessment_history_endpoint,
        frontend,
        health,
        html_report_endpoint,
        main,
        open_assessment_history_endpoint,
        remediation_compare_endpoint,
        remediation_export_endpoint,
        remediation_proposal_endpoint,
        remediation_validate_endpoint,
        save_assessment_history_endpoint,
        scan_policy_endpoint,
    )
except ImportError:  # Web extras are optional for CLI-only installations.
    HTTPException = None
    Request = None
    WEB_BUILD = None
    account_html_report_endpoint = account_scan_endpoint = None
    account_remediation_proposal_endpoint = None
    assessment_history_endpoint = clear_assessment_history_endpoint = None
    compare_assessment_history_endpoint = delete_assessment_history_endpoint = None
    open_assessment_history_endpoint = save_assessment_history_endpoint = None
    bulk_html_report_endpoint = bulk_scan_endpoint = None
    app = None
    frontend = health = html_report_endpoint = main = scan_policy_endpoint = None
    remediation_compare_endpoint = remediation_export_endpoint = None
    remediation_proposal_endpoint = remediation_validate_endpoint = None


@unittest.skipUnless(health is not None, "install the optional web extra")
class WebApiTests(unittest.TestCase):
    def test_history_api_saves_opens_compares_and_deletes_without_rescanning(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "src.web.get_history_db_path", return_value=Path(directory) / "history.sqlite3"
        ):
            first_result = scan_policy_endpoint({
                "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            })
            saved = save_assessment_history_endpoint({
                "assessment_type": "single_policy", "name": "reader-before.json",
                "assessment_time": "2026-12-05T12:30:00+05:30", "result": first_result,
            })
            second_result = scan_policy_endpoint({
                "Statement": {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
            })
            second = save_assessment_history_endpoint({
                "assessment_type": "single_policy", "name": "reader-after.json", "result": second_result,
            })
            listed = assessment_history_endpoint()
            opened = open_assessment_history_endpoint(saved["assessment_id"])
            compared = compare_assessment_history_endpoint({
                "first_id": saved["assessment_id"], "second_id": second["assessment_id"],
            })
            self.assertEqual(len(listed["assessments"]), 2)
            self.assertNotIn("storage_location", listed)
            self.assertEqual(opened["result"]["policy"]["name"], "Uploaded IAM policy")
            self.assertTrue(compared["comparison"]["summary"]["remaining"] >= 1)
            self.assertGreaterEqual(compared["comparison"]["summary"]["new"], 1)
            self.assertEqual(delete_assessment_history_endpoint(saved["assessment_id"])["deleted"], True)
            self.assertEqual(clear_assessment_history_endpoint()["deleted_count"], 1)

    def test_history_api_rejects_invalid_save_and_compare_inputs(self):
        with self.assertRaises(HTTPException) as raised_save:
            save_assessment_history_endpoint({"assessment_type": "unknown", "name": "bad", "result": {}})
        self.assertEqual(raised_save.exception.status_code, 422)
        with self.assertRaises(HTTPException) as raised_timestamp:
            save_assessment_history_endpoint({
                "assessment_type": "single_policy", "name": "bad",
                "assessment_time": "not-a-date", "result": {"summary": {"category_match_count": 0}},
            })
        self.assertEqual(raised_timestamp.exception.status_code, 422)
        with self.assertRaises(HTTPException) as raised_compare:
            compare_assessment_history_endpoint({"first_id": "same", "second_id": "same"})
        self.assertEqual(raised_compare.exception.status_code, 422)

    def test_history_api_returns_service_error_for_unavailable_database(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "src.web.get_history_db_path", return_value=Path(directory)
        ):
            with self.assertRaises(HTTPException) as raised:
                assessment_history_endpoint()
        self.assertEqual(raised.exception.status_code, 503)

    def test_bulk_scan_endpoint_keeps_per_file_outcomes(self):
        request = _json_request({"policies": [
            {"filename": "valid.json", "content": '{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}'},
            {"filename": "invalid.json", "content": "{"},
        ]})
        report = _run_inline(bulk_scan_endpoint(request))
        self.assertEqual(report["summary"]["policies_uploaded"], 2)
        self.assertEqual(report["summary"]["policies_analysed"], 1)
        self.assertEqual(report["summary"]["policies_failed"], 1)
        self.assertEqual(report["policies"][1]["failure_code"], "invalid_json")

    def test_bulk_scan_endpoint_rejects_batch_over_file_count_limit(self):
        request = _json_request({"policies": [{"filename": f"{index}.json", "content": "{}"} for index in range(21)]})
        with self.assertRaises(HTTPException) as raised:
            _run_inline(bulk_scan_endpoint(request))
        self.assertEqual(raised.exception.status_code, 413)

    def test_bulk_scan_endpoint_rejects_invalid_request_json(self):
        async def receive():
            return {"type": "http.request", "body": b"{", "more_body": False}

        request = Request({"type": "http", "method": "POST", "path": "/", "headers": []}, receive)
        with self.assertRaises(HTTPException) as raised:
            _run_inline(bulk_scan_endpoint(request))
        self.assertEqual(raised.exception.status_code, 422)

    def test_bulk_html_endpoint_returns_combined_attachment(self):
        request = _json_request({"policies": [
            {"filename": "<safe>.json", "content": '{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}'},
        ]})
        response = _run_inline(bulk_html_report_endpoint(request))
        html = response.body.decode("utf-8")
        self.assertEqual(response.media_type, "text/html")
        self.assertEqual(response.headers["content-disposition"], 'attachment; filename="iam-bulk-assessment.html"')
        self.assertIn("DataExfiltration", html)
        self.assertIn("Statement(s): 1", html)
        self.assertIn("&lt;safe&gt;.json", html)

    def test_account_routes_are_registered_on_the_application(self):
        routes = {
            (route.path, method)
            for route in app.routes
            for method in getattr(route, "methods", set())
        }
        self.assertIn(("/api/scan/account", "POST"), routes)
        self.assertIn(("/api/report/account/html", "POST"), routes)
        self.assertIn(("/api/scan/bulk", "POST"), routes)
        self.assertIn(("/api/report/bulk/html", "POST"), routes)
        self.assertIn(("/api/remediation/propose", "POST"), routes)
        self.assertIn(("/api/remediation/account/propose", "POST"), routes)
        self.assertIn(("/api/remediation/compare", "POST"), routes)
        self.assertIn(("/api/remediation/validate", "POST"), routes)
        self.assertIn(("/api/remediation/export", "POST"), routes)
        self.assertIn(("/api/history", "GET"), routes)
        self.assertIn(("/api/history", "POST"), routes)
        self.assertIn(("/api/history", "DELETE"), routes)
        self.assertIn(("/api/history/compare", "POST"), routes)
        self.assertIn(("/api/history/{assessment_id}", "GET"), routes)
        self.assertIn(("/api/history/{assessment_id}", "DELETE"), routes)

    def test_remediation_proposal_endpoint_keeps_policy_unchanged_and_includes_findings(self):
        raw_policy = {
            "Version": "2012-10-17",
            "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        }
        proposal = remediation_proposal_endpoint(raw_policy)
        self.assertEqual(proposal["proposed_policy"], raw_policy)
        self.assertEqual(proposal["status"], "requires_manual_review")
        self.assertTrue(proposal["assessment"]["findings"])
        self.assertTrue(proposal["validation"]["valid"])

    def test_remediation_compare_and_validate_endpoints(self):
        original = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}
        proposed = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
        compared = remediation_compare_endpoint({"original_policy": original, "proposed_policy": proposed})
        validated = remediation_validate_endpoint({"original_policy": original, "proposed_policy": proposed})
        self.assertEqual(compared["removed_permissions"], ["s3:*"])
        self.assertEqual(compared["added_permissions"], [])
        self.assertTrue(validated["valid"])
        self.assertTrue(validated["remaining_findings"])

    def test_remediation_comparison_rejects_missing_documents(self):
        with self.assertRaises(HTTPException) as raised:
            remediation_validate_endpoint({"original_policy": {"Statement": []}})
        self.assertEqual(raised.exception.status_code, 422)

    def test_remediation_export_requires_review_and_returns_policy_attachment(self):
        original = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}
        body = {"original_policy": original, "proposed_policy": original}
        with self.assertRaises(HTTPException) as raised:
            remediation_export_endpoint(body)
        self.assertEqual(raised.exception.status_code, 422)
        response = remediation_export_endpoint({**body, "user_approved": True})
        self.assertEqual(response.body.decode("utf-8"), '{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}')
        self.assertIn("attachment; filename=", response.headers["content-disposition"])

    def test_remediation_export_rejects_privilege_expansion(self):
        original = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example/*"}}
        proposed = {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}
        with self.assertRaises(HTTPException) as raised:
            remediation_export_endpoint({"original_policy": original, "proposed_policy": proposed, "user_approved": True})
        self.assertEqual(raised.exception.status_code, 422)

    def test_account_remediation_selects_the_shared_managed_policy_and_all_attachments(self):
        details = _account_remediation_details()
        report = account_scan_endpoint({"authorization_details": details})
        managed = next(policy for policy in report["policies"] if policy["source"] == "managed")
        scanned_managed = scan_authorization_details(details)[0]
        self.assertEqual(managed["assessment_index"], 0)
        self.assertEqual(managed["assessment_key"], policy_assessment_key(scanned_managed))
        self.assertEqual(len(managed["attached_to"]), 3)
        finding = next(item for item in managed["assessment"]["findings"] if item["category"] == "DataExfiltration")

        proposal = account_remediation_proposal_endpoint({
            "authorization_details": details,
            "policy_key": managed["assessment_key"],
            "finding_category": finding["category"],
        })

        self.assertEqual(proposal["account_policy"]["source"], "managed")
        self.assertEqual(proposal["account_policy"]["arn"], managed["arn"])
        self.assertEqual(len(proposal["account_policy"]["attached_to"]), 3)
        self.assertEqual(proposal["original_policy"], _account_remediation_managed_document())
        self.assertEqual(proposal["selected_finding"]["statement_numbers"], [1])
        self.assertEqual(proposal["selected_finding"]["category"], "DataExfiltration")
        self.assertEqual(proposal["validation"]["remaining_findings"], proposal["assessment"]["findings"])
        self.assertTrue(proposal["proposal_only"])

    def test_account_remediation_distinguishes_same_named_inline_policies_by_principal(self):
        details = _account_remediation_details()
        report = account_scan_endpoint({"authorization_details": details})
        inline = [policy for policy in report["policies"] if policy["source"] == "inline"]
        self.assertEqual([policy["name"] for policy in inline], ["SharedInline", "SharedInline", "SharedInline"])
        self.assertNotEqual(inline[0]["assessment_key"], inline[2]["assessment_key"])
        selected = inline[1]
        proposal = account_remediation_proposal_endpoint({
            "authorization_details": details,
            "policy_key": selected["assessment_key"],
            "finding_category": "DataModification",
        })

        self.assertEqual(proposal["original_policy"]["Statement"]["Action"], "s3:PutObject")
        self.assertEqual(proposal["account_policy"]["source"], "inline")
        self.assertEqual(proposal["account_policy"]["attached_to"][0]["name"], "bob")
        self.assertEqual(proposal["selected_finding"]["statement_numbers"], [1])

    def test_account_remediation_preserves_conditions_and_deny_and_reports_remaining_findings(self):
        details = _account_remediation_details()
        original = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-south-1"}}},
                {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
            ],
        }
        details["Policies"][0]["PolicyVersionList"][0]["Document"] = original
        report = account_scan_endpoint({"authorization_details": details})
        managed = report["policies"][0]
        proposal = account_remediation_proposal_endpoint({
            "authorization_details": details,
            "policy_key": managed["assessment_key"],
            "finding_category": "DataExfiltration",
        })

        self.assertEqual(proposal["proposed_policy"], original)
        self.assertTrue(proposal["validation"]["valid"])
        self.assertTrue(proposal["validation"]["remaining_findings"])
        self.assertEqual(proposal["proposed_policy"]["Statement"][0]["Condition"], original["Statement"][0]["Condition"])
        self.assertEqual(proposal["proposed_policy"]["Statement"][1], original["Statement"][1])

    def test_account_remediation_marks_unsupported_policy_for_manual_review(self):
        details = _account_remediation_details()
        unsupported = {**_account_remediation_managed_document(), "CustomMetadata": "preserve-me"}
        details["Policies"][0]["PolicyVersionList"][0]["Document"] = unsupported
        report = account_scan_endpoint({"authorization_details": details})
        proposal = account_remediation_proposal_endpoint({
            "authorization_details": details,
            "policy_key": report["policies"][0]["assessment_key"],
            "finding_category": "DataExfiltration",
        })

        self.assertEqual(proposal["status"], "not_remediable_automatically")
        self.assertEqual(proposal["proposed_policy"], unsupported)
        self.assertTrue(proposal["unsupported_constructs"])
        self.assertFalse(proposal["findings_addressed"])

    def test_account_proposal_export_uses_existing_acknowledgement_and_expansion_validation(self):
        details = _account_remediation_details()
        report = account_scan_endpoint({"authorization_details": details})
        proposal = account_remediation_proposal_endpoint({
            "authorization_details": details,
            "policy_key": report["policies"][0]["assessment_key"],
            "finding_category": "DataExfiltration",
        })
        export_request = {
            "original_policy": proposal["original_policy"],
            "proposed_policy": proposal["proposed_policy"],
        }
        with self.assertRaises(HTTPException) as missing_ack:
            remediation_export_endpoint(export_request)
        self.assertEqual(missing_ack.exception.status_code, 422)

        expanded = {**proposal["original_policy"], "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}}
        with self.assertRaises(HTTPException) as expansion:
            remediation_export_endpoint({**export_request, "proposed_policy": expanded, "user_approved": True})
        self.assertEqual(expansion.exception.status_code, 422)

    def test_module_entry_point_serves_the_registered_application_instance(self):
        with patch("uvicorn.run") as run_server:
            main()
        run_server.assert_called_once_with(app, host="127.0.0.1", port=8000, reload=False)

    def test_health_endpoint(self):
        self.assertEqual(health(), {"status": "ok"})

    def test_scan_endpoint_returns_the_core_report_schema(self):
        report = scan_policy_endpoint(
            {
                "PolicyName": "ReadOnlyExample",
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                },
            }
        )
        self.assertEqual(report["policy"]["name"], "ReadOnlyExample")
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["findings"][0]["category"], "DataExfiltration")
        self.assertTrue(report["findings"][0]["recommendation"])
        self.assertEqual(report["findings"][0]["title"], "Sensitive data access")
        self.assertEqual(report["findings"][0]["affected_resources"], ["*"])
        self.assertEqual(report["findings"][0]["affected_statements"][0]["statement_number"], 1)
        self.assertIn("explanation", report["findings"][0])

    def test_scan_endpoint_preserves_raw_policy_compatibility(self):
        raw_policy = {
            "Version": "2012-10-17",
            "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        }
        report = scan_policy_endpoint(raw_policy)
        self.assertEqual(report["policy"]["name"], "Uploaded IAM policy")
        self.assertEqual(report["finding_statuses"], ["catalog_rule_match"])

    def test_scan_endpoint_applies_uploaded_exclusions_yaml(self):
        request = {
            "policy": {
                "Version": "2012-10-17",
                "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            },
            "exclusions_yaml": "exclude-actions:\n  - s3:GetObject\n",
        }
        report = scan_policy_endpoint(request)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["indicator_count"], 0)

    def test_scan_endpoint_preserves_include_actions_override(self):
        request = {
            "policy": {
                "Version": "2012-10-17",
                "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            },
            "exclusions_yaml": (
                "include-actions:\n  - s3:GetObject\n"
                "exclude-actions:\n  - s3:GetObject\n"
            ),
        }
        report = scan_policy_endpoint(request)
        self.assertEqual(report["findings"][0]["items"], ["s3:getobject"])

    def test_scan_endpoint_reports_invalid_exclusions_as_422(self):
        with self.assertRaises(HTTPException) as raised:
            scan_policy_endpoint({
                "policy": {"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}},
                "exclusions_yaml": "exclude-action:\n  - s3:GetObject\n",
            })
        self.assertEqual(raised.exception.status_code, 422)
        self.assertIn("Unknown exclusion field", raised.exception.detail)

    def test_html_endpoint_returns_cli_html_attachment_and_escapes_policy_name(self):
        request = {
            "policy": {
                "PolicyName": "../<script>alert(1)</script>",
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                },
            },
            "exclusions_yaml": "exclude-actions:\n",
        }
        response = html_report_endpoint(request)
        html = response.body.decode("utf-8")
        self.assertEqual(response.media_type, "text/html")
        self.assertIn("attachment; filename=", response.headers["content-disposition"])
        self.assertNotIn("/", response.headers["content-disposition"])
        self.assertIn("DataExfiltration", html)
        self.assertIn("s3:getobject", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        expected = render_html(
            assess_policy(
                parse_policy(request["policy"]),
                parse_exclusions(request["exclusions_yaml"]),
            ),
            request["policy"]["PolicyName"],
            request["policy"],
        )
        self.assertEqual(html, expected)
        self.assertIn("[CONDITIONAL]", html)

    def test_single_scan_and_html_report_use_matching_authoritative_counts(self):
        policy = json.loads(Path("examples/wildcard-policy.json").read_text(encoding="utf-8"))
        scan = scan_policy_endpoint(policy)
        html = html_report_endpoint(policy).body.decode("utf-8")
        summary = scan["summary"]
        severity = summary["indicators_by_severity"]

        self.assertIn(f'<strong>{summary["category_match_count"]}</strong><span>Category matches</span>', html)
        self.assertIn(f'<strong>{summary["unique_action_count"]}</strong><span>Unique IAM actions</span>', html)
        self.assertIn(
            f'aria-label="Severity distribution: Critical {severity.get("critical", 0)}, High {severity.get("high", 0)}, Medium {severity.get("medium", 0)}, Low {severity.get("low", 0)}"',
            html,
        )
        self.assertRegex(html, r'<th scope="row">ResourceExposure</th>.*?<td class="number">20</td>')

    def test_html_endpoint_returns_validation_errors_for_invalid_input(self):
        with self.assertRaises(HTTPException) as raised:
            html_report_endpoint({
                "policy": {"Statement": []},
                "exclusions_yaml": "exclude-actions:\n",
            })
        self.assertEqual(raised.exception.status_code, 422)

    def test_single_html_report_recomputes_and_renders_optional_proposal_review(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        }
        response = html_report_endpoint({
            "policy": policy,
            "remediation_review": {"kind": "single"},
        })
        html = response.body.decode("utf-8")
        self.assertIn("Remediation proposal review", html)
        self.assertIn("Requires manual review", html)
        self.assertIn("Structurally valid", html)
        self.assertIn("Original policy JSON", html)
        self.assertIn("Proposed policy JSON", html)
        self.assertIn("Permissions removed (0)", html)
        self.assertIn("Remaining findings (", html)
        self.assertIn("No AWS policy has been changed, attached, or deployed", html)
        self.assertIn("&quot;Action&quot;: &quot;s3:*&quot;", html)

        with self.assertRaises(HTTPException) as raised:
            html_report_endpoint({"policy": policy, "remediation_review": {"kind": "client-supplied"}})
        self.assertEqual(raised.exception.status_code, 422)

    def test_scan_endpoint_rejects_invalid_policy_documents(self):
        with self.assertRaises(HTTPException) as raised:
            scan_policy_endpoint({"Statement": []})
        self.assertEqual(raised.exception.status_code, 422)
        self.assertIn("Statement", raised.exception.detail)

    def test_account_scan_endpoint_returns_policy_and_principal_context(self):
        fixture = Path("examples/authorization-details.json")
        request = {"authorization_details": json.loads(fixture.read_text(encoding="utf-8"))}
        report = account_scan_endpoint(request)
        self.assertEqual(report["summary"]["policy_count"], 2)
        self.assertEqual(report["summary"]["indicator_count"], 2)
        managed = next(policy for policy in report["policies"] if policy["name"] == "ExampleRead")
        self.assertEqual(managed["attached_to"][0]["name"], "example-reader")
        self.assertEqual(managed["assessment"]["findings"][0]["category"], "DataExfiltration")

    def test_account_scan_endpoint_applies_policy_principal_and_action_exclusions(self):
        details = json.loads(Path("examples/authorization-details.json").read_text(encoding="utf-8"))
        policy_excluded = account_scan_endpoint({
            "authorization_details": details,
            "exclusions_yaml": "policies:\n  - ExampleRead\n",
        })
        self.assertNotIn("ExampleRead", [policy["name"] for policy in policy_excluded["policies"]])
        principal_excluded = account_scan_endpoint({
            "authorization_details": details,
            "exclusions_yaml": "users:\n  - example-reader\n",
        })
        self.assertNotIn("InlineSecretRead", [policy["name"] for policy in principal_excluded["policies"]])
        self.assertEqual(
            next(policy for policy in principal_excluded["policies"] if policy["name"] == "ExampleRead")["attached_to"],
            [],
        )
        action_excluded = account_scan_endpoint({
            "authorization_details": details,
            "exclusions_yaml": "exclude-actions:\n  - s3:GetObject\n",
        })
        managed = next(policy for policy in action_excluded["policies"] if policy["name"] == "ExampleRead")
        self.assertEqual(managed["assessment"]["findings"], [])

    def test_account_html_endpoint_reuses_account_report_and_returns_attachment(self):
        details = json.loads(Path("examples/authorization-details.json").read_text(encoding="utf-8"))
        request = {"authorization_details": details, "exclusions_yaml": "users:\n"}
        response = account_html_report_endpoint(request)
        html = response.body.decode("utf-8")
        assessments = scan_authorization_details(details, parse_exclusions(request["exclusions_yaml"]))
        self.assertEqual(response.media_type, "text/html")
        self.assertEqual(response.headers["content-disposition"], 'attachment; filename="iam-account-assessment.html"')
        self.assertEqual(html, render_account_html(assessments, "uploaded authorization-details snapshot"))
        self.assertIn("ExampleRead", html)
        self.assertIn("example-reader", html)
        summary = account_scan_endpoint(request)["summary"]
        severity = summary["indicators_by_severity"]
        self.assertIn(f'<strong>{summary["category_match_count"]}</strong><span>Category matches</span>', html)
        self.assertIn(
            f'aria-label="Severity distribution: Critical {severity.get("critical", 0)}, High {severity.get("high", 0)}, Medium {severity.get("medium", 0)}, Low {severity.get("low", 0)}"',
            html,
        )

    def test_account_html_report_recomputes_the_selected_policy_proposal(self):
        details = json.loads(Path("examples/authorization-details.json").read_text(encoding="utf-8"))
        report = account_scan_endpoint({"authorization_details": details})
        policy = next(item for item in report["policies"] if item["assessment"]["findings"])
        finding = policy["assessment"]["findings"][0]
        response = account_html_report_endpoint({
            "authorization_details": details,
            "remediation_review": {
                "kind": "account",
                "policy_key": policy["assessment_key"],
                "finding_category": finding["category"],
            },
        })
        html = response.body.decode("utf-8")
        self.assertIn("Remediation proposal review", html)
        self.assertIn("Original policy JSON", html)
        self.assertIn("Proposed policy JSON", html)
        self.assertIn("Remaining findings (", html)
        self.assertIn("Requires manual review", html)
        self.assertIn("No AWS policy has been changed, attached, or deployed", html)

    def test_account_endpoint_returns_clear_errors_for_invalid_input(self):
        with self.assertRaises(HTTPException) as raised_yaml:
            account_scan_endpoint({"authorization_details": {}, "exclusions_yaml": "exclude-action:\n"})
        self.assertEqual(raised_yaml.exception.status_code, 422)
        self.assertIn("Unknown exclusion field", raised_yaml.exception.detail)
        with self.assertRaises(HTTPException) as raised_details:
            account_scan_endpoint({"authorization_details": {"UserDetailList": []}})
        self.assertEqual(raised_details.exception.status_code, 422)
        self.assertIn("Authorization details field", raised_details.exception.detail)

    def test_frontend_returns_the_built_index(self):
        response = frontend()
        self.assertEqual(Path(response.path), WEB_BUILD / "index.html")


def _json_request(payload):
    body = json.dumps(payload).encode("utf-8")

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request({"type": "http", "method": "POST", "path": "/", "headers": []}, receive)


def _account_remediation_managed_document():
    return {
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
    }


def _account_remediation_details():
    shared_arn = "arn:aws:iam::123456789012:policy/SharedManaged"

    def user(name, principal_id, inline_action):
        return {
            "UserName": name,
            "UserId": principal_id,
            "Arn": f"arn:aws:iam::123456789012:user/{name}",
            "Path": "/",
            "GroupList": [],
            "AttachedManagedPolicies": [{"PolicyArn": shared_arn}],
            "UserPolicyList": [{
                "PolicyName": "SharedInline",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": {"Effect": "Allow", "Action": inline_action, "Resource": "*"},
                },
            }],
        }

    return {
        "UserDetailList": [
            user("alice", "AIDAALICE", "s3:GetObject"),
            user("bob", "AIDABOB", "s3:PutObject"),
            user("charlie", "AIDACHARLIE", "s3:GetObject"),
        ],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [{
            "PolicyName": "SharedManaged",
            "PolicyId": "ANPASHARED",
            "Arn": shared_arn,
            "Path": "/",
            "DefaultVersionId": "v1",
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": _account_remediation_managed_document()}],
        }],
    }


def _run_inline(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as result:
        return result.value
    raise AssertionError("Expected the in-memory request coroutine to complete without external I/O.")


if __name__ == "__main__":
    unittest.main()
