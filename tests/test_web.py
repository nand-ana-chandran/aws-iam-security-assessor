"""Offline handler tests for the optional local web API."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from fastapi import HTTPException
    from src.account_scan import scan_authorization_details
    from src.assessment import assess_policy
    from src.exclusions import parse_exclusions
    from src.parser import parse_policy
    from src.report import render_account_html, render_html
    from src.web import (
        WEB_BUILD,
        account_html_report_endpoint,
        account_scan_endpoint,
        app,
        frontend,
        health,
        html_report_endpoint,
        main,
        scan_policy_endpoint,
    )
except ImportError:  # Web extras are optional for CLI-only installations.
    HTTPException = None
    WEB_BUILD = None
    account_html_report_endpoint = account_scan_endpoint = None
    app = None
    frontend = health = html_report_endpoint = main = scan_policy_endpoint = None


@unittest.skipUnless(health is not None, "install the optional web extra")
class WebApiTests(unittest.TestCase):
    def test_account_routes_are_registered_on_the_application(self):
        routes = {
            (route.path, method)
            for route in app.routes
            for method in getattr(route, "methods", set())
        }
        self.assertIn(("/api/scan/account", "POST"), routes)
        self.assertIn(("/api/report/account/html", "POST"), routes)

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
        )
        self.assertEqual(html, expected)
        self.assertIn("[CONDITIONAL]", html)

    def test_html_endpoint_returns_validation_errors_for_invalid_input(self):
        with self.assertRaises(HTTPException) as raised:
            html_report_endpoint({
                "policy": {"Statement": []},
                "exclusions_yaml": "exclude-actions:\n",
            })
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


if __name__ == "__main__":
    unittest.main()
