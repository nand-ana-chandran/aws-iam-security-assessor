"""Tests for offline CLI behavior; AWS download uses only a fake client."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cli import main
from src.exclusions import load_exclusions


class FakePaginator:
    def paginate(self, *, Filter):
        if Filter == ["User"]:
            return [{"UserDetailList": [{"UserName": "offline-user"}]}]
        return [{}]


class FakeIamClient:
    def get_paginator(self, operation_name):
        self.operation_name = operation_name
        return FakePaginator()


class CliTests(unittest.TestCase):
    def test_expand_policy_prints_full_action_wildcards(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "wildcard.json"
            policy_path.write_text(
                json.dumps({
                    "Version": "2012-10-17",
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "s3:Get*",
                        "Resource": "*",
                    },
                }),
                encoding="utf-8",
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["expand-policy", "--input-file", str(policy_path)])
        expanded = json.loads(output.getvalue())
        actions = expanded["Statement"]["Action"]
        self.assertEqual(status, 0)
        self.assertIn("s3:GetObject", actions)
        self.assertGreater(len(actions), 50)

    def test_scan_policy_writes_html_and_json_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "result.json"
            html_path = Path(directory) / "result.html"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(
                    [
                        "scan-policy",
                        "--input-file",
                        "examples/wildcard-policy.json",
                        "--output-json",
                        str(json_path),
                        "--output-html",
                        str(html_path),
                    ]
                )
            data = json.loads(json_path.read_text(encoding="utf-8"))
            html = html_path.read_text(encoding="utf-8")
        self.assertEqual(status, 0)
        self.assertEqual(data["policy"]["name"], "wildcard-policy")
        self.assertIn("ServiceWildcard", [finding["category"] for finding in data["findings"]])
        self.assertIn("Risk summary", html)
        self.assertIn("JSON report saved", output.getvalue())

    def test_scan_policy_refuses_input_or_existing_report_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "policy.json"
            policy_path.write_text(json.dumps({"Statement": {
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            }}), encoding="utf-8")
            original = policy_path.read_text(encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                status = main(["scan-policy", "-i", str(policy_path), "--output-json", str(policy_path)])
            self.assertEqual(status, 2)
            self.assertEqual(policy_path.read_text(encoding="utf-8"), original)
            report_path = Path(directory) / "exists.json"
            report_path.write_text("preserve", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                status = main(["scan-policy", "-i", str(policy_path), "--output-json", str(report_path)])
            self.assertEqual(status, 2)
            self.assertEqual(report_path.read_text(encoding="utf-8"), "preserve")

    def test_scan_account_refuses_to_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "account.json"
            input_path.write_text(Path("examples/authorization-details.json").read_text(encoding="utf-8"), encoding="utf-8")
            original = input_path.read_text(encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                status = main(["scan-account", "-i", str(input_path), "--output-json", str(input_path)])
            self.assertEqual(status, 2)
            self.assertEqual(input_path.read_text(encoding="utf-8"), original)
            self.assertIn("Refusing to overwrite input", errors.getvalue())

    def test_scan_account_refuses_existing_report_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "existing.json"
            report_path.write_text("keep", encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                status = main([
                    "scan-account", "-i", "examples/authorization-details.json",
                    "--output-json", str(report_path),
                ])
            self.assertEqual(status, 2)
            self.assertEqual(report_path.read_text(encoding="utf-8"), "keep")

    def test_scan_policy_reads_json_from_stdin(self):
        stdin = io.StringIO(json.dumps({"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}))
        output = io.StringIO()
        with patch("src.cli.sys.stdin", stdin), contextlib.redirect_stdout(output):
            status = main(["scan-policy"])
        self.assertEqual(status, 0)
        self.assertIn("DataExfiltration (MEDIUM)", output.getvalue())

    def test_scan_policy_applies_severity_and_high_priority_filters_to_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "mixed.json"
            report_path = Path(directory) / "findings.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "iam:CreateAccessKey", "ecr:GetAuthorizationToken"],
                            "Resource": "*",
                        }
                    }
                ),
                encoding="utf-8",
            )
            status = main(
                [
                    "scan-policy",
                    "-i",
                    str(policy_path),
                    "--high-priority-only",
                    "--filter-severity",
                    "hIgH",
                    "--output-json",
                    str(report_path),
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        self.assertEqual(
            [finding["category"] for finding in report["findings"]],
            ["PrivilegeEscalation"],
        )
        self.assertTrue(all(finding["severity"] == "high" for finding in report["findings"]))

    def test_scan_policy_flag_all_risky_actions_includes_scoped_conditional_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "restricted.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::example-bucket/reports/*",
                            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
                        }
                    }
                ),
                encoding="utf-8",
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["scan-policy", "-i", str(policy_path), "--flag-all-risky-actions"])
        self.assertEqual(status, 0)
        self.assertIn("DataExfiltration (MEDIUM)", output.getvalue())

    def test_scan_policy_applies_exclusions(self):
        with tempfile.TemporaryDirectory() as directory:
            exclusions = Path(directory) / "exclusions.yml"
            exclusions.write_text("exclude-actions:\n  - s3:GetObject\n", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(
                    ["scan-policy", "-i", "examples/wildcard-policy.json", "-e", str(exclusions)]
                )
        self.assertEqual(status, 0)
        self.assertNotIn("DataExfiltration (MEDIUM)", output.getvalue())
        self.assertIn("ServiceWildcard (MEDIUM)", output.getvalue())

    def test_scan_account_reads_local_authorization_data_and_writes_json(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "account-report.json"
            html_path = Path(directory) / "account-report.html"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(
                    [
                        "scan-account",
                        "--input-file",
                        "examples/authorization-details.json",
                        "--output-json",
                        str(output_path),
                        "--output-html",
                        str(html_path),
                    ]
                )
            report = json.loads(output_path.read_text(encoding="utf-8"))
            html = html_path.read_text(encoding="utf-8")
        self.assertEqual(status, 0)
        self.assertEqual(report["summary"]["policy_count"], 2)
        self.assertEqual(report["summary"]["indicator_count"], 2)
        self.assertEqual(len(report["policies"]), 2)
        self.assertIn("Scanned 2 policies", output.getvalue())
        self.assertIn("InlineSecretRead", html)
        self.assertIn("example-reader", html)
        self.assertIn("Risk summary", html)

    def test_scan_resource_policy_writes_broad_principal_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "resource-policy.json"
            report_path = Path(directory) / "resource-findings.json"
            policy_path.write_text(
                json.dumps({
                    "Statement": {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": ["sns:Publish", "sns:GetTopicAttributes"],
                        "Resource": "arn:aws:sns:us-east-1:123456789012:example",
                    }
                }),
                encoding="utf-8",
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main([
                    "scan-resource-policy", "-i", str(policy_path), "--output-json", str(report_path)
                ])
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["summary"], {"finding_count": 1, "action_count": 2})
        self.assertEqual(
            report["findings"][0]["actions"], ["sns:GetTopicAttributes", "sns:Publish"]
        )
        self.assertIn("BroadPrincipalAccess", output.getvalue())

    def test_scan_resource_policy_refuses_to_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            policy_path = Path(directory) / "resource-policy.json"
            original = json.dumps({"Statement": []})
            policy_path.write_text(original, encoding="utf-8")
            output = io.StringIO()
            errors = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = main([
                    "scan-resource-policy", "-i", str(policy_path), "--output-json", str(policy_path)
                ])
            preserved = policy_path.read_text(encoding="utf-8")
        self.assertEqual(status, 2)
        self.assertEqual(preserved, original)
        self.assertIn("must not overwrite", errors.getvalue())

    def test_scan_account_applies_severity_filter_to_json_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "account-report.json"
            status = main(
                [
                    "scan-account",
                    "-i",
                    "examples/authorization-details.json",
                    "--filter-severity",
                    "MEDIUM",
                    "--output-json",
                    str(output_path),
                ]
            )
            report = json.loads(output_path.read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        findings = [
            finding
            for policy in report["policies"]
            for finding in policy["assessment"]["findings"]
        ]
        self.assertTrue(findings)
        self.assertTrue(all(finding["severity"] == "medium" for finding in findings))

    def test_create_exclusions_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exclusions.yml"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["create-exclusions", "-o", str(path)]), 0)
            generated = path.read_text(encoding="utf-8")
            self.assertIn('"AdministratorAccess"', generated)
            self.assertIn('"rds:CopyDBSnapshot"', generated)
            self.assertTrue(load_exclusions(path).is_policy_excluded("AdministratorAccess"))
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                status = main(["create-exclusions", "-o", str(path)])
        self.assertEqual(status, 2)
        self.assertIn("Refusing to overwrite", error.getvalue())

    def test_create_multi_account_config_writes_example_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "accounts.yml"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["create-multi-account-config-file", "-o", str(path)]), 0)
            content = path.read_text(encoding="utf-8")
            self.assertIn("default_account: 123456789012", content)
            self.assertIn("prod: 123456789013", content)
            self.assertIn("test: 123456789014", content)
            self.assertIn("Use scan-multi-account", output.getvalue())
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                status = main(["create-multi-account-config", "-o", str(path)])
        self.assertEqual(status, 2)
        self.assertIn("Refusing to overwrite", error.getvalue())

    def test_scan_multi_account_uses_injected_clients_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "accounts.yml"
            output_directory = root / "reports"
            output_directory.mkdir()
            config_path.write_text(
                "accounts:\n  dev: 123456789012\n  prod: 210987654321\n",
                encoding="utf-8",
            )
            authorization_details = json.loads(
                Path("examples/authorization-details.json").read_text(encoding="utf-8")
            )
            clients = [object(), object()]
            output = io.StringIO()
            with (
                patch("src.cli.create_assumed_role_iam_client", side_effect=clients) as create_client,
                patch("src.cli.get_authorization_details", return_value=authorization_details) as get_details,
                contextlib.redirect_stdout(output),
            ):
                status = main(
                    [
                        "scan-multi-account",
                        "--config",
                        str(config_path),
                        "--role-name",
                        "AuditRole",
                        "--profile",
                        "source",
                        "--output-directory",
                        str(output_directory),
                        "--write-data-file",
                    ]
                )
            dev_report = json.loads((output_directory / "dev.json").read_text(encoding="utf-8"))
            prod_html = (output_directory / "prod.html").read_text(encoding="utf-8")
        self.assertEqual(status, 0)
        self.assertEqual(create_client.call_count, 2)
        self.assertEqual(
            create_client.call_args_list[0].args,
            ("123456789012", "AuditRole"),
        )
        self.assertEqual(create_client.call_args_list[0].kwargs, {"profile": "source"})
        self.assertEqual(get_details.call_count, 2)
        self.assertIn("dev (123456789012)", dev_report["source"])
        self.assertIn("InlineSecretRead", prod_html)
        self.assertIn("Scanned 2 account(s)", output.getvalue())

    def test_scan_multi_account_refuses_existing_reports_before_aws_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_path = root / "accounts.json"
            output_directory = root / "reports"
            output_directory.mkdir()
            config_path.write_text(json.dumps({"accounts": {"dev": "123456789012"}}), encoding="utf-8")
            (output_directory / "dev.html").write_text("existing", encoding="utf-8")
            error = io.StringIO()
            with patch("src.cli.create_assumed_role_iam_client") as create_client:
                with contextlib.redirect_stderr(error):
                    status = main(
                        [
                            "scan-multi-account",
                            "-c",
                            str(config_path),
                            "-r",
                            "AuditRole",
                            "-o",
                            str(output_directory),
                        ]
                    )
        self.assertEqual(status, 2)
        self.assertIn("Refusing to overwrite", error.getvalue())
        create_client.assert_not_called()

    def test_download_command_uses_injected_client_and_writes_local_file(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("src.cli.create_iam_client", return_value=FakeIamClient()) as create_client:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    status = main(["download", "--profile", "offline", "--output-dir", directory])
            path = Path(directory) / "offline.authorization-details.json"
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        create_client.assert_called_once_with(profile="offline", region="us-east-1")
        self.assertEqual(data["UserDetailList"], [{"UserName": "offline-user"}])
        self.assertIn("Authorization details saved", output.getvalue())

    def test_download_refuses_existing_file_before_aws_access(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "offline.authorization-details.json"
            path.write_text("private", encoding="utf-8")
            errors = io.StringIO()
            with patch("src.cli.create_iam_client") as create_client:
                with contextlib.redirect_stderr(errors):
                    status = main(["download", "--profile", "offline", "--output-dir", directory])
            self.assertEqual(status, 2)
            self.assertEqual(path.read_text(encoding="utf-8"), "private")
            create_client.assert_not_called()

    def test_download_default_uses_private_home_subdirectory(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with patch("src.cli.Path.home", return_value=home):
                with patch("src.cli.create_iam_client", return_value=FakeIamClient()):
                    status = main(["download", "--profile", "offline"])
            path = home / ".aws-iam-security-assessor" / "offline.authorization-details.json"
            self.assertEqual(status, 0)
            self.assertTrue(path.is_file())

    def test_scan_errors_are_reported_with_nonzero_status(self):
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            status = main(["scan-policy", "-i", "missing-policy.json"])
        self.assertEqual(status, 2)
        self.assertIn("Could not read policy file", error.getvalue())


if __name__ == "__main__":
    unittest.main()
