"""Offline tests for local assessment history and safe comparison behavior."""

import tempfile
import unittest
from pathlib import Path

from src.scan_history import (
    HistoryError,
    clear_history,
    compare_assessments,
    delete_assessment,
    get_assessment,
    list_assessments,
    save_assessment,
)


def single_report(name, findings):
    return {
        "schema_version": "1.0",
        "policy": {"name": name},
        "summary": {
            "category_match_count": sum(len(item.get("items", [])) for item in findings),
            "indicators_by_severity": {"high": 1} if findings else {},
        },
        "findings": findings,
    }


def finding(category, action, severity="high", *, policy=None, principal=None):
    return {
        "category": category,
        "severity": severity,
        "item_type": "actions",
        "items": [action],
        "policy_filename": policy,
        "principals": [principal] if principal else [],
        "affected_statements": [{"statement": {"Action": action, "Condition": {"SecretAccessKey": "fixture-secret"}}}],
    }


class ScanHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "history.sqlite3"

    def tearDown(self):
        self.tempdir.cleanup()

    def test_save_list_and_open_history_without_rerunning_assessment(self):
        report = single_report("reader", [finding("DataExfiltration", "s3:GetObject")])
        saved = save_assessment(
            "single_policy", "reader-policy.json", report,
            assessment_time="2026-12-05T12:30:00+05:30", db_path=self.db_path,
        )
        rows = list_assessments(db_path=self.db_path)
        opened = get_assessment(saved["assessment_id"], db_path=self.db_path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "reader-policy.json")
        self.assertEqual(rows[0]["policy_count"], 1)
        self.assertEqual(rows[0]["total_findings"], 1)
        self.assertEqual(rows[0]["created_at"], "2026-12-05T07:00:00+00:00")
        self.assertEqual(opened["result"]["findings"][0]["items"], ["s3:GetObject"])
        self.assertNotIn("affected_statements", opened["result"]["findings"][0])
        self.assertNotIn("SecretAccessKey", str(opened))
        self.assertEqual(report["findings"][0]["affected_statements"][0]["statement"]["Condition"]["SecretAccessKey"], "fixture-secret")

    def test_empty_history_deletion_and_clear_operations(self):
        self.assertEqual(list_assessments(db_path=self.db_path), [])
        first = save_assessment("single_policy", "one", single_report("one", []), db_path=self.db_path)
        second = save_assessment("single_policy", "two", single_report("two", []), db_path=self.db_path)
        self.assertTrue(delete_assessment(first["assessment_id"], db_path=self.db_path))
        self.assertFalse(delete_assessment(first["assessment_id"], db_path=self.db_path))
        self.assertEqual(clear_history(db_path=self.db_path), 1)
        self.assertIsNone(get_assessment(second["assessment_id"], db_path=self.db_path))
        self.assertEqual(list_assessments(db_path=self.db_path), [])

    def test_credential_shaped_identifiers_are_redacted_from_history_labels(self):
        key_material = "A" * 40
        saved = save_assessment(
            "single_policy", f"synthetic-{key_material}.json", single_report("reader", []),
            db_path=self.db_path,
        )
        self.assertNotIn(key_material, saved["name"])

    def test_retention_caps_history_at_one_hundred_records(self):
        for index in range(101):
            save_assessment("single_policy", f"policy-{index}", single_report(str(index), []), db_path=self.db_path)
        self.assertEqual(len(list_assessments(db_path=self.db_path)), 100)

    def test_database_errors_are_reported_as_history_errors(self):
        with self.assertRaises(HistoryError):
            save_assessment("single_policy", "reader", single_report("reader", []), db_path=self.tempdir.name)
        with self.assertRaises(HistoryError):
            list_assessments(db_path=self.tempdir.name)

    def test_compare_reports_new_resolved_remaining_and_severity_changes(self):
        old = {
            "assessment_type": "single_policy",
            "result": single_report("reader", [
                finding("DataExfiltration", "s3:GetObject", "medium"),
                finding("CredentialsExposure", "ecr:GetAuthorizationToken", "high"),
            ]),
        }
        new = {
            "assessment_type": "single_policy",
            "result": single_report("reader", [
                finding("DataExfiltration", "s3:GetObject", "high"),
                finding("ResourceExposure", "s3:PutBucketPolicy", "high"),
            ]),
        }
        delta = compare_assessments(old, new)
        self.assertEqual(delta["summary"], {"new": 1, "resolved": 1, "remaining": 1, "severity_changed": 1, "moved_or_renamed": 0})
        self.assertEqual(delta["severity_changes"][0]["before"]["severity"], "medium")
        self.assertEqual(delta["resolved_findings"][0]["item"], "ecr:GetAuthorizationToken")
        self.assertEqual(delta["new_findings"][0]["item"], "s3:PutBucketPolicy")

    def test_changed_policy_identity_does_not_mark_same_category_action_resolved(self):
        old = {"assessment_type": "bulk_policy", "result": {"policies": [{
            "status": "analysed", "filename": "before.json", "principals": ["Role: worker"],
            "assessment": {"findings": [finding("DataModification", "s3:PutObject")]},
        }]}}
        new = {"assessment_type": "bulk_policy", "result": {"policies": [{
            "status": "analysed", "filename": "renamed.json", "principals": ["Role: worker"],
            "assessment": {"findings": [finding("DataModification", "s3:PutObject")]},
        }]}}
        delta = compare_assessments(old, new)
        self.assertEqual(delta["summary"]["resolved"], 0)
        self.assertEqual(delta["summary"]["new"], 0)
        self.assertEqual(delta["summary"]["moved_or_renamed"], 1)
        self.assertEqual(delta["summary"]["remaining"], 1)

    def test_account_comparison_counts_policy_and_principal_changes(self):
        old = {"assessment_type": "account_snapshot", "result": {"policies": [{
            "source": "managed", "name": "ReadPolicy", "arn": "arn:aws:iam::111122223333:policy/ReadPolicy",
            "attached_to": [{"type": "Role", "id": "OLDROLE", "name": "old-worker"}],
            "inherited_by": [], "assessment": {"findings": [finding("DataExfiltration", "s3:GetObject")]},
        }]}}
        new = {"assessment_type": "account_snapshot", "result": {"policies": [{
            "source": "managed", "name": "ReadPolicy", "arn": "arn:aws:iam::111122223333:policy/ReadPolicy",
            "attached_to": [
                {"type": "Role", "id": "OLDROLE", "name": "old-worker"},
                {"type": "Role", "id": "NEWROLE", "name": "new-worker"},
            ],
            "inherited_by": [], "assessment": {"findings": [finding("DataExfiltration", "s3:GetObject")]},
        }]}}
        delta = compare_assessments(old, new)
        self.assertEqual(delta["affected_policies"], {"before": 1, "after": 1, "delta": 0})
        self.assertEqual(delta["affected_principals"], {"before": 1, "after": 2, "delta": 1})
        self.assertEqual(delta["summary"]["resolved"], 0)

    def test_account_and_bulk_summary_fields_are_read_from_existing_reports(self):
        bulk = {
            "summary": {"policies_uploaded": 3, "policies_analysed": 2, "policies_failed": 1, "total_findings": 4, "findings_by_severity": {"high": 2}},
            "policies": [],
        }
        saved_bulk = save_assessment("bulk_policy", "batch", bulk, db_path=self.db_path)
        account = {"summary": {"policy_count": 5, "category_match_count": 8, "indicators_by_severity": {"medium": 8}}, "policies": []}
        saved_account = save_assessment("account_snapshot", "snapshot", account, db_path=self.db_path)
        self.assertEqual((saved_bulk["policy_count"], saved_bulk["total_findings"], saved_bulk["status"]), (2, 4, "partial"))
        self.assertEqual((saved_account["policy_count"], saved_account["total_findings"]), (5, 8))


if __name__ == "__main__":
    unittest.main()
