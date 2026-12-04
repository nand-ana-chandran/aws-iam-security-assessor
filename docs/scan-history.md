# Local scan history

The web interface can explicitly save a completed single-policy, bulk-policy, or account-snapshot assessment. Saving stores the assessment result JSON, not the uploaded policy or authorization-details source. Opening a record reads the saved JSON directly and does not rerun parsing or detection.

## SQLite storage

History uses Python's standard-library `sqlite3`; no additional package or database service is required. The default database path is:

- Windows: `%LOCALAPPDATA%\aws-iam-security-assessor\history.sqlite3`
- Linux/WSL: `$XDG_DATA_HOME/aws-iam-security-assessor/history.sqlite3`, or `~/.local/share/aws-iam-security-assessor/history.sqlite3` if `XDG_DATA_HOME` is unset.

Set `AWS_IAM_ASSESSOR_HISTORY_DB` to an alternate local file path before starting the API to use a different database. The parent directory is created as needed. On POSIX, the application sets its directory to mode `0700` and the database file to `0600`; on Windows, storage is placed under the current user's Local AppData directory and uses that directory's inherited ACL.

The current schema is:

| Column | SQLite type | Purpose |
| --- | --- | --- |
| `assessment_id` | `TEXT PRIMARY KEY` | Random UUID identifying the saved record. |
| `created_at` | `TEXT` | UTC ISO-8601 assessment completion time (from the UI scan response; local API clients may omit it and use save time). |
| `assessment_type` | `TEXT` | `single_policy`, `bulk_policy`, or `account_snapshot`. |
| `name` | `TEXT` | User-visible assessment label. |
| `policy_count` | `INTEGER` | Number of analyzed policy documents. |
| `total_findings` | `INTEGER` | Existing report's category-match count. |
| `severity_distribution` | `TEXT` | JSON object containing the report's severity counts. |
| `assessment_status` | `TEXT` | `completed`, `partial`, or `failed` for bulk results. |
| `result_json` | `TEXT` | Sanitized assessment report used to reopen and compare the result. |

At most 100 records are retained; saving a newer record removes older records beyond that limit. Users can delete one record or clear all records from the history panel. The database file can also be removed while the application is stopped.

## Privacy boundary

History is local to the API process and has no external transmission path. The saved report omits `affected_statements` so raw statement conditions and arbitrary source-policy text are not persisted. The sanitizer removes fields with common credential-related names and redacts several recognizable credential identifiers and key/value forms. This reduces accidental retention but is not a secret scanner and cannot guarantee that arbitrary secret text is removed. Finding actions, resource expressions, names, policy ARNs, principal identifiers, and other report text are retained when present and may still be sensitive. Save only data appropriate for the current Windows/Linux user profile.

HTML files are not retained in history. Saved JSON can be downloaded from an opened record. Since source statements are deliberately omitted, the original policy cannot be reconstructed, HTML cannot be regenerated from a history record, and remediation proposals cannot be generated from history alone.

## Comparison behavior

Findings are compared at the category-and-item level; severity is compared separately. The matcher first prefers the same policy identity and principal set. If that identity changes but the same category and item are present, the result is reported as moved or renamed and remains detected. It is not labeled resolved solely because a policy was renamed or moved. A finding is considered no longer detected only when no matching category/item remains in the second result. This is a report comparison, not a proof that a permission was removed or that the current AWS state matches either scan.

The API provides `GET /api/history`, `POST /api/history`, `GET /api/history/{assessment_id}`, `POST /api/history/compare`, `DELETE /api/history/{assessment_id}`, and `DELETE /api/history`. The web UI calls the same local endpoints.

The web server does not authenticate requests. Keep it bound to loopback and do not expose history endpoints to an untrusted network.
