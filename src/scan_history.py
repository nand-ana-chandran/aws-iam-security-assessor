"""Local SQLite persistence and comparison for completed assessment results."""

from __future__ import annotations

from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Mapping
from uuid import uuid4


MAX_HISTORY_RECORDS = 100
ASSESSMENT_TYPES = {"single_policy", "bulk_policy", "account_snapshot"}
_SENSITIVE_KEY = re.compile(r"(?:secret.?access.?key|session.?token|password|credential|api.?key)", re.I)
_SENSITIVE_VALUE = re.compile(
    r"(?i)(?:AKIA|ASIA)[0-9A-Z]{16}|(?:aws_)?(?:secret_access_key|session_token|password|api_key)\s*[:=]\s*[^\s,;]+|(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)


class HistoryError(ValueError):
    """Raised when history input is invalid or the local database is unavailable."""


def get_history_db_path() -> Path:
    """Return the per-user history database path; allow an explicit local override."""
    override = os.environ.get("AWS_IAM_ASSESSOR_HISTORY_DB")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        base = Path(os.environ["LOCALAPPDATA"])
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "aws-iam-security-assessor" / "history.sqlite3"


def summarize_result(assessment_type: str, result: Mapping[str, Any]) -> dict[str, Any]:
    """Derive history list fields using the existing report summary structures."""
    if assessment_type not in ASSESSMENT_TYPES:
        raise HistoryError("assessment_type must be single_policy, bulk_policy, or account_snapshot.")
    if not isinstance(result, Mapping):
        raise HistoryError("result must be an assessment JSON object.")
    summary = result.get("summary")
    if not isinstance(summary, Mapping):
        raise HistoryError("result is missing its assessment summary.")
    if assessment_type == "single_policy":
        if not isinstance(result.get("policy"), Mapping) or not isinstance(result.get("findings"), list):
            raise HistoryError("single_policy result must contain policy metadata and a findings array.")
    elif not isinstance(result.get("policies"), list):
        raise HistoryError(f"{assessment_type} result must contain a policies array.")

    if assessment_type == "single_policy":
        policy_count = 1
        total_findings = _count(summary.get("category_match_count", summary.get("indicator_count", 0)))
        severity = summary.get("indicators_by_severity", {})
        status = "completed"
    elif assessment_type == "bulk_policy":
        policy_count = _count(summary.get("policies_analysed", 0))
        total_findings = _count(summary.get("total_findings", 0))
        severity = summary.get("findings_by_severity", {})
        uploaded = _count(summary.get("policies_uploaded", policy_count))
        failed = _count(summary.get("policies_failed", 0))
        status = "failed" if uploaded > 0 and failed == uploaded else "partial" if failed else "completed"
    else:
        policy_count = _count(summary.get("policy_count", 0))
        total_findings = _count(summary.get("category_match_count", summary.get("indicator_count", 0)))
        severity = summary.get("indicators_by_severity", {})
        status = "completed"

    if not isinstance(severity, Mapping):
        severity = {}
    return {
        "policy_count": max(0, policy_count),
        "total_findings": max(0, total_findings),
        "severity_distribution": {
            str(level).lower(): _count(count)
            for level, count in severity.items()
            if isinstance(count, (int, float)) and not isinstance(count, bool)
        },
        "status": status,
    }


def _count(value: Any) -> int:
    if isinstance(value, bool):
        raise HistoryError("Assessment summary counts must be integers.")
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise HistoryError("Assessment summary contains an invalid count.") from exc
    if count < 0:
        raise HistoryError("Assessment summary counts cannot be negative.")
    return count


def save_assessment(
    assessment_type: str,
    name: str,
    result: Mapping[str, Any],
    *,
    assessment_time: str | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Save a sanitized report result and return its history row."""
    summary = summarize_result(assessment_type, result)
    clean_name = _clean_text(name, 255) or "Unnamed assessment"
    clean_result = _sanitize_result(result)
    assessment_id = str(uuid4())
    created_at = normalize_assessment_timestamp(assessment_time)
    record = {
        "assessment_id": assessment_id,
        "created_at": created_at,
        "assessment_type": assessment_type,
        "name": clean_name,
        **summary,
    }
    try:
        with _connection(db_path) as connection:
            connection.execute(
                """INSERT INTO assessment_history
                (assessment_id, created_at, assessment_type, name, policy_count,
                 total_findings, severity_distribution, assessment_status, result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    assessment_id, created_at, assessment_type, clean_name,
                    summary["policy_count"], summary["total_findings"],
                    json.dumps(summary["severity_distribution"], sort_keys=True),
                    summary["status"], json.dumps(clean_result, ensure_ascii=False),
                ),
            )
            connection.execute(
                """DELETE FROM assessment_history WHERE assessment_id IN (
                    SELECT assessment_id FROM assessment_history
                    ORDER BY created_at DESC, assessment_id DESC LIMIT -1 OFFSET ?
                )""",
                (MAX_HISTORY_RECORDS,),
            )
    except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
        raise HistoryError("Could not save this assessment to local history.") from exc
    return record


def list_assessments(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """List stored assessments in newest-first order."""
    try:
        with _connection(db_path) as connection:
            rows = connection.execute(
                """SELECT assessment_id, created_at, assessment_type, name, policy_count,
                          total_findings, severity_distribution, assessment_status
                   FROM assessment_history ORDER BY created_at DESC, assessment_id DESC"""
            ).fetchall()
    except (OSError, sqlite3.Error, ValueError, TypeError) as exc:
        raise HistoryError("Could not read local assessment history.") from exc
    try:
        return [_row_to_record(row) for row in rows]
    except (ValueError, TypeError) as exc:
        raise HistoryError("Local assessment history contains an unreadable record.") from exc


def get_assessment(assessment_id: str, *, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Open one saved result without parsing policy input or running assessment logic."""
    try:
        with _connection(db_path) as connection:
            row = connection.execute(
                """SELECT assessment_id, created_at, assessment_type, name, policy_count,
                          total_findings, severity_distribution, assessment_status, result_json
                   FROM assessment_history WHERE assessment_id = ?""",
                (assessment_id,),
            ).fetchone()
    except (OSError, sqlite3.Error, ValueError, TypeError) as exc:
        raise HistoryError("Could not open the saved assessment.") from exc
    if row is None:
        return None
    try:
        return {**_row_to_record(row[:8]), "result": json.loads(row[8])}
    except (ValueError, TypeError) as exc:
        raise HistoryError("The saved assessment record could not be decoded.") from exc


def delete_assessment(assessment_id: str, *, db_path: str | Path | None = None) -> bool:
    """Delete one saved assessment; return whether a row was removed."""
    try:
        with _connection(db_path) as connection:
            cursor = connection.execute(
                "DELETE FROM assessment_history WHERE assessment_id = ?", (assessment_id,)
            )
    except (OSError, sqlite3.Error) as exc:
        raise HistoryError("Could not delete the saved assessment.") from exc
    return cursor.rowcount > 0


def clear_history(*, db_path: str | Path | None = None) -> int:
    """Delete all saved assessments and return the number removed."""
    try:
        with _connection(db_path) as connection:
            cursor = connection.execute("DELETE FROM assessment_history")
    except (OSError, sqlite3.Error) as exc:
        raise HistoryError("Could not clear local assessment history.") from exc
    return cursor.rowcount


def compare_assessments(
    first: Mapping[str, Any], second: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare findings using category/action identity with safe policy rename fallback."""
    first_tokens = _finding_tokens(first)
    second_tokens = _finding_tokens(second)
    unmatched_second: dict[tuple[str, str, str, str, str], deque[dict[str, Any]]] = defaultdict(deque)
    for token in second_tokens:
        unmatched_second[token["identity"]].append(token)

    matched: list[tuple[dict[str, Any], dict[str, Any], bool]] = []
    unmatched_first: list[dict[str, Any]] = []
    for token in first_tokens:
        candidates = unmatched_second[token["identity"]]
        if candidates:
            matched.append((token, candidates.popleft(), False))
        else:
            unmatched_first.append(token)

    second_by_base: dict[tuple[str, str, str], deque[dict[str, Any]]] = defaultdict(deque)
    for candidates in unmatched_second.values():
        for token in candidates:
            second_by_base[token["base"]].append(token)

    moved_or_renamed = []
    still_unmatched_first = []
    for token in unmatched_first:
        candidates = second_by_base[token["base"]]
        if candidates:
            latest = candidates.popleft()
            matched.append((token, latest, True))
            moved_or_renamed.append({"before": _display_token(token), "after": _display_token(latest)})
        else:
            still_unmatched_first.append(token)

    unmatched_latest = [token for candidates in second_by_base.values() for token in candidates]
    severity_changes = [
        {"before": _display_token(old), "after": _display_token(new)}
        for old, new, _ in matched if old["severity"] != new["severity"]
    ]
    return {
        "matching_strategy": "Match category and finding item, preferring the same policy/principal identity; if that changes, pair the same category/item as moved_or_renamed instead of calling it resolved.",
        "new_findings": [_display_token(token) for token in unmatched_latest],
        "resolved_findings": [_display_token(token) for token in still_unmatched_first],
        "remaining_findings": [_display_token(new) for _, new, _ in matched],
        "severity_changes": severity_changes,
        "moved_or_renamed_findings": moved_or_renamed,
        "affected_policies": _count_delta(first_tokens, second_tokens, "policy"),
        "affected_principals": _count_delta(first_tokens, second_tokens, "principal"),
        "summary": {
            "new": len(unmatched_latest),
            "resolved": len(still_unmatched_first),
            "remaining": len(matched),
            "severity_changed": len(severity_changes),
            "moved_or_renamed": len(moved_or_renamed),
        },
    }


def _finding_tokens(assessment: Mapping[str, Any]) -> list[dict[str, Any]]:
    result = assessment.get("result", assessment.get("assessment", assessment))
    assessment_type = assessment.get("assessment_type", "single_policy")
    records: list[tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]] = []
    if assessment_type == "bulk_policy":
        for policy in result.get("policies", []):
            if policy.get("status") != "analysed":
                continue
            report = policy.get("assessment") or {}
            policy_meta = {"name": policy.get("filename") or policy.get("policy_name"), "identity": policy.get("filename") or policy.get("policy_name")}
            principal_meta = {"principals": policy.get("principals") or []}
            records.extend((finding, policy_meta, principal_meta) for finding in report.get("findings", []))
    elif assessment_type == "account_snapshot":
        for policy in result.get("policies", []):
            policy_meta = {"name": policy.get("name"), "identity": policy.get("arn") or f"{policy.get('source')}:{policy.get('name')}"}
            principal_meta = {"principals": [
                f"{principal.get('type')}:{principal.get('id') or principal.get('name')}"
                for principal in (*policy.get("attached_to", []), *policy.get("inherited_by", []))
            ]}
            records.extend((finding, policy_meta, principal_meta) for finding in (policy.get("assessment") or {}).get("findings", []))
    else:
        policy = result.get("policy") or {}
        policy_meta = {"name": policy.get("name"), "identity": policy.get("name") or "single-policy"}
        records.extend((finding, policy_meta, {"principals": []}) for finding in result.get("findings", []))

    tokens = []
    for finding, policy, principal in records:
        items = finding.get("items") or [""]
        for item in items:
            category = str(finding.get("category") or "Unknown")
            item_type = str(finding.get("item_type") or "actions")
            identity = str(policy.get("identity") or "")
            principals = ",".join(sorted(map(str, principal.get("principals", []))))
            tokens.append({
                "base": (category, item_type, str(item)),
                "identity": (category, item_type, str(item), identity, principals),
                "category": category,
                "item_type": item_type,
                "item": str(item),
                "severity": str(finding.get("severity") or "unknown").lower(),
                "policy": str(policy.get("name") or ""),
                "principal": list(principal.get("principals", [])),
            })
    return tokens


def _display_token(token: Mapping[str, Any]) -> dict[str, Any]:
    return {key: token[key] for key in ("category", "item_type", "item", "severity", "policy", "principal")}


def _count_delta(first: list[dict[str, Any]], second: list[dict[str, Any]], field: str) -> dict[str, int]:
    def entities(tokens):
        if field == "policy":
            return {token[field] for token in tokens if token[field]}
        return {principal for token in tokens for principal in token["principal"]}
    old, new = entities(first), entities(second)
    return {"before": len(old), "after": len(new), "delta": len(new) - len(old)}


def _sanitize_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """Copy JSON-compatible result data while excluding raw statements and credential-like fields."""
    def clean(value: Any, key: str = ""):
        if _SENSITIVE_KEY.search(key) or key == "affected_statements":
            return None
        if isinstance(value, Mapping):
            return {
                str(child_key): cleaned
                for child_key, child in value.items()
                if (cleaned := clean(child, str(child_key))) is not None
            }
        if isinstance(value, list):
            return [cleaned for item in value if (cleaned := clean(item, key)) is not None]
        if isinstance(value, tuple):
            return [cleaned for item in value if (cleaned := clean(item, key)) is not None]
        if isinstance(value, str):
            text = _SENSITIVE_VALUE.sub("[REDACTED]", value)
            return _clean_text(text, 1000)
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return str(value)[:1000]

    sanitized = clean(result)
    if not isinstance(sanitized, dict):
        raise HistoryError("Assessment result is not a JSON object.")
    return sanitized


def _clean_text(value: str, limit: int) -> str:
    return _SENSITIVE_VALUE.sub("[REDACTED]", value.strip())[:limit]


def normalize_assessment_timestamp(value: str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not isinstance(value, str):
        raise HistoryError("assessment_time must be an ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HistoryError("assessment_time must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise HistoryError("assessment_time must include a timezone.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def _row_to_record(row) -> dict[str, Any]:
    return {
        "assessment_id": row[0],
        "created_at": row[1],
        "assessment_type": row[2],
        "name": row[3],
        "policy_count": row[4],
        "total_findings": row[5],
        "severity_distribution": json.loads(row[6]),
        "status": row[7],
    }


def _connect(db_path: str | Path | None) -> sqlite3.Connection:
    path = Path(db_path) if db_path is not None else get_history_db_path()
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.parent.chmod(0o700)
    connection = sqlite3.connect(path, timeout=5)
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute(
        """CREATE TABLE IF NOT EXISTS assessment_history (
            assessment_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            assessment_type TEXT NOT NULL CHECK (assessment_type IN ('single_policy', 'bulk_policy', 'account_snapshot')),
            name TEXT NOT NULL,
            policy_count INTEGER NOT NULL,
            total_findings INTEGER NOT NULL,
            severity_distribution TEXT NOT NULL,
            assessment_status TEXT NOT NULL,
            result_json TEXT NOT NULL
        )"""
    )
    connection.execute("CREATE INDEX IF NOT EXISTS idx_assessment_history_created ON assessment_history(created_at DESC)")
    if os.name != "nt":
        path.chmod(0o600)
    return connection


@contextmanager
def _connection(db_path: str | Path | None):
    connection = _connect(db_path)
    try:
        with connection:
            yield connection
    finally:
        connection.close()
