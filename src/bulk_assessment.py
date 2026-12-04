"""Validate and assess multiple uploaded IAM policy documents independently."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
import json
from pathlib import PurePath
from typing import Any, Mapping, Sequence

from src.assessment import assess_policy
from src.exclusions import Exclusions, ExclusionsValidationError, parse_exclusions
from src.parser import PolicyValidationError, Statement, parse_policy
from src.report import to_json_data


MAX_POLICY_FILES = 20
MAX_POLICY_FILE_BYTES = 1_048_576
MAX_TOTAL_POLICY_BYTES = 10 * 1_048_576
MAX_BULK_REQUEST_BYTES = 22 * 1_048_576
MAX_FILENAME_LENGTH = 255


class BulkAssessmentError(ValueError):
    """Raised when a bulk request cannot be safely processed as a batch."""

    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


def assess_bulk_policies(
    uploads: Sequence[Any], exclusions_yaml: str | None = None
) -> dict[str, Any]:
    """Assess all valid files and preserve a per-upload outcome for every file."""
    if not isinstance(uploads, (list, tuple)) or not uploads:
        raise BulkAssessmentError("Request field 'policies' must be a non-empty array of uploaded files.")
    if len(uploads) > MAX_POLICY_FILES:
        raise BulkAssessmentError(
            f"At most {MAX_POLICY_FILES} policy files may be assessed in one batch.", 413
        )
    if exclusions_yaml is not None and not isinstance(exclusions_yaml, str):
        raise BulkAssessmentError("Request field 'exclusions_yaml' must be text.")
    try:
        exclusions = parse_exclusions(exclusions_yaml) if exclusions_yaml is not None else Exclusions()
    except ExclusionsValidationError as exc:
        raise BulkAssessmentError(str(exc)) from exc

    total_bytes = 0
    results: list[dict[str, Any]] = []
    seen_policies: dict[str, dict[str, str]] = {}
    for index, upload in enumerate(uploads, start=1):
        filename = _upload_filename(upload, index)
        upload_id = f"policy-{index}"
        if not isinstance(upload, Mapping):
            results.append(_failure(upload_id, filename, "invalid_upload", "Each policy upload must include a filename and text content."))
            continue
        content = upload.get("content")
        if not isinstance(content, str):
            results.append(_failure(upload_id, filename, "invalid_upload", "File content must be UTF-8 text."))
            continue
        try:
            content_bytes = content.encode("utf-8")
        except UnicodeEncodeError:
            results.append(_failure(upload_id, filename, "invalid_encoding", "File content contains invalid Unicode text."))
            continue
        byte_count = len(content_bytes)
        declared_size = upload.get("size_bytes", byte_count)
        if not isinstance(declared_size, int) or isinstance(declared_size, bool) or declared_size < 0:
            results.append(_failure(upload_id, filename, "invalid_upload", "File size metadata must be a non-negative integer."))
            continue
        if len(filename) > MAX_FILENAME_LENGTH:
            results.append(_failure(upload_id, filename[:MAX_FILENAME_LENGTH], "filename_too_long", f"Filename exceeds {MAX_FILENAME_LENGTH} characters."))
            continue
        if PurePath(filename).suffix.casefold() != ".json":
            results.append(_failure(upload_id, filename, "unsupported_file_type", "Only .json policy files are accepted."))
            continue
        client_error = upload.get("client_error")
        if isinstance(client_error, str) and client_error.strip():
            results.append(_failure(upload_id, filename, "client_read_error", client_error.strip()))
            continue
        if max(byte_count, declared_size) > MAX_POLICY_FILE_BYTES:
            results.append(_failure(upload_id, filename, "file_too_large", f"File exceeds the {MAX_POLICY_FILE_BYTES // 1024} KiB per-file limit."))
            continue
        total_bytes += max(byte_count, declared_size)
        if total_bytes > MAX_TOTAL_POLICY_BYTES:
            raise BulkAssessmentError(
                f"Combined policy file content exceeds the {MAX_TOTAL_POLICY_BYTES // 1_048_576} MiB batch limit.",
                413,
            )
        if not content.strip():
            results.append(_failure(upload_id, filename, "empty_file", "File is empty."))
            continue

        try:
            document = json.loads(content)
        except json.JSONDecodeError as exc:
            results.append(_failure(upload_id, filename, "invalid_json", f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"))
            continue
        try:
            parsed_policy = parse_policy(document)
        except PolicyValidationError as exc:
            results.append(_failure(upload_id, filename, "invalid_policy", str(exc)))
            continue

        canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = sha256(canonical.encode("utf-8")).hexdigest()
        if digest in seen_policies:
            original = seen_policies[digest]
            results.append(_failure(
                upload_id,
                filename,
                "duplicate",
                f"This policy has the same JSON content as {original['filename']} ({original['upload_id']}); duplicate uploads are reported and not rescanned.",
                duplicate_of=original["upload_id"],
            ))
            continue
        seen_policies[digest] = {"filename": filename, "upload_id": upload_id}

        assessment = assess_policy(parsed_policy, exclusions)
        report = to_json_data(
            assessment,
            str(document.get("PolicyName") or PurePath(filename).stem),
            document,
        )
        principals = _policy_principals(parsed_policy.statements)
        for finding in report["findings"]:
            statement_numbers = _finding_statement_numbers(assessment.finding_statement_indexes, finding)
            finding["policy_filename"] = filename
            finding["policy_upload_id"] = upload_id
            finding["policy_name"] = report["policy"]["name"]
            finding["statement_numbers"] = statement_numbers
            finding["statement_association"] = "matched" if statement_numbers else "not_resolved"
            finding["principals"] = principals

        results.append({
            "upload_id": upload_id,
            "filename": filename,
            "policy_name": report["policy"]["name"],
            "status": "analysed",
            "principals": principals,
            "assessment": report,
            "error": None,
        })

    summary = _summary(results)
    return {
        "schema_version": "1.0-bulk",
        "tool": {"name": "AWS IAM Security Assessor", "version": "0.1.0"},
        "assessment_basis": "Each valid policy was assessed independently using the existing rule-based engine; findings are not a definitive AWS effective-permission evaluation.",
        "summary": summary,
        "policies": results,
        "limitations": [
            "Invalid and duplicate uploads are retained as failed policy records; they are not silently omitted.",
            "Statement provenance maps catalogued findings to statements that contain their matched actions. Some complement or unsupported constructs may not resolve to a statement number.",
            "This application is not a complete AWS IAM policy evaluator.",
        ],
    }


def _upload_filename(upload: Any, index: int) -> str:
    if isinstance(upload, Mapping):
        filename = upload.get("filename")
        if isinstance(filename, str) and filename.strip():
            return filename
    return f"<unnamed-policy-{index}>"


def _failure(
    upload_id: str,
    filename: str,
    code: str,
    message: str,
    *,
    duplicate_of: str | None = None,
) -> dict[str, Any]:
    return {
        "upload_id": upload_id,
        "filename": filename,
        "policy_name": PurePath(filename).stem,
        "status": "failed",
        "failure_code": code,
        "error": message,
        "duplicate_of": duplicate_of,
        "principals": [],
        "assessment": None,
    }


def _summary(policies: list[dict[str, Any]]) -> dict[str, Any]:
    analysed = [policy for policy in policies if policy["status"] == "analysed"]
    findings = [
        finding
        for policy in analysed
        for finding in policy["assessment"]["findings"]
    ]
    by_severity = Counter(
        finding["severity"].casefold()
        for finding in findings
        for _ in finding["items"]
    )
    category_matches = sum(len(finding["items"]) for finding in findings)
    return {
        "policies_uploaded": len(policies),
        "policies_analysed": len(analysed),
        "policies_failed": sum(policy["status"] == "failed" for policy in policies),
        "total_findings": category_matches,
        "finding_group_count": len(findings),
        "category_match_count": category_matches,
        "unique_action_count": len({
            item for finding in findings if finding["item_type"] == "actions" for item in finding["items"]
        }),
        "findings_by_severity": {
            severity: by_severity.get(severity, 0)
            for severity in ("critical", "high", "medium", "low")
        },
    }


def _policy_principals(statements: Sequence[Statement]) -> list[str]:
    principals: set[str] = set()
    for statement in statements:
        _collect_principal_values(statement.raw.get("Principal"), principals)
    return sorted(principals, key=str.casefold)


def _collect_principal_values(value: Any, output: set[str]) -> None:
    if isinstance(value, str):
        output.add(value)
    elif isinstance(value, Mapping):
        for nested in value.values():
            _collect_principal_values(nested, output)
    elif isinstance(value, list):
        for nested in value:
            _collect_principal_values(nested, output)


def _finding_statement_numbers(
    statement_indexes: Mapping[str, Mapping[str, Sequence[int]]] | None,
    finding: Mapping[str, Any],
) -> list[int]:
    statement_indexes = statement_indexes or {}
    item_type = finding["item_type"]
    if item_type == "actions":
        category = str(finding["category"])
        items = statement_indexes.get(category, {})
    elif item_type == "escalation paths":
        items = statement_indexes.get("PrivilegeEscalation", {})
    elif item_type == "services":
        items = statement_indexes.get("ServiceWildcard", {})
    else:
        return []
    return sorted({
        statement_index + 1
        for item in finding["items"]
        for statement_index in items.get(str(item), ())
    })
