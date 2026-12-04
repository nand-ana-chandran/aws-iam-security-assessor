"""Generate a self-contained HTML summary for one policy assessment."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path

from src.account_scan import PolicyAssessment, policy_assessment_key
from src.risk import RISK_DEFINITIONS, RiskAssessment, RiskFinding, SEVERITY_ORDER


def render_html(
    assessment: RiskAssessment,
    policy_name: str = "IAM policy",
    policy_document: Mapping[str, object] | None = None,
    *,
    remediation_review: Mapping[str, object] | None = None,
) -> str:
    """Render an executive-first, self-contained single-policy HTML report."""
    findings = tuple(assessment.findings)
    category_rows = _category_rollup(findings)
    severity_counts = _severity_counts(findings)
    summary = _render_executive_summary(
        title=policy_name,
        scan_type="Single Policy",
        assessed_on=_assessment_date(),
        category_count=len(category_rows),
        unique_action_count=assessment.unique_action_count,
        category_match_count=assessment.item_count,
        severity_counts=severity_counts,
        category_rows=category_rows,
        overall_summary=_overall_summary(assessment.item_count, severity_counts),
        policies_analyzed=1,
        policies_succeeded=1,
        policies_failed=0,
    )
    statement_evidence = _render_shared_policy_evidence(
        (policy_name, statement)
        for finding in findings
        for statement in _finding_statement_excerpts(assessment, finding, policy_document)
    )
    sections = _render_findings_by_category(
        findings,
        lambda finding: _render_finding(
            finding,
            assessment.analysis_notes,
            statements=_finding_statement_excerpts(assessment, finding, policy_document),
        ),
    ) or '<p class="empty">No catalogued risk findings were detected for this policy.</p>'
    notes_section = _render_analysis_notes(
        note for note in assessment.analysis_notes
        if not _action_context_matches_findings(note, findings)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>IAM policy assessment — {escape(policy_name)}</title>
  <style>{_report_styles()}</style>
</head>
<body>
  <main>
    {summary}
    {statement_evidence}
    {_render_remediation_status(remediation_review)}
    <section class="report-section" aria-labelledby="findings-heading">
      <h2 id="findings-heading">Detailed findings</h2>{sections}
    </section>
    {_render_methodology()}
    {_render_statuses(_analysis_statuses(assessment))}
    {notes_section}
    <footer>AWS IAM Security Assessor · {escape(policy_name)} · Findings are rule-based guidance, not a definitive effective-permissions result.</footer>
  </main>
</body>
</html>
"""


def write_html_report(assessment: RiskAssessment, output_path: str | Path, policy_name: str = "IAM policy", policy_document: Mapping[str, object] | None = None) -> Path:
    """Write the standalone HTML report as UTF-8 and return its path."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(render_html(assessment, policy_name, policy_document))
    return path


def render_account_html(
    policy_assessments: Sequence[PolicyAssessment],
    source_name: str = "authorization details",
    *,
    remediation_review: Mapping[str, object] | None = None,
) -> str:
    """Render an executive-first HTML report for account snapshot results."""
    policies = tuple(policy_assessments)
    pairs = [
        (policy, finding)
        for policy in policies
        for finding in policy.assessment.findings
    ]
    findings = tuple(finding for _, finding in pairs)
    category_rows = _category_rollup(findings)
    severity_counts = _severity_counts(findings)
    match_count = sum(len(finding.items) for finding in findings)
    unique_action_count = len({
        item for finding in findings if finding.item_type == "actions" for item in finding.items
    })
    finding_policy_count = sum(bool(policy.assessment.findings) for policy in policies)
    affected_principals = _account_affected_principal_count(policies)
    summary = _render_executive_summary(
        title="Account snapshot assessment",
        scan_type="Account-Level",
        assessed_on=_assessment_date(),
        category_count=len(category_rows),
        unique_action_count=unique_action_count,
        category_match_count=match_count,
        severity_counts=severity_counts,
        category_rows=category_rows,
        overall_summary=_overall_summary(match_count, severity_counts),
        policies_analyzed=len(policies),
        policies_succeeded=len(policies),
        policies_failed=0,
        affected_principal_count=affected_principals,
        subtitle=(f"Source: {escape(source_name)} · {len(policies)} policy document(s) · "
                  f"{finding_policy_count} with findings"),
    )
    details = _render_account_findings(pairs)
    inventory = _render_account_inventory(policies)
    statement_evidence = _render_shared_policy_evidence(
        (_account_policy_context(policy), statement)
        for policy, finding in pairs
        for statement in _finding_statement_excerpts(policy.assessment, finding, policy.policy_document)
    )
    notes = []
    seen_notes = set()
    findings_by_policy: dict[int, list[RiskFinding]] = {}
    for policy, finding in pairs:
        findings_by_policy.setdefault(id(policy), []).append(finding)
    for policy in policies:
        for note in policy.assessment.analysis_notes:
            if _action_context_matches_findings(note, findings_by_policy.get(id(policy), ())):
                continue
            key = (note, policy.name if not _is_action_context_note(note) else "")
            if key in seen_notes:
                continue
            seen_notes.add(key)
            notes.append((policy.name, note))
    notes_section = _render_analysis_notes(notes)
    statuses_section = _render_account_statuses(policies)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>IAM account assessment — {escape(source_name)}</title>
  <style>{_report_styles()}</style>
</head>
<body>
  <main>
    {summary}
    {statement_evidence}
    {_render_remediation_status(remediation_review)}
    <section class="report-section" aria-labelledby="findings-heading">
      <h2 id="findings-heading">Detailed findings by category and policy</h2>{details}
    </section>
    <section class="report-section" aria-labelledby="inventory-heading">
      <h2 id="inventory-heading">Scanned policy inventory</h2>{inventory}
    </section>
    {_render_methodology()}
    {statuses_section}
    {notes_section}
    <footer>AWS IAM Security Assessor · Account snapshot assessment · Findings are rule-based guidance, not a definitive effective-permissions result.</footer>
  </main>
</body>
</html>
"""


def render_bulk_html(bulk_report: Mapping[str, object]) -> str:
    """Render a consolidated HTML report for a multi-policy upload batch."""
    policy_records = bulk_report.get("policies", [])
    if not isinstance(policy_records, list):
        policy_records = []
    all_findings: list[RiskFinding] = []
    finding_pairs: list[tuple[Mapping[str, object], RiskFinding, Mapping[str, object]]] = []
    analysis_notes: list[tuple[str, str]] = []
    for record in policy_records:
        if not isinstance(record, Mapping) or record.get("status") != "analysed":
            continue
        assessment_data = record.get("assessment")
        if not isinstance(assessment_data, Mapping):
            continue
        filename = str(record.get("filename", "unnamed policy"))
        policy_findings: list[RiskFinding] = []
        raw_findings = assessment_data.get("findings", [])
        if not isinstance(raw_findings, list):
            raw_findings = []
        for raw_finding in raw_findings:
            if not isinstance(raw_finding, Mapping):
                continue
            finding = _risk_finding_from_json(raw_finding)
            all_findings.append(finding)
            policy_findings.append(finding)
            finding_pairs.append((record, finding, raw_finding))
        for note in assessment_data.get("analysis_notes", []):
            if not any(_action_context_matches_finding(str(note), finding) for finding in policy_findings):
                analysis_notes.append((filename, str(note)))

    summary_data = bulk_report.get("summary", {})
    if not isinstance(summary_data, Mapping):
        summary_data = {}
    category_rows = _category_rollup(all_findings)
    severity_counts = _severity_counts(all_findings)
    unique_actions = {
        item for finding in all_findings if finding.item_type == "actions" for item in finding.items
    }
    batch_summary = _render_bulk_inventory(policy_records)
    bulk_evidence = []
    for record, _, source in finding_pairs:
        excerpts = source.get("affected_statements", [])
        if isinstance(excerpts, list):
            scope = f"Policy file: {record.get('filename', 'unnamed policy')} · Upload ID: {record.get('upload_id', '')}"
            bulk_evidence.extend((scope, statement) for statement in excerpts)
    statement_evidence = _render_shared_policy_evidence(bulk_evidence)
    sections: list[str] = []
    for record in policy_records:
        if not isinstance(record, Mapping):
            continue
        filename = str(record.get("filename", "unnamed policy"))
        if record.get("status") != "analysed":
            continue
        policy_findings = [(finding, raw) for owner, finding, raw in finding_pairs if owner is record]
        details = []
        by_category: dict[str, list[tuple[RiskFinding, Mapping[str, object]]]] = {}
        for pair in policy_findings:
            by_category.setdefault(pair[0].category, []).append(pair)
        category_order = sorted(
            by_category.items(),
            key=lambda entry: (
                min(SEVERITY_ORDER.get(finding.severity.casefold(), len(SEVERITY_ORDER)) for finding, _ in entry[1]),
                entry[0].casefold(),
            ),
        )
        for category, category_pairs in category_order:
            category_count = sum(len(finding.items) for finding, _ in category_pairs)
            severity = category_pairs[0][0].severity
            details.append(
                f'<section class="category-detail"><h4>{escape(category)} '
                f'<span class="badge {escape(severity.casefold())}">{escape(severity.title())}</span> '
                f'<span class="muted">{category_count} {"category match" if category_count == 1 else "category matches"}</span></h4>'
            )
            for finding, source in category_pairs:
                numbers = source.get("statement_numbers", [])
                if not isinstance(numbers, list):
                    numbers = []
                principals = record.get("principals", [])
                if not isinstance(principals, list):
                    principals = []
                principal_context = f" · Principal(s): {', '.join(map(str, principals))}" if principals else ""
                context = (
                    f"Policy file: {filename} · Upload ID: {record.get('upload_id', '')} · Statement(s): {', '.join(map(str, numbers))}{principal_context}"
                    if numbers else f"Policy file: {filename} · Upload ID: {record.get('upload_id', '')} · statement association unresolved{principal_context}"
                )
                notes = record.get("assessment", {}).get("analysis_notes", [])
                if not isinstance(notes, list):
                    notes = []
                statement_excerpts = source.get("affected_statements", [])
                if not isinstance(statement_excerpts, list):
                    statement_excerpts = []
                details.append(_render_finding(
                    finding,
                    notes,
                    context=context,
                    statements=statement_excerpts,
                ))
            details.append("</section>")
        if not details:
            details.append('<p class="empty">No catalogued risk findings for this policy.</p>')
        sections.append(
            '<section class="report-section bulk-policy">'
            f'<h3>Policy file: {escape(filename)} · {escape(str(record.get("policy_name", "")))}</h3>'
            f'{"".join(details)}</section>'
        )

    if not sections:
        sections.append('<p class="empty">No policy was successfully analyzed.</p>')
    failures = [
        record for record in policy_records
        if isinstance(record, Mapping) and record.get("status") == "failed"
    ]
    failed_summary = "".join(
        f'<li><strong>{escape(str(record.get("filename", "unnamed policy")))}</strong> '
        f'[{escape(str(record.get("failure_code", "failed")))}]: {escape(str(record.get("error", "Analysis failed.")))}</li>'
        for record in failures
    )
    failure_section = (
        f'<section class="report-section" aria-labelledby="failed-heading"><h2 id="failed-heading">Files not analyzed</h2><ul>{failed_summary}</ul></section>'
        if failed_summary else ""
    )
    findings_section = (
        '<section class="report-section" aria-labelledby="findings-heading">'
        f'<h2 id="findings-heading">Detailed findings by policy</h2>{"".join(sections)}</section>'
    )
    executive = _render_executive_summary(
        title="Bulk IAM policy assessment",
        scan_type="Multi-Policy",
        assessed_on=_assessment_date(),
        category_count=len(category_rows),
        unique_action_count=len(unique_actions),
        category_match_count=sum(len(finding.items) for finding in all_findings),
        severity_counts=severity_counts,
        category_rows=category_rows,
        overall_summary=_overall_summary(sum(len(finding.items) for finding in all_findings), severity_counts),
        policies_analyzed=int(summary_data.get("policies_uploaded", 0) or 0),
        policies_succeeded=int(summary_data.get("policies_analysed", 0) or 0),
        policies_failed=int(summary_data.get("policies_failed", 0) or 0),
        affected_principal_count=_bulk_affected_principal_count(policy_records),
        subtitle=f"{int(summary_data.get('total_findings', 0) or 0)} category matches in this batch",
    )
    notes = _render_analysis_notes(analysis_notes)
    policy_chart = _render_bulk_policy_comparison(policy_records)
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light"><title>Bulk IAM policy assessment</title><style>{_report_styles()}</style></head>
<body><main>{executive}{policy_chart}{batch_summary}{statement_evidence}
    {_render_remediation_status()}{findings_section}{failure_section}{_render_methodology()}{notes}
<footer>AWS IAM Security Assessor · Bulk policy assessment · Findings are rule-based guidance, not a definitive effective-permissions result.</footer></main></body></html>'''


def _risk_finding_from_json(data: Mapping[str, object]) -> RiskFinding:
    metadata = data.get("action_metadata", [])
    access_levels = tuple(
        (str(item.get("action", "")), tuple(str(level) for level in item.get("aws_access_levels", [])))
        for item in metadata if isinstance(item, Mapping)
    ) if isinstance(metadata, list) else ()
    return RiskFinding(
        category=str(data.get("category", "Unknown")),
        severity=str(data.get("severity", "low")),
        items=tuple(str(item) for item in data.get("items", [])),
        trigger=str(data.get("trigger", "")),
        potential_impact=str(data.get("potential_impact", "")),
        recommendation=str(data.get("recommendation", "")),
        item_type=str(data.get("item_type", "actions")),
        item_access_levels=access_levels,
        explanation=str(data.get("explanation", "")),
    )


def _render_bulk_inventory(records: Sequence[object]) -> str:
    rows = []
    for record in records:
        if not isinstance(record, Mapping):
            continue
        state = str(record.get("status", "failed"))
        assessment = record.get("assessment")
        findings = assessment.get("findings", []) if isinstance(assessment, Mapping) else []
        error = f'<p class="muted">{escape(str(record.get("error", "")))}</p>' if state == "failed" else ""
        rows.append(
            f'<tr><th scope="row">{escape(str(record.get("filename", "")))}</th>'
            f'<td>{escape(str(record.get("upload_id", "")))}</td>'
            f'<td>{escape(str(record.get("policy_name", "")))}</td>'
            f'<td>{escape(", ".join(map(str, record.get("principals", []))))}</td>'
            f'<td>{escape(state.title())}</td><td class="number">{len(findings)}</td><td>{error}</td></tr>'
        )
    return (
        '<section class="report-section" aria-labelledby="inventory-heading"><h2 id="inventory-heading">Uploaded policy files</h2>'
        '<div class="table-scroll"><table><thead><tr><th>Filename</th><th>Upload ID</th><th>Policy name</th><th>Principal(s)</th><th>Outcome</th><th>Finding categories</th><th>Details</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div></section>'
    )


def write_account_html_report(
    policy_assessments: Sequence[PolicyAssessment],
    output_path: str | Path,
    source_name: str = "authorization details",
) -> Path:
    """Write the account-level standalone HTML report as UTF-8."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(render_account_html(policy_assessments, source_name))
    return path


def to_json_data(
    assessment: RiskAssessment,
    policy_name: str = "IAM policy",
    policy_document: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Return the stable, versioned single-policy JSON report structure."""
    severity_counts = Counter(
        finding.severity for finding in assessment.findings for _ in finding.items
    )
    ordered_severities = sorted(
        severity_counts,
        key=lambda severity: SEVERITY_ORDER.get(severity, len(SEVERITY_ORDER)),
    )
    return {
        "schema_version": "1.0",
        "tool": {"name": "AWS IAM Security Assessor", "version": "0.1.0"},
        "assessment_basis": "Heuristic rule-based indicators; not a definitive AWS effective-permission evaluation.",
        "category_overlap": "A single IAM action may appear in multiple categories when independent security impacts apply; category_match_count is not a unique action count.",
        "finding_statuses": _analysis_statuses(assessment),
        "policy": {"name": policy_name},
        "summary": {
            "risk_category_count": len(assessment.findings),
            "indicator_count": assessment.item_count,
            "category_match_count": assessment.item_count,
            "unique_action_count": assessment.unique_action_count,
            "indicators_by_severity": {severity: severity_counts[severity] for severity in ordered_severities},
        },
        "findings": [
            {
                "title": _finding_title(finding.category),
                "category": finding.category,
                "severity": finding.severity,
                "trigger": finding.trigger,
                "explanation": _finding_explanation(finding),
                "potential_impact": finding.potential_impact,
                "recommendation": finding.recommendation,
                "remediation_guidance": {
                    "status": "proposal_not_generated",
                    "review_required": True,
                    "message": "This finding is not a remediation proposal. Use Policy Remediation to determine whether a safe proposal is supported; a person must review any proposal before using it.",
                },
                "item_type": finding.item_type,
                "items": list(finding.items),
                "affected_resources": _finding_resources(assessment, finding, policy_document),
                "affected_statements": _finding_statement_excerpts(assessment, finding, policy_document),
                "analysis_notes": [
                    _action_context_text(note) for note in assessment.analysis_notes
                    if _action_context_matches_finding(note, finding)
                ],
                "action_metadata": [
                    {"action": action, "aws_access_levels": list(levels)}
                    for action, levels in finding.item_access_levels
                ],
            }
            for finding in assessment.findings
        ],
        "analysis_notes": list(assessment.analysis_notes),
        "limitations": [
            "This application is not a complete AWS IAM policy evaluator; findings are rule-based indicators and may be indeterminate.",
            "Action metadata is pinned to Policy Sentry 0.15.2; findings do not evaluate all AWS authorization context.",
            "This report covers one policy and does not analyze principals, trust policies, or account context.",
        ],
    }


def render_json(assessment: RiskAssessment, policy_name: str = "IAM policy", policy_document: Mapping[str, object] | None = None) -> str:
    """Serialize a report to UTF-8-ready, deterministic JSON text."""
    return json.dumps(to_json_data(assessment, policy_name, policy_document), indent=2, ensure_ascii=False) + "\n"


def _analysis_statuses(assessment: RiskAssessment) -> list[str]:
    """Describe rule matches and analysis caveats without asserting effectiveness."""
    notes = assessment.analysis_notes
    statuses = ["catalog_rule_match" if assessment.findings else "no_catalogued_match"]
    if any("[CONDITIONAL]" in note for note in notes):
        statuses.append("conditional")
    if any("[INDETERMINATE]" in note for note in notes):
        statuses.append("indeterminate")
    if any("[UNSUPPORTED]" in note for note in notes):
        statuses.append("unsupported")
    return statuses


def _render_statuses(statuses: Sequence[str]) -> str:
    labels = "".join(f"<li><code>{escape(status)}</code></li>" for status in statuses)
    return (
        '<section class="summary" aria-labelledby="status-heading">'
        f'<h2 id="status-heading">Finding status</h2><ul>{labels}</ul></section>'
    )


def write_json_report(assessment: RiskAssessment, output_path: str | Path, policy_name: str = "IAM policy", policy_document: Mapping[str, object] | None = None) -> Path:
    """Write the JSON report as UTF-8 and return its path."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(render_json(assessment, policy_name, policy_document))
    return path


def to_account_json_data(policy_assessments, source_name: str = "authorization details") -> dict[str, object]:
    """Serialize account-scanned policy assessments into one aggregate JSON report."""
    severity_counts: Counter[str] = Counter()
    finding_category_count = 0
    indicator_count = 0
    unique_actions: set[str] = set()
    serialized_policies = []
    for assessment_index, policy in enumerate(policy_assessments):
        assessment_data = to_json_data(policy.assessment, policy.name, policy.policy_document)
        summary = assessment_data["summary"]
        severity_counts.update(summary["indicators_by_severity"])
        finding_category_count += summary["risk_category_count"]
        indicator_count += summary["indicator_count"]
        unique_actions.update(
            item
            for finding in assessment_data["findings"]
            if finding["item_type"] == "actions"
            for item in finding["items"]
        )
        findings = []
        for finding in assessment_data["findings"]:
            statement_numbers = _account_finding_statement_numbers(policy.assessment, finding)
            affected_principals = [
                {"type": principal.principal_type, "name": principal.name, "id": principal.principal_id, "arn": principal.arn}
                for principal in (*policy.attached_to, *policy.inherited_by)
            ]
            findings.append({
                **finding,
                "affected_principals": affected_principals,
                "affected_statements": _finding_statement_excerpts(
                    policy.assessment,
                    _finding_from_risk(policy.assessment, finding),
                    policy.policy_document,
                ),
                "statement_numbers": statement_numbers,
                "statement_association": "matched" if statement_numbers else "not_resolved",
            })
        serialized_policies.append(
            {
                "assessment_index": assessment_index,
                "assessment_key": policy_assessment_key(policy),
                "source": policy.source,
                "name": policy.name,
                "policy_id": policy.policy_id,
                "arn": policy.arn,
                "attached_to": [
                    {
                        "type": principal.principal_type,
                        "name": principal.name,
                        "id": principal.principal_id,
                        "arn": principal.arn,
                    }
                    for principal in policy.attached_to
                ],
                "inherited_by": [
                    {
                        "type": principal.principal_type,
                        "name": principal.name,
                        "id": principal.principal_id,
                        "arn": principal.arn,
                    }
                    for principal in policy.inherited_by
                ],
                "assessment": {
                    "findings": findings,
                    "analysis_notes": assessment_data["analysis_notes"],
                    "finding_statuses": assessment_data["finding_statuses"],
                },
            }
        )
    ordered_severities = sorted(
        severity_counts,
        key=lambda severity: SEVERITY_ORDER.get(severity, len(SEVERITY_ORDER)),
    )
    return {
        "schema_version": "1.0",
        "tool": {"name": "AWS IAM Security Assessor", "version": "0.1.0"},
        "assessment_basis": "Heuristic rule-based indicators; not a definitive AWS effective-permission evaluation.",
        "category_overlap": "A single IAM action may appear in multiple categories when independent security impacts apply; category_match_count is not a unique action count.",
        "source": source_name,
        "summary": {
            "policy_count": len(serialized_policies),
            "risk_category_count": finding_category_count,
            "indicator_count": indicator_count,
            "category_match_count": indicator_count,
            "unique_action_count": len(unique_actions),
            "indicators_by_severity": {severity: severity_counts[severity] for severity in ordered_severities},
        },
        "policies": serialized_policies,
        "limitations": [
            "Action metadata is pinned to Policy Sentry 0.15.2; findings do not evaluate all AWS authorization context.",
            "Permissions boundaries and effective permission unions are not evaluated; group policy inheritance is listed as context only.",
        ],
    }


def _account_finding_statement_numbers(assessment, finding: Mapping[str, object]) -> list[int]:
    """Return exact detector provenance for an account report finding when available."""
    statement_indexes = assessment.finding_statement_indexes or {}
    item_type = finding.get("item_type")
    category = str(finding.get("category", ""))
    if item_type == "actions":
        items = statement_indexes.get(category, {})
    elif item_type == "escalation paths":
        items = statement_indexes.get("PrivilegeEscalation", {})
    elif item_type == "services":
        items = statement_indexes.get("ServiceWildcard", {})
    elif item_type == "principals":
        items = statement_indexes.get(category, {})
    else:
        return []
    return sorted({
        index + 1
        for item in finding.get("items", [])
        for index in items.get(str(item), ())
    })


def write_account_json_report(policy_assessments, output_path: str | Path, source_name: str = "authorization details") -> Path:
    """Write the account-level policy scan as UTF-8 JSON."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(
            json.dumps(to_account_json_data(policy_assessments, source_name), indent=2, ensure_ascii=False)
            + "\n"
        )
    return path


def _assessment_date() -> str:
    """Return the report-generation time in UTC, not an inferred scan time."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _severity_counts(findings: Sequence[RiskFinding]) -> Counter[str]:
    return Counter(
        finding.severity.casefold()
        for finding in findings
        for _ in finding.items
    )


def _category_rollup(findings: Sequence[RiskFinding]) -> list[dict[str, object]]:
    grouped: dict[str, list[RiskFinding]] = {}
    for finding in findings:
        grouped.setdefault(finding.category, []).append(finding)
    rows = []
    for category, matches in grouped.items():
        severity = min(
            (finding.severity for finding in matches),
            key=lambda value: SEVERITY_ORDER.get(value.casefold(), len(SEVERITY_ORDER)),
        )
        rows.append({
            "category": category,
            "severity": severity,
            "count": sum(len(finding.items) for finding in matches),
            "description": matches[0].potential_impact,
        })
    rows.sort(key=lambda row: (SEVERITY_ORDER.get(str(row["severity"]).casefold(), len(SEVERITY_ORDER)), str(row["category"])))
    return rows


def _ordered_severities(findings: Sequence[RiskFinding]) -> list[str]:
    present = {finding.severity.casefold() for finding in findings}
    return [severity for severity in SEVERITY_ORDER if severity in present]


def _render_findings_by_category(findings: Sequence[RiskFinding], render_finding) -> str:
    """Group details by risk category, with severity and match count shown once."""
    grouped: dict[str, list[RiskFinding]] = {}
    for finding in findings:
        grouped.setdefault(finding.category, []).append(finding)
    sections = []
    ordered = sorted(
        grouped.items(),
        key=lambda entry: (
            min(SEVERITY_ORDER.get(item.severity.casefold(), len(SEVERITY_ORDER)) for item in entry[1]),
            entry[0].casefold(),
        ),
    )
    for category, matches in ordered:
        severity = matches[0].severity
        count = sum(len(finding.items) for finding in matches)
        sections.append(
            f'<section class="category-detail"><h3>{escape(category)} '
            f'<span class="badge {escape(severity.casefold())}">{escape(severity.title())}</span> '
            f'<span class="muted">{count} {"category match" if count == 1 else "category matches"}</span></h3>'
            f'{"".join(render_finding(finding) for finding in matches)}</section>'
        )
    return "\n".join(sections)


def _account_affected_principal_count(policies: Sequence[PolicyAssessment]) -> int | None:
    principals = set()
    principal_data_available = False
    for policy in policies:
        if not policy.assessment.findings:
            continue
        for principal in (*policy.attached_to, *policy.inherited_by):
            principal_data_available = True
            identity = principal.arn or principal.principal_id or f"{principal.principal_type}:{principal.name}"
            principals.add(identity)
    return len(principals) if principal_data_available else None


def _bulk_affected_principal_count(records: Sequence[object]) -> int | None:
    principals = set()
    available = False
    for record in records:
        if not isinstance(record, Mapping) or record.get("status") != "analysed":
            continue
        assessment = record.get("assessment")
        if not isinstance(assessment, Mapping) or not assessment.get("findings"):
            continue
        values = record.get("principals")
        if isinstance(values, list):
            available = True
            principals.update(str(value) for value in values)
    return len(principals) if available else None


def _render_remediation_status(remediation_review: Mapping[str, object] | None = None) -> str:
    """Render proposal review details only when a proposal is available."""
    if not isinstance(remediation_review, Mapping):
        return ""

    status = str(remediation_review.get("status", "requires_manual_review"))
    status_label = {
        "automatically_proposed": "Automatically proposed",
        "requires_manual_review": "Requires manual review",
        "not_remediable_automatically": "Not remediable automatically",
    }.get(status, "Proposal status unavailable")
    validation = remediation_review.get("validation")
    validation = validation if isinstance(validation, Mapping) else {}
    comparison = remediation_review.get("comparison")
    comparison = comparison if isinstance(comparison, Mapping) else {}
    change_rows = []
    for key, label in (
        ("added_permissions", "Permissions added"),
        ("removed_permissions", "Permissions removed"),
    ):
        values = comparison.get(key, [])
        if isinstance(values, list):
            items = "".join(f"<li><code>{escape(str(value))}</code></li>" for value in values)
            change_rows.append(f"<h3>{label} ({len(values)})</h3>{'<ul>' + items + '</ul>' if items else '<p>None</p>'}")
    for key, label in (("modified_statements", "Modified statements"), ("resource_scope_changes", "Resource scope changes")):
        values = comparison.get(key, [])
        if isinstance(values, list):
            rendered = "".join(
                f"<li><pre>{escape(json.dumps(value, indent=2, ensure_ascii=False))}</pre></li>"
                for value in values
            )
            change_rows.append(f"<h3>{label} ({len(values)})</h3>{'<ul>' + rendered + '</ul>' if rendered else '<p>None</p>'}")

    manual_items = remediation_review.get("findings_requiring_manual_review", [])
    if not isinstance(manual_items, list):
        manual_items = []
    manual_html = "".join(
        "<li>"
        f"<strong>{escape(str(item.get('title') or item.get('category') or 'Review item'))}</strong> — "
        f"{escape(str(item.get('explanation', 'Manual review is required.')))} "
        f"{escape(str(item.get('suggestion', '')))}</li>"
        for item in manual_items if isinstance(item, Mapping)
    )
    remaining = validation.get("remaining_findings", [])
    if not isinstance(remaining, list):
        remaining = []
    remaining_html = "".join(
        f"<li>{escape(str(item.get('severity', 'Unknown')).title())} · "
        f"{escape(str(item.get('category', 'Unknown category')))} · "
        f"{escape(', '.join(str(value) for value in item.get('items', [])))}</li>"
        for item in remaining if isinstance(item, Mapping)
    )
    addressed = remediation_review.get("findings_addressed", [])
    if not isinstance(addressed, list):
        addressed = []
    addressed_html = "".join(
        f"<li>{escape(str(item.get('category') or item.get('title') or 'Finding'))} — "
        f"{escape(', '.join(str(value) for value in item.get('items', [])))}</li>"
        if isinstance(item, Mapping) else f"<li>{escape(str(item))}</li>"
        for item in addressed
    )
    policy_sections = []
    for key, label in (("original_policy", "Original policy JSON"), ("proposed_policy", "Proposed policy JSON")):
        document = remediation_review.get(key)
        if isinstance(document, Mapping):
            rendered = escape(json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True))
            policy_sections.append(f'<details class="proposal-policy"><summary>{label}</summary><pre>{rendered}</pre></details>')

    validation_label = "Structurally valid" if validation.get("valid") is True else "Validation failed or unavailable"
    validation_details = validation.get("errors", [])
    if not isinstance(validation_details, list):
        validation_details = []
    validation_error_html = "".join(f"<li>{escape(str(error))}</li>" for error in validation_details)
    validation_limitations = validation.get("limitations", [])
    if not isinstance(validation_limitations, list):
        validation_limitations = []
    limitations_html = "".join(f"<li>{escape(str(limitation))}</li>" for limitation in validation_limitations)
    return f'''<section class="report-section remediation-status" aria-labelledby="remediation-status-heading">
  <h2 id="remediation-status-heading">Remediation proposal review</h2>
  <p><strong>Proposal status:</strong> {escape(status_label)}</p>
  <p><strong>Structural validation:</strong> {escape(validation_label)}. Structural checks do not prove AWS effective permissions, workload correctness, or policy safety.</p>
  <p>This is a local proposal only. No AWS policy has been changed, attached, or deployed.</p>
  {f'<ul>{validation_error_html}</ul>' if validation_error_html else ''}
  {f'<h3>Validation limitations</h3><ul>{limitations_html}</ul>' if limitations_html else ''}
  {''.join(change_rows)}
  <h3>Findings addressed ({len(addressed)})</h3>
  {f'<ul>{addressed_html}</ul>' if addressed_html else '<p>None. This proposal does not claim any finding has been resolved.</p>'}
  <h3>Remaining findings ({len(remaining)})</h3>
  {f'<ul>{remaining_html}</ul>' if remaining_html else '<p>None reported by the proposal validation assessment.</p>'}
  <h3>Manual-review items ({len(manual_items)})</h3>
  {f'<ul>{manual_html}</ul>' if manual_html else '<p>None reported.</p>'}
  {''.join(policy_sections)}
</section>'''


def _overall_summary(category_match_count: int, severity_counts: Counter[str]) -> str:
    if not category_match_count:
        return "No catalogued risks were detected. No catalogued risk matches were identified (0 risk categories). This is not a safety verdict; review the policy and the analysis limitations."
    high_priority = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    if high_priority:
        noun = "category match" if category_match_count == 1 else "category matches"
        return f"Detected {category_match_count} {noun}, including {high_priority} Critical or High match(es) that should be reviewed first."
    noun = "category match" if category_match_count == 1 else "category matches"
    return f"Detected {category_match_count} {noun}. Review the category explanations and corrective actions below against the intended workload."


def _render_executive_summary(
    *,
    title: str,
    scan_type: str,
    assessed_on: str,
    category_count: int,
    unique_action_count: int,
    category_match_count: int,
    severity_counts: Counter[str],
    category_rows: Sequence[dict[str, object]],
    overall_summary: str,
    subtitle: str = "",
    policies_analyzed: int | None = None,
    policies_succeeded: int | None = None,
    policies_failed: int | None = None,
    affected_principal_count: int | None = None,
) -> str:
    chart_order = ("critical", "high", "medium", "low")
    severity_chart = _render_severity_donut(severity_counts, chart_order)
    category_chart = _render_category_distribution(category_rows)
    table_rows = "".join(
        f'<tr><th scope="row">{escape(str(row["category"]))}</th>'
        f'<td><span class="badge {escape(str(row["severity"]).casefold())}">{escape(str(row["severity"]).title())}</span></td>'
        f'<td class="number">{int(row["count"])}</td><td>{escape(str(row["description"]))}</td></tr>'
        for row in category_rows
    ) or '<tr><td colspan="4" class="muted">No catalogued risk categories detected.</td></tr>'
    critical = severity_counts.get("critical", 0)
    policy_stats = "".join(
        f'<div class="stat"><strong>{value}</strong><span>{escape(label)}</span></div>'
        for value, label in (
            (policies_analyzed, "Policy records"),
            (policies_succeeded, "Successfully analyzed"),
            (policies_failed, "Failed analyses"),
            (affected_principal_count, "Affected principals"),
        ) if value is not None
    )
    return f'''<section class="executive page-one" aria-labelledby="executive-heading">
  <p class="eyebrow">AWS IAM Security Assessor · Executive summary</p>
  <h1 id="executive-heading">{escape(title)}</h1>
  <p class="subtitle">{escape(scan_type)} scan · Report generated: {escape(assessed_on)}{f" · {subtitle}" if subtitle else ""}</p>
  <p class="overall">{escape(overall_summary)}</p>
  <div class="stat-grid">
    {policy_stats}
    <div class="stat"><strong>{category_count}</strong><span>Risk categories</span></div>
    <div class="stat"><strong>{unique_action_count}</strong><span>Unique IAM actions</span></div>
    <div class="stat"><strong>{category_match_count}</strong><span>Category matches</span></div>
    <div class="stat severity-stat"><strong>{severity_counts.get("high", 0)}</strong><span>High</span></div>
    <div class="stat severity-stat"><strong>{severity_counts.get("medium", 0)}</strong><span>Medium</span></div>
    <div class="stat severity-stat"><strong>{severity_counts.get("low", 0)}</strong><span>Low</span></div>
    {f'<div class="stat severity-stat"><strong>{critical}</strong><span>Critical</span></div>' if critical else ""}
  </div>
  <div class="exec-grid">
    <section class="panel" aria-labelledby="distribution-heading">
      <h2 id="distribution-heading">Severity distribution</h2>
      {severity_chart}
      <p class="small muted">Values are category matches. One IAM action can match more than one category.</p>
    </section>
    <section class="panel category-summary" aria-labelledby="category-summary-heading">
      <h2 id="category-summary-heading">Risk categories</h2>
      <div class="table-scroll"><table><thead><tr><th scope="col">Category</th><th scope="col">Severity</th><th scope="col">Matches</th><th scope="col">Risk summary</th></tr></thead><tbody>{table_rows}</tbody></table></div>
    </section>
  </div>
  <section class="panel category-chart-panel" aria-labelledby="category-chart-heading">
    <h2 id="category-chart-heading">Risk category distribution</h2>{category_chart}
  </section>
  <p class="method-callout"><strong>How to read counts:</strong> category matches count an action once in every applicable category. Unique IAM actions count distinct action names. AWS access-level metadata is descriptive and is not itself a security-risk category.</p>
</section>'''


def _render_severity_donut(counts: Counter[str], severities: Sequence[str]) -> str:
    """Render a self-contained SVG donut plus an exact count/percentage legend."""
    total = sum(counts.get(severity, 0) for severity in severities)
    radius = 38
    circumference = 2 * 3.141592653589793 * radius
    offset = 0.0
    segments = []
    for severity in severities:
        count = counts.get(severity, 0)
        if count <= 0 or total <= 0:
            continue
        length = circumference * count / total
        segments.append(
            f'<circle class="donut-segment {severity}" cx="50" cy="50" r="{radius}" '
            f'stroke-dasharray="{length:.3f} {circumference - length:.3f}" '
            f'stroke-dashoffset="{-offset:.3f}" transform="rotate(-90 50 50)" />'
        )
        offset += length
    svg = (
        f'<svg class="severity-donut" viewBox="0 0 100 100" role="img" '
        f'aria-label="Severity distribution: {escape(", ".join(f"{severity.title()} {counts.get(severity, 0)}" for severity in severities))}">'
        f'<circle class="donut-track" cx="50" cy="50" r="{radius}" />'
        f'{"".join(segments)}<text x="50" y="47" text-anchor="middle" class="donut-total">{total}</text>'
        '<text x="50" y="59" text-anchor="middle" class="donut-caption">matches</text></svg>'
    )
    legend = []
    for severity in severities:
        count = counts.get(severity, 0)
        percentage = count / total * 100 if total else 0
        legend.append(
            f'<li><span class="legend-swatch {severity}" aria-hidden="true"></span>'
            f'<span>{escape(severity.title())}</span><strong>{count}</strong>'
            f'<span class="legend-percent">{percentage:.1f}%</span></li>'
        )
    empty_note = '<p class="empty chart-empty">No category matches were recorded.</p>' if not total else ""
    return f'<div class="donut-layout">{svg}<ul class="donut-legend">{"".join(legend)}</ul></div>{empty_note}'


def _render_category_distribution(category_rows: Sequence[Mapping[str, object]]) -> str:
    if not category_rows:
        return '<p class="empty chart-empty">No risk-category data is available for this assessment.</p>'
    ordered_rows = sorted(
        category_rows,
        key=lambda row: (-int(row.get("count", 0)), str(row.get("category", "")).casefold()),
    )
    maximum = max(int(row.get("count", 0)) for row in ordered_rows)
    rows = []
    for row in ordered_rows:
        count = max(0, int(row.get("count", 0)))
        width = count / maximum * 100 if maximum else 0
        category = str(row.get("category", "Unknown"))
        rows.append(
            f'<li class="category-bar-row" aria-label="{escape(category)}: {count} category matches">'
            f'<span class="category-bar-label">{escape(category)}</span>'
            f'<span class="category-bar-track"><span class="category-bar" style="width:{width:.2f}%"></span></span>'
            f'<strong>{count}</strong></li>'
        )
    return '<ul class="category-bars">' + "".join(rows) + "</ul>"


def _render_bulk_policy_comparison(records: Sequence[object]) -> str:
    analyzed = [
        record for record in records
        if isinstance(record, Mapping) and record.get("status") == "analysed"
    ]
    if not analyzed:
        return (
            '<section class="report-section policy-comparison" aria-labelledby="policy-chart-heading">'
            '<h2 id="policy-chart-heading">Policy-wise comparison</h2>'
            '<p class="empty">No successfully analyzed policy data is available for comparison.</p></section>'
        )

    severities = ("critical", "high", "medium", "low")
    rows = []
    for record in analyzed:
        filename = str(record.get("filename", "unnamed policy"))
        assessment = record.get("assessment")
        findings = assessment.get("findings", []) if isinstance(assessment, Mapping) else []
        counts: Counter[str] = Counter()
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, Mapping):
                    continue
                severity = str(finding.get("severity", "")).casefold()
                items = finding.get("items", [])
                count = len(items) if isinstance(items, list) else 0
                if severity in severities:
                    counts[severity] += count
        total = sum(counts.values())
        segments = []
        for severity in severities:
            count = counts.get(severity, 0)
            width = count / total * 100 if total else 0
            if count:
                segments.append(
                    f'<span class="policy-segment {severity}" style="width:{width:.2f}%" '
                    f'title="{escape(severity.title())}: {count}" aria-hidden="true"></span>'
                )
        legend = ", ".join(f"{severity.title()} {counts.get(severity, 0)}" for severity in severities)
        count_labels = " · ".join(
            f"{severity.title()}: {counts.get(severity, 0)}" for severity in severities
        )
        rows.append(
            f'<li class="policy-bar-row" aria-label="{escape(filename)}: {escape(legend)}; {total} category matches">'
            f'<span class="policy-bar-label" title="{escape(filename)}">{escape(filename)}</span>'
            f'<span class="policy-bar-data"><span class="policy-bar-track">{"".join(segments)}</span>'
            f'<span class="policy-counts">{escape(count_labels)}</span></span>'
            f'<strong>{total}</strong></li>'
        )
    legend_items = "".join(
        f'<li><span class="legend-swatch {severity}" aria-hidden="true"></span>{severity.title()}</li>'
        for severity in severities
    )
    return (
        '<section class="report-section policy-comparison" aria-labelledby="policy-chart-heading">'
        '<h2 id="policy-chart-heading">Policy-wise severity comparison</h2>'
        '<p class="muted">Each bar represents category matches for one successfully analyzed policy. One action may contribute to more than one match.</p>'
        f'<ul class="policy-chart-legend">{legend_items}</ul><ul class="policy-bars">{"".join(rows)}</ul></section>'
    )


def _render_methodology() -> str:
    return '''<section class="report-section methodology" aria-labelledby="methodology-heading">
  <h2 id="methodology-heading">Assessment methodology and limitations</h2>
  <ul>
    <li>Findings are matches against documented rule and action catalogs, not a definitive AWS effective-permission decision.</li>
    <li>AWS access levels (such as Read, Write, and Permissions management) describe service metadata. Security-impact categories describe assessed consequences and are classified separately.</li>
    <li>Category overlap is intentional when an action has distinct security impacts. Category-match totals are not unique-action totals or unique-vulnerability counts.</li>
    <li>Conditions are retained and may mark results conditional; their AWS semantics are not evaluated. Resource-scoped Allow/Deny overlap that cannot be resolved confidently is marked indeterminate.</li>
    <li>Unsupported policy constructs are identified in finding status or analysis notes. Permissions boundaries, organization controls, and all authorization context are not evaluated as a complete effective-permission model.</li>
  </ul>
  <p><strong>This application is not a complete AWS IAM effective-permissions evaluator.</strong> An empty result is not proof that a policy is safe.</p>
</section>'''


def _render_account_statuses(policies: Sequence[PolicyAssessment]) -> str:
    rows = []
    for policy in policies:
        statuses = _analysis_statuses(policy.assessment)
        rows.append(
            f"<li><strong>{escape(policy.name)}:</strong> "
            + ", ".join(f"<code>{escape(status)}</code>" for status in statuses)
            + "</li>"
        )
    if not rows:
        return ""
    return (
        '<section class="report-section" aria-labelledby="status-heading">'
        f'<h2 id="status-heading">Analysis status by policy</h2><ul class="notes">{"".join(rows)}</ul></section>'
    )


def _render_analysis_notes(notes: Sequence[str] | Sequence[tuple[str, str]]) -> str:
    if not notes:
        return ""
    entries = []
    seen = set()
    for note in notes:
        if isinstance(note, tuple):
            owner, text = note
            key = text
            if key in seen:
                continue
            seen.add(key)
            display_text = f"Action context: {_action_context_text(text)}" if _is_action_context_note(text) else text
            entries.append(f"<li><strong>{escape(owner)}:</strong> {escape(display_text)}</li>")
        else:
            if note in seen:
                continue
            seen.add(note)
            display_text = f"Action context: {_action_context_text(note)}" if _is_action_context_note(note) else note
            entries.append(f"<li>{escape(display_text)}</li>")
    if not entries:
        return ""
    return (
        '<section class="report-section" aria-labelledby="notes-heading">'
        f'<h2 id="notes-heading">Analysis notes</h2><ul class="notes">{"".join(entries)}</ul></section>'
    )


def _report_styles() -> str:
    return """
    :root { color-scheme: light; font-family: Inter, "Segoe UI", Arial, sans-serif; color: #182230; background: #f3f6fa; font-size: 15px; }
    * { box-sizing: border-box; } body { margin: 0; line-height: 1.5; } main { max-width: 1180px; margin: auto; padding: 28px 24px 64px; }
    h1 { margin: 2px 0 4px; font-size: clamp(1.8rem, 4vw, 2.6rem); line-height: 1.15; overflow-wrap: anywhere; }
    h2 { margin: 0 0 14px; font-size: 1.35rem; } h3 { margin: 0 0 8px; font-size: 1.12rem; } h4 { margin: 14px 0 6px; }
    p { margin: 7px 0; } .eyebrow { color: #52657b; font-size: .82rem; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
    .subtitle, .muted, .metadata { color: #536477; } .subtitle { margin: 4px 0 16px; } .small { font-size: .86rem; }
    .executive { background: #fff; border: 1px solid #d8e1eb; border-top: 5px solid #17365d; border-radius: 10px; padding: 24px; box-shadow: 0 6px 20px #1822300b; }
    .overall { background: #edf3f9; border-left: 4px solid #3171a8; padding: 12px 14px; border-radius: 4px; font-weight: 600; }
    .stat-grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(115px,1fr)); gap: 9px; margin: 14px 0; }
    .stat { min-height: 72px; display: flex; flex-direction: column; justify-content: center; background: #f6f8fb; border: 1px solid #e2e8f0; border-radius: 7px; padding: 10px 12px; }
    .stat strong { font-size: 1.45rem; line-height: 1.2; } .stat span { color: #536477; font-size: .82rem; } .severity-stat { border-top: 3px solid #9aaabd; }
    .severity-stat:nth-child(4) { border-top-color: #b42318; } .severity-stat:nth-child(5) { border-top-color: #c18401; } .severity-stat:nth-child(6) { border-top-color: #3973a8; }
    .exec-grid { display: grid; grid-template-columns: minmax(220px,.7fr) minmax(0,1.8fr); gap: 12px; align-items: start; }
    .panel, .report-section, .finding { background: #fff; border: 1px solid #d8e1eb; border-radius: 8px; padding: 18px; margin: 16px 0; }
    .panel h2 { font-size: 1.05rem; margin-bottom: 9px; }
    .donut-layout { display: flex; align-items: center; justify-content: center; gap: 12px; flex-wrap: wrap; }
    .severity-donut { width: min(180px, 45%); min-width: 120px; overflow: visible; }
    .donut-track { fill: none; stroke: #e8edf2; stroke-width: 13; }
    .donut-segment { fill: none; stroke-width: 13; stroke-linecap: butt; }
    .donut-segment.critical, .legend-swatch.critical { stroke: #7f1d1d; background: #7f1d1d; }
    .donut-segment.high, .legend-swatch.high { stroke: #b42318; background: #b42318; }
    .donut-segment.medium, .legend-swatch.medium { stroke: #c18401; background: #c18401; }
    .donut-segment.low, .legend-swatch.low { stroke: #3973a8; background: #3973a8; }
    .donut-total { fill: #182230; font-size: 17px; font-weight: 700; }
    .donut-caption { fill: #536477; font-size: 7px; }
    .donut-legend, .policy-chart-legend { list-style: none; margin: 0; padding: 0; }
    .donut-legend li { display: grid; grid-template-columns: 12px minmax(58px,1fr) 28px 42px; gap: 6px; align-items: center; margin: 5px 0; font-size: .82rem; }
    .legend-swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }
    .donut-legend strong, .legend-percent { font-variant-numeric: tabular-nums; text-align: right; }
    .legend-percent { color: #536477; }
    .category-bars, .policy-bars { list-style: none; margin: 0; padding: 0; }
    .category-bar-row { display: grid; grid-template-columns: minmax(140px, 1fr) minmax(80px, 2fr) 34px; align-items: center; gap: 10px; margin: 8px 0; }
    .category-bar-label, .policy-bar-label { overflow-wrap: anywhere; font-size: .86rem; }
    .category-bar-track, .policy-bar-track { display: flex; width: 100%; min-height: 13px; overflow: hidden; background: #edf1f5; border-radius: 5px; }
    .policy-bar-data { min-width: 0; }
    .policy-counts { display: block; margin-top: 3px; color: #536477; font-size: .72rem; line-height: 1.25; overflow-wrap: anywhere; }
    .category-bar { display: block; min-width: 0; height: 13px; background: #315f86; border-radius: 5px; }
    .category-bar-row strong, .policy-bar-row strong { text-align: right; font-variant-numeric: tabular-nums; }
    .policy-comparison { break-before: page; page-break-before: always; }
    .policy-chart-legend { display: flex; flex-wrap: wrap; gap: 12px; margin: 8px 0 14px; }
    .policy-chart-legend li { display: flex; gap: 6px; align-items: center; font-size: .82rem; }
    .policy-bar-row { display: grid; grid-template-columns: minmax(130px, 230px) minmax(100px, 1fr) 44px; gap: 10px; align-items: center; margin: 9px 0; }
    .policy-bar-label { white-space: normal; }
    .policy-segment { display: block; min-width: 0; height: 14px; }
    .policy-segment.critical { background: #7f1d1d; } .policy-segment.high { background: #b42318; }
    .policy-segment.medium { background: #c18401; } .policy-segment.low { background: #3973a8; }
    .severity-heading { margin: 18px 0 8px; padding: 8px 10px; border-left: 4px solid #91a0af; background: #f6f8fa; }
    .severity-heading.critical, .severity-heading.high { border-color: #b42318; }
    .severity-heading.medium { border-color: #c18401; } .severity-heading.low { border-color: #3973a8; }
    .category-detail { margin: 12px 0; padding-left: 12px; border-left: 2px solid #dce3eb; }
    .technical-list { margin: 10px 0; border: 1px solid #d9e1e8; border-radius: 5px; }
    .technical-list > summary { cursor: pointer; padding: 8px 10px; font-weight: 600; }
    .technical-list > ul { padding: 0 28px 8px; }
    .remediation-status { border-left: 4px solid #64748b; }
    .table-scroll { overflow-x: auto; } table { width: 100%; border-collapse: collapse; font-size: .88rem; } th, td { text-align: left; vertical-align: top; padding: 8px 9px; border-bottom: 1px solid #e3e8ee; }
    thead th { color: #40536a; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; background: #f6f8fa; } .number { text-align: right; font-variant-numeric: tabular-nums; }
    .badge { display: inline-block; white-space: nowrap; border-radius: 999px; padding: 2px 8px; font-size: .76rem; font-weight: 700; }
    .badge.critical { background: #7f1d1d; color: #fff; } .badge.high { background: #fee4e2; color: #8a1c13; } .badge.medium { background: #fff2cc; color: #714800; } .badge.low { background: #e2eef9; color: #234d76; }
    .method-callout { color: #40536a; font-size: .84rem; border-top: 1px solid #e2e8f0; margin-top: 14px; padding-top: 10px; }
    details.finding { padding: 0; margin: 10px 0; border-left: 4px solid #91a0af; } details.finding.high { border-left-color: #b42318; } details.finding.medium { border-left-color: #c18401; } details.finding.low { border-left-color: #3973a8; } details.finding.critical { border-left-color: #7f1d1d; }
    details.finding > summary { cursor: pointer; list-style-position: inside; padding: 13px 15px; font-weight: 700; } .finding-body { padding: 0 16px 16px; }
    .finding-body p { margin: 8px 0; } code { overflow-wrap: anywhere; background: #f1f4f7; border-radius: 3px; padding: 2px 4px; }
    .items, .notes, .methodology ul { margin: 6px 0; padding-left: 22px; } .items li, .notes li { margin: 4px 0; }
    .statement-excerpt { margin: 10px 0; border: 1px solid #d9e1e8; border-radius: 5px; } .statement-excerpt > summary { cursor: pointer; padding: 8px 10px; font-weight: 600; } .statement-excerpt pre { margin: 0; padding: 12px; overflow: auto; background: #f7f9fb; white-space: pre-wrap; overflow-wrap: anywhere; }
    .action-meta { color: #536477; margin-left: 6px; font-size: .84rem; } .policy-context { margin: 8px 0; color: #44566b; font-size: .88rem; }
    .empty { background: #f6f8fa; border-radius: 6px; padding: 14px; color: #536477; } footer { color: #536477; font-size: .83rem; padding: 14px 2px; }
    @media (max-width: 720px) { main { padding: 16px 12px 40px; } .exec-grid { grid-template-columns: 1fr; } .executive, .panel, .report-section { padding: 15px; } .category-bar-row { grid-template-columns: minmax(110px,1fr) minmax(55px,1.4fr) 30px; gap: 6px; } .policy-bar-row { grid-template-columns: minmax(90px,1fr) minmax(75px,1.2fr) 34px; gap: 6px; } }
    @media print {
      @page { margin: 14mm; @bottom-right { content: "Page " counter(page); color: #536477; font-size: 8pt; } } :root { background: #fff; font-size: 10pt; } main { max-width: none; padding: 0; }
      .executive { box-shadow: none; } .page-one { break-after: page; page-break-after: always; }
      .report-section, .finding, tr { break-inside: avoid; page-break-inside: avoid; }
      details.finding:not([open]) > .finding-body, details.statement-excerpt:not([open]) > pre, details.technical-list:not([open]) > ul, details.proposal-policy:not([open]) > pre { display: block !important; } details.finding > summary, details.statement-excerpt > summary, details.technical-list > summary, details.proposal-policy > summary { list-style: none; }
      .panel, .report-section, .finding, .executive { border-color: #aeb8c4; box-shadow: none; }
      a { color: inherit; text-decoration: none; }
    }
    """


def _render_shared_policy_evidence(evidence: Sequence[tuple[str, object]]) -> str:
    """Render each matched source statement once, scoped to its source policy."""
    entries = []
    seen = set()
    for scope, excerpt in evidence:
        if not isinstance(excerpt, Mapping) or not isinstance(excerpt.get("statement"), Mapping):
            continue
        statement_number = str(excerpt.get("statement_number", "unknown"))
        serialized = json.dumps(excerpt["statement"], sort_keys=True, ensure_ascii=False)
        key = (scope, statement_number, serialized)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            '<details class="statement-excerpt"><summary>'
            f'{escape(scope)} · Policy statement {escape(statement_number)}</summary>'
            f'<pre>{escape(json.dumps(excerpt["statement"], indent=2, ensure_ascii=False))}</pre></details>'
        )
    if not entries:
        return ""
    return (
        '<section class="report-section shared-evidence" aria-labelledby="shared-evidence-heading">'
        '<h2 id="shared-evidence-heading">Shared policy evidence</h2>'
        '<p class="muted">A statement may support findings in several risk categories; its full text is shown here once.</p>'
        + "".join(entries)
        + "</section>"
    )


def _render_finding(
    finding: RiskFinding,
    analysis_notes: Sequence[str] = (),
    *,
    context: str = "",
    statements: Sequence[object] = (),
) -> str:
    access_levels = dict(finding.item_access_levels)
    items = "".join(
        f"<li><code>{escape(item)}</code>"
        + (
            f' <span class="action-meta">AWS access level: {escape(", ".join(access_levels[item]))}</span>'
            if item in access_levels and access_levels[item]
            else ""
        )
        + "</li>"
        for item in finding.items
    )
    context_html = f'<p class="policy-context">{escape(context)}</p>' if context else ""
    matched_notes = [
        _action_context_text(note) for note in analysis_notes
        if _action_context_matches_finding(note, finding)
    ]
    note_html = "".join(f"<li>{escape(note)}</li>" for note in matched_notes)
    action_notes = (
        f'<details class="technical-list"><summary>Related technical notes ({len(matched_notes)})</summary>'
        f'<ul class="notes">{note_html}</ul></details>' if note_html else ""
    )
    statement_numbers = sorted({
        str(statement.get("statement_number"))
        for statement in statements
        if isinstance(statement, Mapping) and statement.get("statement_number") is not None
    }, key=lambda value: int(value) if value.isdigit() else value)
    statement_html = (
        '<p class="statement-reference"><strong>Evidence:</strong> '
        + ", ".join(f"Policy statement {escape(number)} is shown once in Shared policy evidence." for number in statement_numbers)
        + "</p>"
        if statement_numbers else ""
    )
    title = _finding_title(finding.category)
    return f'''<details class="finding {escape(finding.severity.casefold())}">
  <summary>{escape(title)} · {escape(finding.severity.title())} · {len(finding.items)} {"match" if len(finding.items) == 1 else "matches"}{f" · {escape(context)}" if context else ""}</summary>
  <div class="finding-body">
    <p><strong>Why this is risky:</strong> {escape(_finding_explanation(finding))}</p>
    <p><strong>Potential impact:</strong> {escape(finding.potential_impact)}</p>
    {context_html}
    <details class="technical-list"><summary>Detected {escape(finding.item_type)} ({len(finding.items)})</summary><ul class="items">{items}</ul></details>
    <p><strong>Recommended corrective action:</strong> {escape(finding.recommendation)}</p>
    <p class="remediation-guidance"><strong>Review status:</strong> This rule match is assessment guidance. Confirm workload requirements before changing permissions; any generated proposal remains local and is not applied automatically.</p>
    {statement_html}
    {action_notes}
  </div>
</details>'''


def _render_account_findings(pairs: Sequence[tuple[PolicyAssessment, RiskFinding]]) -> str:
    if not pairs:
        return '<p class="empty">No included managed, inline, or trust policies produced catalogued findings.</p>'
    by_category: dict[str, list[tuple[PolicyAssessment, RiskFinding]]] = {}
    for pair in pairs:
        by_category.setdefault(pair[1].category, []).append(pair)
    sections: list[str] = []
    rendered_contexts: set[str] = set()
    ordered_categories = sorted(
        by_category.items(),
        key=lambda entry: (
            min(SEVERITY_ORDER.get(finding.severity.casefold(), len(SEVERITY_ORDER)) for _, finding in entry[1]),
            entry[0].casefold(),
        ),
    )
    for category, category_pairs in ordered_categories:
        finding = category_pairs[0][1]
        match_count = sum(len(item.items) for _, item in category_pairs)
        sections.append(
            f'<section class="category-detail"><h3>{escape(category)} '
            f'<span class="badge {escape(finding.severity.casefold())}">{escape(finding.severity.title())}</span> '
            f'<span class="muted">{match_count} {"category match" if match_count == 1 else "category matches"}</span></h3>'
            + "".join(_render_account_finding(policy, item, rendered_contexts)
                      for policy, item in category_pairs)
            + "</section>"
        )
    return "\n".join(sections)


def _render_account_finding(
    policy: PolicyAssessment,
    finding: RiskFinding,
    rendered_contexts: set[str],
) -> str:
    notes = []
    for note in policy.assessment.analysis_notes:
        if _action_context_matches_finding(note, finding) and note not in rendered_contexts:
            rendered_contexts.add(note)
            notes.append(note)
    return _render_finding(
        finding,
        notes,
        context=_account_policy_context(policy),
        statements=_finding_statement_excerpts(policy.assessment, finding, policy.policy_document),
    )


def _finding_title(category: str) -> str:
    """Create a readable title while keeping the stable category identifier intact."""
    known = {
        "DataExfiltration": "Sensitive data access",
        "CredentialsExposure": "Credential exposure",
        "PrivilegeEscalation": "Privilege escalation",
        "ResourceExposure": "Resource access exposure",
        "NetworkExposure": "Network exposure",
        "DataModification": "Data modification",
        "InfrastructureModification": "Infrastructure modification",
        "TaggingModification": "Tagging and ABAC modification",
        "ServiceWildcard": "Broad service permissions",
        "AssumableByComputeService": "Role assumable by a compute service",
        "AssumableByCrossAccountPrincipal": "Cross-account role trust",
        "AssumableByAnyPrincipal": "Broad role trust",
        "AssumableByAnyPrincipalWithConditions": "Conditioned broad role trust",
    }
    return known.get(category, category or "Security finding")


def _finding_explanation(finding: RiskFinding) -> str:
    definition = RISK_DEFINITIONS.get(finding.category)
    return finding.explanation or (definition.explanation if definition else "") or finding.trigger


def _finding_statement_excerpts(assessment, finding, policy_document):
    """Return only original statements linked by detector provenance indexes."""
    if not isinstance(policy_document, Mapping):
        return []
    raw_statements = policy_document.get("Statement")
    if isinstance(raw_statements, Mapping):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list):
        return []
    indexes_by_category = assessment.finding_statement_indexes or {}
    category = "PrivilegeEscalation" if finding.item_type == "escalation paths" else finding.category
    if finding.item_type == "services":
        category = "ServiceWildcard"
    item_indexes = indexes_by_category.get(category, {})
    indexes = sorted({
        index for item in finding.items
        for index in item_indexes.get(item, ())
        if isinstance(index, int) and 0 <= index < len(raw_statements)
    })
    return [
        {"statement_number": index + 1, "statement": raw_statements[index]}
        for index in indexes if isinstance(raw_statements[index], Mapping)
    ]


def _finding_resources(assessment, finding, policy_document):
    """Collect resources only from statements proven to contain a finding match."""
    resources = []
    for excerpt in _finding_statement_excerpts(assessment, finding, policy_document):
        statement = excerpt["statement"]
        value = statement.get("Resource")
        values = value if isinstance(value, list) else [value]
        resources.extend(item for item in values if isinstance(item, str))
    return list(dict.fromkeys(resources))


def _finding_from_risk(assessment, serialized):
    """Resolve a JSON finding back to its existing typed risk finding."""
    return next(
        (finding for finding in assessment.findings
         if finding.category == serialized.get("category") and list(finding.items) == serialized.get("items")),
        RiskFinding(
            category=str(serialized.get("category", "Unknown")),
            severity=str(serialized.get("severity", "low")),
            items=tuple(str(item) for item in serialized.get("items", [])),
            trigger=str(serialized.get("trigger", "")),
            potential_impact=str(serialized.get("potential_impact", "")),
            recommendation=str(serialized.get("recommendation", "")),
            item_type=str(serialized.get("item_type", "actions")),
        ),
    )


def _is_action_context_note(note: str) -> bool:
    return note.startswith("[ACTION_CONTEXT:") and "] " in note


def _action_context_parts(note: str) -> tuple[str, str] | None:
    if not _is_action_context_note(note):
        return None
    label, _, body = note.partition("] ")
    category = label.removeprefix("[ACTION_CONTEXT:")
    action = body.split(maxsplit=1)[0].casefold() if body else ""
    return (category, action) if category and action else None


def _action_context_text(note: str) -> str:
    return note.partition("] ")[2] if _is_action_context_note(note) else note


def _action_context_matches_finding(note: str, finding: RiskFinding) -> bool:
    parts = _action_context_parts(note)
    if parts is None or finding.item_type != "actions":
        return False
    category, action = parts
    return category == finding.category and action in {item.casefold() for item in finding.items}


def _action_context_matches_findings(note: str, findings: Sequence[RiskFinding]) -> bool:
    return any(_action_context_matches_finding(note, finding) for finding in findings)


def _render_account_inventory(policies: Sequence[PolicyAssessment]) -> str:
    if not policies:
        return '<p class="empty">No policies were present in the supplied snapshot.</p>'
    rows = []
    for policy in policies:
        attachments = ", ".join(
            f"{principal.principal_type} {principal.name}" for principal in policy.attached_to
        ) or "No principal attachment recorded"
        if policy.inherited_by:
            inherited = ", ".join(principal.name for principal in policy.inherited_by)
            attachments += f"; inherited by group users: {inherited}"
        categories = ", ".join(finding.category for finding in policy.assessment.findings)
        finding_status = categories or "No catalogued findings"
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{escape(policy.name)}</th>"
            f"<td>{escape(policy.source.title())}</td>"
            f"<td>{escape(attachments)}</td>"
            f"<td>{escape(finding_status)}</td>"
            "</tr>"
        )
    return (
        '<div class="table-scroll"><table><thead><tr>'
        '<th scope="col">Policy</th><th scope="col">Type</th>'
        '<th scope="col">Attached principals</th><th scope="col">Assessment result</th>'
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _account_policy_context(policy: PolicyAssessment) -> str:
    attachments = ", ".join(
        f"{principal.principal_type} {principal.name}" for principal in policy.attached_to
    ) or "no principal attachment recorded"
    inherited = ", ".join(principal.name for principal in policy.inherited_by)
    context = f"{policy.source.title()} policy: {policy.name} · Attached to: {attachments}"
    if inherited:
        context += f" · Users inheriting this group policy: {inherited}"
    if policy.arn:
        context += f" · ARN: {policy.arn}"
    return context
