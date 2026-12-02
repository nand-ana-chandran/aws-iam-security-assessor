"""Generate a self-contained HTML summary for one policy assessment."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path

from src.account_scan import PolicyAssessment
from src.risk import RiskAssessment, RiskFinding, SEVERITY_ORDER


def render_html(assessment: RiskAssessment, policy_name: str = "IAM policy") -> str:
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
    )
    recommendations = _render_priority_recommendations(category_rows)
    sections = "\n".join(
        _render_finding(finding, assessment.analysis_notes) for finding in findings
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
    <section class="report-section" aria-labelledby="priority-heading">
      <h2 id="priority-heading">Priority recommendations</h2>{recommendations}
    </section>
    <section class="report-section" aria-labelledby="findings-heading">
      <h2 id="findings-heading">Detailed findings</h2>{sections}
    </section>
    {_render_methodology()}
    {_render_statuses(_analysis_statuses(assessment))}
    {notes_section}
    <footer>Findings are rule-based assessment guidance. Review the policy and the stated coverage limits before making security decisions.</footer>
  </main>
</body>
</html>
"""


def write_html_report(assessment: RiskAssessment, output_path: str | Path, policy_name: str = "IAM policy") -> Path:
    """Write the standalone HTML report as UTF-8 and return its path."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(render_html(assessment, policy_name))
    return path


def render_account_html(
    policy_assessments: Sequence[PolicyAssessment],
    source_name: str = "authorization details",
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
        subtitle=(f"Source: {escape(source_name)} · {len(policies)} policy document(s) · "
                  f"{finding_policy_count} with findings"),
    )
    recommendations = _render_priority_recommendations(category_rows)
    details = _render_account_findings(pairs)
    inventory = _render_account_inventory(policies)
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
    <section class="report-section" aria-labelledby="priority-heading">
      <h2 id="priority-heading">Priority recommendations</h2>{recommendations}
    </section>
    <section class="report-section" aria-labelledby="findings-heading">
      <h2 id="findings-heading">Detailed findings by category and policy</h2>{details}
    </section>
    <section class="report-section" aria-labelledby="inventory-heading">
      <h2 id="inventory-heading">Scanned policy inventory</h2>{inventory}
    </section>
    {_render_methodology()}
    {statuses_section}
    {notes_section}
    <footer>Findings are rule-based assessment guidance. Review the supplied snapshot and the stated coverage limits before making security decisions.</footer>
  </main>
</body>
</html>
"""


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


def to_json_data(assessment: RiskAssessment, policy_name: str = "IAM policy") -> dict[str, object]:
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
                "category": finding.category,
                "severity": finding.severity,
                "trigger": finding.trigger,
                "potential_impact": finding.potential_impact,
                "recommendation": finding.recommendation,
                "item_type": finding.item_type,
                "items": list(finding.items),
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


def render_json(assessment: RiskAssessment, policy_name: str = "IAM policy") -> str:
    """Serialize a report to UTF-8-ready, deterministic JSON text."""
    return json.dumps(to_json_data(assessment, policy_name), indent=2, ensure_ascii=False) + "\n"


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


def write_json_report(assessment: RiskAssessment, output_path: str | Path, policy_name: str = "IAM policy") -> Path:
    """Write the JSON report as UTF-8 and return its path."""
    path = Path(output_path)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(render_json(assessment, policy_name))
    return path


def to_account_json_data(policy_assessments, source_name: str = "authorization details") -> dict[str, object]:
    """Serialize account-scanned policy assessments into one aggregate JSON report."""
    severity_counts: Counter[str] = Counter()
    finding_category_count = 0
    indicator_count = 0
    unique_actions: set[str] = set()
    serialized_policies = []
    for policy in policy_assessments:
        assessment_data = to_json_data(policy.assessment, policy.name)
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
        serialized_policies.append(
            {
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
                    "findings": assessment_data["findings"],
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
    """Return a stable UTC date label for when this report is generated."""
    return datetime.now(timezone.utc).date().isoformat()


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
            "recommendations": tuple(dict.fromkeys(finding.recommendation for finding in matches)),
        })
    rows.sort(key=lambda row: (SEVERITY_ORDER.get(str(row["severity"]).casefold(), len(SEVERITY_ORDER)), str(row["category"])))
    return rows


def _overall_summary(category_match_count: int, severity_counts: Counter[str]) -> str:
    if not category_match_count:
        return "No catalogued risks were detected. No catalogued risk matches were identified (0 risk categories). This is not a safety verdict; review the policy and the analysis limitations."
    high_priority = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    if high_priority:
        noun = "category match" if category_match_count == 1 else "category matches"
        return f"Detected {category_match_count} {noun}, including {high_priority} Critical or High match(es) that should be reviewed first."
    noun = "category match" if category_match_count == 1 else "category matches"
    return f"Detected {category_match_count} {noun}. Review the recommendations below and confirm they fit the intended access."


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
) -> str:
    chart_order = ("critical", "high", "medium", "low")
    chart_total = sum(severity_counts.values())
    chart_rows = []
    for severity in chart_order:
        count = severity_counts.get(severity, 0)
        width = (count / chart_total * 100) if chart_total else 0
        chart_rows.append(
            f'<div class="chart-row"><span class="chart-label">{escape(severity.title())}</span>'
            f'<div class="chart-track" role="img" aria-label="{escape(severity.title())}: {count} category matches">'
            f'<span class="chart-bar {severity}" style="width:{width:.2f}%"></span></div>'
            f'<strong>{count}</strong></div>'
        )
    table_rows = "".join(
        f'<tr><th scope="row">{escape(str(row["category"]))}</th>'
        f'<td><span class="badge {escape(str(row["severity"]).casefold())}">{escape(str(row["severity"]).title())}</span></td>'
        f'<td class="number">{int(row["count"])}</td><td>{escape(str(row["description"]))}</td></tr>'
        for row in category_rows
    ) or '<tr><td colspan="4" class="muted">No catalogued risk categories detected.</td></tr>'
    critical = severity_counts.get("critical", 0)
    return f'''<section class="executive page-one" aria-labelledby="executive-heading">
  <p class="eyebrow">AWS IAM Security Assessor · Executive summary</p>
  <h1 id="executive-heading">{escape(title)}</h1>
  <p class="subtitle">{escape(scan_type)} scan · Assessment date: {escape(assessed_on)}{f" · {subtitle}" if subtitle else ""}</p>
  <p class="overall">{escape(overall_summary)}</p>
  <div class="stat-grid">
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
      <div class="severity-chart">{"".join(chart_rows)}</div>
      <p class="small muted">Bars show category matches; one action may match more than one category.</p>
    </section>
    <section class="panel category-summary" aria-labelledby="category-summary-heading">
      <h2 id="category-summary-heading">Risk categories</h2>
      <div class="table-scroll"><table><thead><tr><th scope="col">Category</th><th scope="col">Severity</th><th scope="col">Matches</th><th scope="col">Risk summary</th></tr></thead><tbody>{table_rows}</tbody></table></div>
    </section>
  </div>
  <p class="method-callout"><strong>How to read counts:</strong> category matches count an action once in every applicable category. Unique IAM actions count distinct action names. AWS access-level metadata is descriptive and is not itself a security-risk category.</p>
</section>'''


def _render_priority_recommendations(category_rows: Sequence[dict[str, object]]) -> str:
    recommendations = []
    seen = set()
    for row in category_rows:
        category = str(row["category"])
        severity = str(row["severity"])
        for recommendation in row["recommendations"]:
            key = (category, recommendation)
            if key in seen:
                continue
            seen.add(key)
            recommendations.append(
                f'<li><span class="badge {escape(severity.casefold())}">{escape(severity.title())}</span> '
                f'<strong>{escape(category)}:</strong> {escape(str(recommendation))}</li>'
            )
    if not recommendations:
        return '<p class="empty">No finding-specific remediation priorities were generated.</p>'
    return '<ol class="recommendations">' + "".join(recommendations) + "</ol>"


def _render_methodology() -> str:
    return '''<section class="report-section methodology" aria-labelledby="methodology-heading">
  <h2 id="methodology-heading">Assessment methodology and limitations</h2>
  <ul>
    <li>Findings are matches against documented rule and action catalogs, not a definitive AWS effective-permission decision.</li>
    <li>AWS access levels (such as Read, Write, and Permissions management) describe service metadata. Security-impact categories describe assessed consequences and are classified separately.</li>
    <li>Category overlap is intentional when an action has distinct security impacts. Category-match totals are therefore not unique-action totals.</li>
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
    .panel h2 { font-size: 1.05rem; margin-bottom: 9px; } .chart-row { display: grid; grid-template-columns: 76px 1fr 30px; align-items: center; gap: 8px; margin: 9px 0; }
    .chart-label { font-size: .88rem; } .chart-track { height: 12px; background: #edf1f5; border-radius: 8px; overflow: hidden; }
    .chart-bar { display: block; height: 100%; min-width: 0; border-radius: inherit; } .chart-bar.critical { background: #7f1d1d; } .chart-bar.high { background: #b42318; } .chart-bar.medium { background: #c18401; } .chart-bar.low { background: #3973a8; }
    .table-scroll { overflow-x: auto; } table { width: 100%; border-collapse: collapse; font-size: .88rem; } th, td { text-align: left; vertical-align: top; padding: 8px 9px; border-bottom: 1px solid #e3e8ee; }
    thead th { color: #40536a; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; background: #f6f8fa; } .number { text-align: right; font-variant-numeric: tabular-nums; }
    .badge { display: inline-block; white-space: nowrap; border-radius: 999px; padding: 2px 8px; font-size: .76rem; font-weight: 700; }
    .badge.critical { background: #7f1d1d; color: #fff; } .badge.high { background: #fee4e2; color: #8a1c13; } .badge.medium { background: #fff2cc; color: #714800; } .badge.low { background: #e2eef9; color: #234d76; }
    .method-callout { color: #40536a; font-size: .84rem; border-top: 1px solid #e2e8f0; margin-top: 14px; padding-top: 10px; }
    .recommendations { padding-left: 24px; margin: 0; } .recommendations li { padding: 8px 4px; border-bottom: 1px solid #edf0f4; } .recommendations li:last-child { border-bottom: 0; }
    details.finding { padding: 0; margin: 10px 0; border-left: 4px solid #91a0af; } details.finding.high { border-left-color: #b42318; } details.finding.medium { border-left-color: #c18401; } details.finding.low { border-left-color: #3973a8; } details.finding.critical { border-left-color: #7f1d1d; }
    details.finding > summary { cursor: pointer; list-style-position: inside; padding: 13px 15px; font-weight: 700; } .finding-body { padding: 0 16px 16px; }
    .finding-body p { margin: 8px 0; } code { overflow-wrap: anywhere; background: #f1f4f7; border-radius: 3px; padding: 2px 4px; }
    .items, .notes, .methodology ul { margin: 6px 0; padding-left: 22px; } .items li, .notes li { margin: 4px 0; }
    .action-meta { color: #536477; margin-left: 6px; font-size: .84rem; } .policy-context { margin: 8px 0; color: #44566b; font-size: .88rem; }
    .empty { background: #f6f8fa; border-radius: 6px; padding: 14px; color: #536477; } footer { color: #536477; font-size: .83rem; padding: 14px 2px; }
    @media (max-width: 720px) { main { padding: 16px 12px 40px; } .exec-grid { grid-template-columns: 1fr; } .executive, .panel, .report-section { padding: 15px; } }
    @media print {
      @page { margin: 14mm; } :root { background: #fff; font-size: 10pt; } main { max-width: none; padding: 0; }
      .executive { box-shadow: none; } .page-one { break-after: page; page-break-after: always; }
      .report-section, .finding, tr { break-inside: avoid; page-break-inside: avoid; }
      details.finding:not([open]) > .finding-body { display: block !important; } details.finding > summary { list-style: none; }
      .panel, .report-section, .finding, .executive { border-color: #aeb8c4; box-shadow: none; }
      a { color: inherit; text-decoration: none; }
    }
    """


def _render_finding(
    finding: RiskFinding,
    analysis_notes: Sequence[str] = (),
    *,
    context: str = "",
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
    action_notes = f'<p><strong>Action-context notes:</strong></p><ul class="notes">{note_html}</ul>' if note_html else ""
    return f'''<details class="finding {escape(finding.severity.casefold())}">
  <summary>{escape(finding.category)} · {escape(finding.severity.title())} · {len(finding.items)} {"match" if len(finding.items) == 1 else "matches"}{f" · {escape(context)}" if context else ""}</summary>
  <div class="finding-body">
    <p><strong>Risk description:</strong> {escape(finding.potential_impact)}</p>
    <p><strong>Why this matched:</strong> {escape(finding.trigger)}</p>
    {context_html}
    <p><strong>Affected {escape(finding.item_type)}:</strong></p><ul class="items">{items}</ul>
    <p><strong>Recommended action:</strong> {escape(finding.recommendation)}</p>
    {action_notes}
  </div>
</details>'''


def _render_account_findings(pairs: Sequence[tuple[PolicyAssessment, RiskFinding]]) -> str:
    if not pairs:
        return '<p class="empty">No included managed, inline, or trust policies produced catalogued findings.</p>'
    by_category: dict[str, list[tuple[PolicyAssessment, RiskFinding]]] = {}
    for pair in pairs:
        by_category.setdefault(pair[1].category, []).append(pair)
    sections = []
    rendered_contexts: set[str] = set()
    for category, category_pairs in by_category.items():
        finding = category_pairs[0][1]
        match_count = sum(len(item.items) for _, item in category_pairs)
        sections.append(
            f'<section class="category-detail"><h3>{escape(category)} '
            f'<span class="badge {escape(finding.severity.casefold())}">{escape(finding.severity.title())}</span> '
            f'<span class="muted">{match_count} {"match" if match_count == 1 else "matches"}</span></h3>'
            f'<p>{escape(finding.potential_impact)}</p>'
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
        finding, notes, context=_account_policy_context(policy)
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
