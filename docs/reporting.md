# HTML report

`render_html(assessment, policy_name)` returns a standalone HTML document, and `write_html_report(assessment, output_path, policy_name)` writes it as UTF-8. Both single-policy and account HTML use the same executive-first visual system. The opening summary shows report title, UTC assessment date, scan type, overall assessment text, total categories, unique IAM actions, category matches, severity counts, a labeled CSS bar chart, and a compact risk-category table. It is followed by finding-derived priorities, then expandable detailed findings. Print styles reveal collapsed findings and separate the executive summary onto its own page where page size permits.

Detailed findings retain trigger, impact, remediation, affected actions, AWS access-level metadata, account policy/principal context, and relevant action-context notes. Account reports aggregate category and severity counts across the snapshot and include a scanned-policy inventory so policies without findings remain visible. Category matches can exceed unique actions when one action has independent security impacts. Styles are embedded; no network calls, scripts, or external assets are used. Dynamic policy names and finding values are HTML-escaped.

Reports identify findings as heuristic rule/catalog matches, not definitive effective permissions. `CONDITIONAL` notes mean the policy has a condition whose effect was not evaluated; `INDETERMINATE` notes identify unresolved Deny/resource overlap; `NotResource` notes identify unsupported analysis. Reports include an explicit notice that this application is not a complete AWS IAM policy evaluator. Report writers refuse to overwrite existing files.

`render_account_html` and `write_account_html_report` render the same assessment structure for local authorization-details snapshots, including policy attachments and group inheritance context. The report remains a static snapshot summary; it does not calculate effective permission unions or provide interactive triage.

## JSON report schema 1.0

`to_json_data(assessment, policy_name)` produces:

- `schema_version` and tool name/version;
- policy name;
- a summary with risk-category count, `category_match_count`, the backwards-compatible `indicator_count` alias, `unique_action_count`, and severity counts (which count category matches);
- a `findings` array where each category includes its severity, trigger, potential impact, remediation recommendation, item type, matched items, and `action_metadata` with Policy Sentry's AWS access levels;
- a `category_overlap` explanation for why category matches may exceed distinct action count;
- `analysis_notes`, including `NotAction` statements expanded using Policy Sentry metadata;
- `limitations` describing detector and policy-scope boundaries.

`render_json` returns indented JSON text and `write_json_report` writes it as UTF-8. Keys and arrays have deterministic ordering. The account-level schema groups findings by scanned policy and includes principal attachments and assessment summaries. Future breaking changes should increment `schema_version`.

For authorization-details scans, `to_account_json_data` and `write_account_json_report` aggregate policy assessments and preserve their principal attachments. They report account-wide unique IAM action counts and category-match severity counts. The JSON is organized around analyzed policies rather than reproducing the original tool's full user, role, and group relationship graph; see [account-scanning.md](account-scanning.md) for omitted IAM relationships and categories.

`render_account_html` and `write_account_html_report` provide a standalone HTML view for account scans. It summarizes category-match counts by severity, groups findings by category and policy, and lists all scanned managed, inline, or trust policies with their principal attachments and finding status. Dynamic values are escaped. This static report is not a full effective-permission or principal-relationship evaluator.
Standalone resource-policy results are not merged into policy or account reports. `scan-resource-policy` writes its own compact JSON report when requested.
