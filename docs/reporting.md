# HTML report

`render_html(assessment, policy_name)` returns a standalone HTML document, and `write_html_report(assessment, output_path, policy_name)` writes it as UTF-8. Single-policy, bulk and account reports share the same executive-first visual system. The opening summary shows report title, UTC report-generation time, scan type, data-driven overview, policy record counts when available, affected principals when known, categories, unique IAM actions, category matches and severity counts. Severity is drawn as an embedded SVG donut with counts and percentages. A count-sorted category bar chart and compact category table accompany it. Bulk reports add a per-policy stacked severity chart; invalid files remain in the inventory and failure section. Charts are embedded in the document and require no JavaScript, remote fonts, CDN or external image.

Detailed findings are grouped by risk category and retain trigger, impact, corrective action, affected actions, AWS access-level metadata, account policy/principal context, and relevant action-context notes. Action lists, matched policy statements, and technical notes are expandable in a browser and are opened for printing. Recommendations appear with their finding rather than in a separate repeated priority list. Account reports aggregate category and severity counts across the snapshot and include a scanned-policy inventory so policies without findings remain visible. Category matches can exceed unique actions when one action has independent security impacts; they are not unique-vulnerability counts. Styles and SVG visualizations are embedded; no scripts or external assets are used. Dynamic policy names, values, filenames, proposal fields and statements are HTML-escaped.

If the frontend has a current single-policy or selected account-level proposal review, the HTML report endpoint recomputes that review from the submitted scan snapshot and includes structural validation, permission and scope differences, remaining findings, manual-review items, and collapsible original/proposed policy JSON. The proposal section is omitted when no proposal exists. Reports state that proposals are local review artifacts and do not modify, attach, or deploy policies. Validation is structural and heuristic, not proof of effective permissions or functional correctness. Assessment comparison currently has no HTML report format; its history comparison remains in the JSON/API and UI workflow.

Reports identify findings as heuristic rule/catalog matches, not definitive effective permissions. `CONDITIONAL` notes mean the policy has a condition whose effect was not evaluated; `INDETERMINATE` notes identify unresolved Deny/resource overlap; `NotResource` notes identify unsupported analysis. Empty states include explicit zero counts instead of placeholders or fabricated data. Reports include an explicit notice that this application is not a complete AWS IAM policy evaluator. Report writers refuse to overwrite existing files.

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
