# Policy remediation proposals

The local Policy Remediation section turns findings from a successful single-policy scan or a selected account-snapshot finding into an evidence-linked proposal. Account reviews are tied to the exact managed, inline, or trust policy record in the uploaded snapshot, including its principal relationships. It displays the original and proposed JSON, comparison, validation results, remaining detector findings, and review items. The export endpoint returns a JSON attachment only after the user acknowledges review.

## Conservative behavior

The assessor's rule catalogs identify permissions to review; they do not prove a permission is unnecessary or establish what a workload requires. Therefore the current rules do not automatically replace wildcard actions, invent resource ARNs, or remove sensitive and privilege-escalation permissions. Such cases are labeled **Requires manual review** and the proposed policy remains unchanged. A policy containing complement or otherwise unsupported constructs is labeled **Not remediable automatically** and also remains unchanged. The **Automatically proposed** status is reserved for evidence-supported transformations; no such IAM permission narrowing is currently enabled.

Every proposal is local output only. No remediation API connects to AWS, changes a live policy, or deletes a policy. The Download Remediated Policy button requires explicit acknowledgement and backend structural validation. Do not treat that acknowledgement as authorization to deploy the file.

## Validation limits

Validation checks policy JSON and the parser's supported structure, preserves top-level metadata, conditions, and explicit Deny statements, and rejects Allow changes that cannot be shown to fit within an original action/resource pattern. The assessor reruns its existing detection engine on the proposed policy and reports remaining findings. This is not AWS IAM Access Analyzer, the IAM Policy Simulator, or a complete effective-permissions evaluator. It does not prove runtime behavior, condition semantics, policy interactions, workload necessity, or that a finding has been resolved. Findings are marked addressed only when a future supported rule proves the corresponding detection no longer applies.

## API

- `POST /api/remediation/propose`: accepts the same raw policy or `{ "policy": ..., "exclusions_yaml": "..." }` envelope as `/api/scan`.
- `POST /api/remediation/account/propose`: accepts `authorization_details`, the report's `assessment_key` as `policy_key`, a `finding_category`, and optional `exclusions_yaml`. The endpoint rescans the submitted snapshot and requires the selected finding to belong to the uniquely matched policy record.
- `POST /api/remediation/compare`: accepts `original_policy` and `proposed_policy` objects and returns action/resource differences plus a no-expansion check.
- `POST /api/remediation/validate`: accepts the same comparison body and returns structure/scope validation and detector findings remaining.
- `POST /api/remediation/export`: accepts the comparison body plus `user_approved: true`; returns a JSON attachment only if validation succeeds.

All routes operate on local JSON only. They do not accept AWS credentials or call AWS. Trust policies and other constructs outside the remediation engine's supported subset remain unchanged and are marked not remediable automatically. An account policy key distinguishes inline copies attached to different principals even when their names or documents match.

## Testing

Run the remediation tests with `python -m unittest tests.test_remediation tests.test_web -v`, or run the complete suite with the README's test command. The tests use synthetic documents and invoke no AWS APIs.
