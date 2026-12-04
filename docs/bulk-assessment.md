# Multi-policy bulk assessment

The browser's **Bulk Policy Assessment** mode accepts multiple `.json` IAM policy documents in one submission. Every selected file retains its original filename and a unique upload identifier. The backend validates JSON and IAM policy structure independently for each file, then sends valid documents through the existing parser, assessment, exclusions, detector, and risk-classification pipeline.

## Limits and per-file outcomes

- Maximum 20 files per batch.
- Maximum 1 MiB per file and 10 MiB combined file content. The HTTP request body is limited to 22 MiB to account for JSON encoding overhead.
- Empty files, invalid JSON, unsupported policy documents, read errors, wrong extensions, oversized files, and duplicate policy contents appear in the results with a failure code and explanation.
- Duplicate valid documents are structurally validated and reported as duplicate failures referencing the first upload; they are not assessed a second time.
- A batch-level request that exceeds count or total size limits is rejected with HTTP 413 and an explicit error. Files are never silently truncated or dropped.

The upload is JSON text, so invalid files can be reported alongside valid policies rather than aborting the batch. Optional YAML exclusions are applied to every policy using the existing exclusion implementation.

## Results and reports

The consolidated JSON schema reports counts for uploaded, analyzed, and failed policies; total category/action finding matches and severity totals; finding-group count; and one outcome record per upload. Severity counts follow the existing report convention and count category matches, so one IAM action appearing in two risk categories contributes two matches. Each finding group includes its policy filename/name, upload ID, associated one-based statement numbers when resolvable, and IAM principals when present in the document. Unsupported statement-complement cases may have an unresolved statement association; this is labelled rather than guessed.

The HTML attachment reuses the existing standalone report styling, severity chart, category summaries, recommendations, findings, analysis notes, and methodology section. It also includes the file inventory and failure reasons. Both JSON and HTML downloads contain the complete batch result, independent of frontend filters.

Filters include severity, policy filename, principal (when the policy contains one), and text matching against AWS service prefixes or IAM actions. A missing principal is not inferred from a policy name.

## API

- `POST /api/scan/bulk` accepts `{ "policies": [{ "filename": "read.json", "content": "{...}", "size_bytes": 123 }], "exclusions_yaml": "..." }` and returns the consolidated JSON report.
- `POST /api/report/bulk/html` accepts the same body and returns an HTML attachment.

The UI keeps the exact file text and exclusion text used for the successful scan and reuses that snapshot for the HTML download. No AWS connection is made.
