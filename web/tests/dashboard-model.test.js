import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createDashboardModel, filterDashboardRows, findingDetailId } from "../src/dashboard-model.js";

test("single-policy dashboard uses returned counts, findings, and proposal state", () => {
  const result = {
    policy: { name: "app-read-policy" },
    summary: {
      category_match_count: 3,
      indicators_by_severity: { high: 2, low: 1 },
    },
    findings: [
      { category: "DataExfiltration", severity: "medium", item_type: "actions", items: ["s3:GetObject", "s3:GetObjectVersion"], trigger: "matched", potential_impact: "read", recommendation: "scope it" },
      { category: "ServiceWildcard", severity: "high", item_type: "services", items: ["s3"] },
    ],
  };
  const proposal = { status: "requires_manual_review" };
  const model = createDashboardModel("single", result, proposal, false);

  assert.equal(model.policiesScanned, 1);
  assert.equal(model.totalFindings, 3);
  assert.equal(model.uniqueActionCount, 2);
  assert.deepEqual(model.severityCounts, { critical: 0, high: 1, medium: 2, low: 0 });
  assert.equal(model.principals, null);
  assert.equal(model.remediation.generated, 1);
  assert.equal(model.remediation.awaitingReview, 1);
  assert.deepEqual(model.rows.find((row) => row.category === "DataExfiltration").actions, ["s3:GetObject", "s3:GetObjectVersion"]);
  assert.equal(model.rows.length, 2);
  assert.equal(model.rows.find((row) => row.category === "DataExfiltration").categoryMatches, 2);
  assert.equal(model.categoryCounts.find((entry) => entry.label === "DataExfiltration").count, 2);
  assert.equal(model.categoryCounts.find((entry) => entry.label === "ServiceWildcard").count, 1);
  assert.equal(model.rows[0].detailId, findingDetailId("single", "DataExfiltration"));
});

test("bulk dashboard counts only analyzed policies and retains policy principals", () => {
  const result = {
    summary: { policies_uploaded: 2, policies_analysed: 1, policies_failed: 1, category_match_count: 1, findings_by_severity: { high: 1 } },
    policies: [
      { status: "analysed", upload_id: "policy-1", filename: "reader.json", principals: ["arn:aws:iam::111122223333:role/reader"], assessment: { findings: [{ category: "CredentialsExposure", severity: "high", item_type: "actions", items: ["secretsmanager:GetSecretValue"] }] } },
      { status: "failed", upload_id: "policy-2", filename: "broken.json", principals: [], assessment: null },
    ],
  };
  const model = createDashboardModel("bulk", result);

  assert.equal(model.policiesScanned, 1);
  assert.equal(model.failedPolicies, 1);
  assert.equal(model.totalFindings, 1);
  assert.equal(model.principals, 1);
  assert.equal(model.rows[0].policy, "reader.json");
  assert.equal(model.rows[0].principal, "arn:aws:iam::111122223333:role/reader");
  assert.equal(model.remediation, null);
});

test("account dashboard counts unique attached and inherited principals", () => {
  const result = {
    summary: { policy_count: 1, indicator_count: 2, indicators_by_severity: { critical: 1, medium: 1 } },
    policies: [{
      assessment_key: "policy-key",
      name: "shared-reader",
      attached_to: [{ type: "Role", name: "reader", arn: "arn:aws:iam::111122223333:role/reader" }],
      inherited_by: [{ type: "User", name: "alice", id: "AIDAEXAMPLE" }],
      assessment: { findings: [
        { category: "ResourceExposure", severity: "critical", item_type: "principals", items: ["*"] },
        { category: "DataExfiltration", severity: "medium", item_type: "actions", items: ["s3:GetObject"] },
      ] },
    }],
  };
  const proposal = { status: "requires_manual_review" };
  const target = { policy_key: "policy-key", finding_category: "ResourceExposure" };
  const model = createDashboardModel("account", result, proposal, false, target);

  assert.equal(model.policiesScanned, 1);
  assert.equal(model.principals, 2);
  assert.equal(model.rows[0].policy, "shared-reader");
  assert.match(model.rows[0].principal, /Role: arn:aws/);
  assert.equal(model.remediation.generated, 1);
  assert.equal(model.remediation.awaitingReview, 1);
  assert.equal(model.rows.find((row) => row.category === "ResourceExposure").remediationStatus, "Awaiting review");
  assert.equal(model.rows.find((row) => row.category === "DataExfiltration").remediationStatus, null);
});

test("empty assessment has zero counts and filtering respects severity, policy, and category", () => {
  const empty = createDashboardModel("single", {
    policy: { name: "safe-policy" },
    summary: { category_match_count: 0, indicators_by_severity: {} },
    findings: [],
  });
  assert.equal(empty.totalFindings, 0);
  assert.deepEqual(empty.severityCounts, { critical: 0, high: 0, medium: 0, low: 0 });
  assert.deepEqual(empty.rows, []);

  const rows = [
    { severity: "high", policy: "reader", category: "DataExfiltration" },
    { severity: "low", policy: "reader", category: "TaggingModification" },
    { severity: "high", policy: "writer", category: "DataModification" },
  ];
  assert.deepEqual(filterDashboardRows(rows, { severity: "high", policy: "reader", category: "DataExfiltration" }), [rows[0]]);
  assert.deepEqual(filterDashboardRows(rows, { severity: "all", policy: "all", category: "all" }), rows);
});

test("dashboard counts derive from the displayed findings, not stale summary fields", () => {
  const model = createDashboardModel("single", {
    policy: { name: "wildcard-policy" },
    summary: { category_match_count: 24, unique_action_count: 24, indicators_by_severity: { high: 24 } },
    findings: [
      { category: "ResourceExposure", severity: "high", item_type: "actions", items: ["s3:PutBucketPolicy", "s3:PutBucketAcl"] },
      { category: "DataExfiltration", severity: "medium", item_type: "actions", items: ["s3:GetObject"] },
      { category: "DataModification", severity: "low", item_type: "actions", items: ["s3:PutObject"] },
    ],
  });
  assert.equal(model.totalFindings, 4);
  assert.equal(model.uniqueActionCount, 4);
  assert.deepEqual(model.severityCounts, { critical: 0, high: 2, medium: 1, low: 1 });
  assert.equal(model.categoryCounts.find((entry) => entry.label === "ResourceExposure").count, 2);
});

test("dashboard keeps critical count only when present and identifies its count basis", async () => {
  const source = await readFile(new URL("../src/main.jsx", import.meta.url), "utf8");
  assert.match(source, /model\.severityCounts\.critical > 0/);
  assert.match(source, /Category matches are rule matches, not unique vulnerabilities/);
  assert.match(source, /Unique IAM actions/);
  assert.match(source, /Risk category<\/th><th>Severity<\/th>/);
  assert.match(source, /model\.mode !== "single" && <th>Affected policy/);
});

test("responsive dashboard CSS stacks filters and charts and allows table scrolling", async () => {
  const css = await readFile(new URL("../src/style.css", import.meta.url), "utf8");
  assert.match(css, /\.dashboard-table-wrap\s*\{[^}]*overflow:\s*auto/s);
  assert.match(css, /@media\s*\(max-width:\s*620px\).*?\.dashboard-filters, \.dashboard-charts\s*\{\s*grid-template-columns:\s*1fr;/);
  assert.match(css, /\.history-row\s*\{\s*grid-template-columns:\s*22px minmax\(0, 1fr\);/);
});

test("dashboard finding links target the existing detailed finding cards", async () => {
  const source = await readFile(new URL("../src/main.jsx", import.meta.url), "utf8");
  const model = createDashboardModel("single", {
    policy: { name: "linked-policy" },
    summary: { category_match_count: 1, indicators_by_severity: { high: 1 } },
    findings: [{ category: "PrivilegeEscalation", severity: "high", item_type: "escalation paths", items: ["SyntheticPath"] }],
  });
  assert.equal(model.rows[0].detailId, findingDetailId("single", "PrivilegeEscalation"));
  assert.match(source, /href=\{`#\$\{row\.detailId\}`\}/);
  assert.match(source, /<th>Risk category<\/th><th>Severity<\/th>/);
  assert.doesNotMatch(source, /<th>Finding title<\/th><th>Severity<\/th><th>Risk category<\/th>/);
  assert.match(source, /<article id=\{detailId\}/);
  assert.match(source, /\/api\/remediation\/account\/propose/);
  assert.match(source, /onReviewRemediation=\{\(\) => onSelectFinding/);
  assert.match(source, /proposal\.validation\?\.remaining_findings/);
});

test("finding details render explanation, impact, recommendation, policy statements, and review state", async () => {
  const source = await readFile(new URL("../src/main.jsx", import.meta.url), "utf8");
  assert.match(source, /Why this is risky:/);
  assert.match(source, /Potential impact:/);
  assert.match(source, /Recommended corrective action:/);
  assert.match(source, /finding\.affected_statements/);
  assert.match(source, /Resources in matched statements:/);
  assert.match(source, /Remediation status:/);
  assert.match(source, /Exact statement association is unavailable/);
});

test("assessment history is wired to local save, open, compare, delete, and clear endpoints", async () => {
  const source = await readFile(new URL("../src/main.jsx", import.meta.url), "utf8");
  assert.match(source, /Assessment history/);
  assert.match(source, /Save current assessment/);
  assert.match(source, /\/api\/history\/compare/);
  assert.match(source, /Saved result · Read only|SAVED RESULT · READ ONLY/);
  assert.match(source, /\/api\/history/);
  assert.match(source, /new findings|New findings/);
  assert.match(source, /moved or renamed/i);
  assert.match(source, /window\.confirm/);
});

test("HTML report downloads include review identifiers only when proposal results are available", async () => {
  const source = await readFile(new URL("../src/main.jsx", import.meta.url), "utf8");
  assert.match(source, /if \(remediation\) requestBody\.remediation_review = \{ kind: "single" \}/);
  assert.match(source, /if \(accountRemediation && accountRemediationTarget\)/);
  assert.match(source, /policy_key: accountRemediationTarget\.policy_key/);
  assert.match(source, /finding_category: accountRemediationTarget\.finding_category/);
});
