const SEVERITIES = ["critical", "high", "medium", "low"];

/** Normalize the existing single, account, and bulk API schemas for dashboard display. */
export function createDashboardModel(mode, result, remediation = null, remediationApproved = false, remediationTarget = null) {
  if (!result) return null;

  const groups = [];
  const principals = new Set();
  let policiesScanned = 0;
  let failedPolicies = 0;
  let principalDataAvailable = false;

  if (mode === "single") {
    policiesScanned = 1;
    addFindings(groups, result.findings, {
      policy: result.policy?.name || "IAM policy",
      detailScope: "single",
      principals: [],
      remediation,
      remediationApproved,
    });
  } else if (mode === "account") {
    policiesScanned = Number(result.summary?.policy_count) || 0;
    principalDataAvailable = true;
    for (const [index, policy] of (result.policies || []).entries()) {
      const policyPrincipals = [
        ...(policy.attached_to || []),
        ...(policy.inherited_by || []),
      ].map(principalLabel).filter(Boolean);
      policyPrincipals.forEach((principal) => principals.add(principal));
      addFindings(groups, policy.assessment?.findings, {
        policy: policy.name || "Unnamed policy",
        detailScope: `account-${index}`,
        principals: policyPrincipals,
        mode,
        policyKey: policy.assessment_key,
        remediationTarget,
        remediation,
        remediationApproved,
      });
    }
  } else if (mode === "bulk") {
    policiesScanned = Number(result.summary?.policies_analysed) || 0;
    failedPolicies = Number(result.summary?.policies_failed) || 0;
    principalDataAvailable = true;
    for (const policy of result.policies || []) {
      if (policy.status !== "analysed") continue;
      const policyPrincipals = (policy.principals || []).filter((value) => typeof value === "string");
      policyPrincipals.forEach((principal) => principals.add(principal));
      addFindings(groups, policy.assessment?.findings, {
        policy: policy.filename || policy.policy_name || "Unnamed policy",
        detailScope: policy.upload_id || policy.filename || "bulk-policy",
        principals: policyPrincipals,
        mode,
      });
    }
  }

  const rows = groups.map((group, index) => ({
    ...group,
    id: `${group.id}-${index}`,
    categoryMatches: group.items.length,
    actions: group.items.map((item) => displayItem(group.itemType, item)),
    principal: group.principal === "—" && group.itemType === "principals"
      ? group.items.join(", ") || "—"
      : group.principal,
  }));

  // Derive every dashboard count from the same findings array used by the
  // JSON/HTML report serializers, rather than trusting a parallel UI tally.
  const severityCounts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  const uniqueActions = new Set();
  let categoryMatches = 0;
  for (const finding of groups) {
    const count = finding.items.length;
    categoryMatches += count;
    const key = String(finding.severity).toLocaleLowerCase();
    if (Object.hasOwn(severityCounts, key)) severityCounts[key] += count;
    if (finding.itemType === "actions") finding.items.forEach((action) => uniqueActions.add(action));
  }
  const categoryCountMap = new Map();
  for (const group of groups) {
    categoryCountMap.set(group.category, (categoryCountMap.get(group.category) || 0) + group.items.length);
  }
  const categoryCounts = [...categoryCountMap.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((left, right) => right.count - left.count || left.label.localeCompare(right.label));
  const totalFindings = categoryMatches;
  const remediationState = mode === "single" || mode === "account" ? {
    generated: remediation ? 1 : 0,
    awaitingReview: remediation && !remediationApproved ? 1 : 0,
    status: remediation ? (remediationApproved ? "Reviewed locally" : "Awaiting review") : "No proposal generated",
  } : null;

  return {
    mode,
    policiesScanned,
    failedPolicies,
    totalFindings,
    uniqueActionCount: uniqueActions.size,
    severityCounts,
    groups,
    rows,
    categoryCounts,
    principals: principalDataAvailable ? principals.size : null,
    remediation: remediationState,
  };
}

/** Filter normalized finding rows without changing the underlying assessment. */
export function filterDashboardRows(rows, filters) {
  const query = (filters.policy || "all").toLocaleLowerCase();
  return rows.filter((row) => (
    (filters.severity === "all" || row.severity.toLocaleLowerCase() === filters.severity.toLocaleLowerCase())
    && (filters.category === "all" || row.category === filters.category)
    && (query === "all" || row.policy.toLocaleLowerCase() === query)
  ));
}

/** Stable fragment targets connect dashboard rows to existing detailed finding cards. */
export function findingDetailId(scope, category) {
  const safePart = (value) => String(value).toLocaleLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
  return `finding-${safePart(scope)}-${safePart(category)}`;
}

function addFindings(groups, findings, context) {
  for (const [index, finding] of (findings || []).entries()) {
    const category = finding.category || "Security finding";
    groups.push({
      id: findingDetailId(context.detailScope, `${category}-${index}`),
      detailId: findingDetailId(context.detailScope, category),
      title: category,
      category,
      severity: finding.severity || "unknown",
      policy: context.policy,
      principal: context.principals.join(", ") || "—",
      itemType: finding.item_type || "actions",
      items: Array.isArray(finding.items) ? finding.items : [],
      trigger: finding.trigger || "No rule explanation was supplied.",
      impact: finding.potential_impact || "No impact description was supplied.",
      recommendation: finding.recommendation || "Review this permission in its workload context.",
      remediationStatus: context.remediation && (
        context.mode !== "account"
        || (context.policyKey === context.remediationTarget?.policy_key
          && category === context.remediationTarget?.finding_category)
      ) ? (context.remediationApproved ? "Reviewed locally" : "Awaiting review") : null,
    });
  }
}

function principalLabel(principal) {
  if (typeof principal === "string") return principal;
  if (!principal || typeof principal !== "object") return "";
  const identity = principal.arn || principal.id || principal.name || "";
  return identity ? `${principal.type || "Principal"}: ${identity}` : "";
}

function displayItem(itemType, item) {
  if (itemType === "actions") return item;
  if (itemType === "services") return `Service: ${item}`;
  if (itemType === "principals") return `Principal: ${item}`;
  return String(item);
}

