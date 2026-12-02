# IAM role trust-policy analysis

`src/trust_policy.py` inspects `Allow` statements containing the exact `sts:AssumeRole` action, then normalizes `Principal` as a string, string list, or mapping of principal types to strings/string lists. It reports:

- `AssumableByComputeService` (low): service principals with prefixes `ec2`, `eks`, `ecs-tasks`, or `lambda`;
- `AssumableByCrossAccountPrincipal` (medium): 12-digit account IDs or IAM ARNs for accounts other than the role's account, excluding configured `known-accounts`;
- `AssumableByAnyPrincipal` (critical): `*` or `arn:aws:iam::*:root` without a non-empty condition;
- `AssumableByAnyPrincipalWithConditions` (medium): those wildcard principals when a condition is present.

The role account ID is read from its IAM ARN. If it cannot be determined, account IDs not in `known-accounts` are treated as external. Compute and cross-account results may both be reported for one statement. Conditions do not suppress compute or cross-account findings.

The four compute service prefixes are `ec2`, `eks`, `ecs-tasks`, and `lambda`. Tests cover Allow/effect checks, exact AssumeRole action matching, supported principal forms, same-account filtering, known-account exclusions, and the distinction between conditional and unconditional wildcard principals.

This is rule-based classification, not complete AWS trust-policy evaluation. It does not determine whether condition values are safe, whether an external principal's identity policy permits assumption, or whether other statements negate the trust. `NotPrincipal` and other less common IAM semantics are not fully evaluated. Trust findings appear as separate `source: "trust"` entries in account JSON reports.
