# Offline account authorization-details scanning

`scan_authorization_details(data, exclusions, include_conditional=False, include_resource_constrained=False)` scans a decoded IAM `GetAccountAuthorizationDetails` response or previously downloaded JSON. It selects each managed policy's default version, analyzes all included managed policies (including unattached policies), inline policy documents, and role trust policies; filters excluded principals/policies/actions/known accounts; and links managed findings to attached users, groups, and roles. Inline policies have a stable SHA-256 document ID, and exclusions may match that ID or the policy name. For group policies, account reports also list users whose `GroupList` includes that group, labeled as inherited membership context. This is not an effective-permission calculation. Conditional findings are always retained and marked unevaluated; `include_conditional` remains as a compatibility argument. The resource-constrained option evaluates only actions present in the local catalog, even when an IAM statement scopes them to particular resources.

The `scan-account` CLI uses this function without creating an AWS client. `examples/authorization-details.json` is synthetic and can be used for an offline example:

```bash
python -m src.cli scan-account --input-file examples/authorization-details.json --output-json account-findings.json
```

The account JSON groups individual policy results and attachment references. It includes policy-to-principal relationships and group-derived user context, with trust-policy findings reported separately.

Current limits: general resource-based policies and their internet reachability are not part of the IAM authorization-details input; permission boundaries are not evaluated; policy statements are not combined into an effective permission set; group membership is shown as contextual inheritance, not merged into user findings. AWS service-linked roles under `/aws-service-role*` are excluded by default. A separate resource-policy utility exists; see [resource-policy.md](resource-policy.md). Trust analysis recognizes the four documented categories and compute-service prefixes described in [trust-policy.md](trust-policy.md); it does not fully evaluate AWS trust policy semantics. Managed policies without a default document and malformed policy documents fail with a policy-specific error. No real AWS account or network service is required for this scanner.
