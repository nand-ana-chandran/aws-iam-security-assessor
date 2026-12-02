# Risk classification

The independent risk layer keeps severity separate from detection. `src/detector.py` finds supported action/path matches; `src/risk.py` groups those matches, assigns a category severity, explains the trigger, and summarizes potential impact.

## Policy finding priorities

| Category | Severity | Why it is flagged | Potential impact |
| --- | --- | --- | --- |
| PrivilegeEscalation | High | A known required action combination is present. | A principal may gain permissions or run code under a more privileged role. |
| ResourceExposure | High | A catalogued action can alter resource policies, ACLs, public-access controls, or ownership/access-control settings. A policy deletion may remove either an Allow or a Deny. | A permission change may expose resources, remove restrictive safeguards, revoke intended access, or change ownership/ACL assumptions; the direction can depend on the existing policy or configuration. |
| CredentialsExposure | High | A catalogued API action may return credentials, tokens, or access material. | Exposed credentials may enable access as that identity or to connected services. |
| DataExfiltration | Medium | A catalogued sensitive read matches the detector's resource-scope rules; conditions are not evaluated. | Data or secrets may be read outside the intended scope. |
| ServiceWildcard | Medium | An Allow statement uses `service:*` or global `*`. | The principal can use a broader set of current and future service actions. |
| InfrastructureModification | Low | A catalogued service configuration or lifecycle action is unrestricted under the detector's current rules. This includes selected Access Grants removals that revoke access or remove configuration. | Cloud resources, access registrations, or dependent workflows may be changed or disrupted beyond the intended scope. |
| DataModification | Medium | A reviewed data-plane action can mutate application data. | Objects, records, or messages may be replaced or deleted. |
| TaggingModification | Low | A reviewed action can alter tags used for governance or ABAC. | Changed tags may affect inventory or tag-based access decisions. |
| NetworkExposure | High | A reviewed action can alter inbound or outbound network rules. | Services may become reachable from unintended peers. |
| AssumableByAnyPrincipal | Critical | A role trust policy grants `sts:AssumeRole` to `*` or `arn:aws:iam::*:root` without a condition. | Any AWS principal may be able to assume the role. |
| AssumableByCrossAccountPrincipal | Medium | A role trust policy allows an external account principal, excluding configured known accounts. | A principal from another account may assume the role if the trust and caller policies permit it. |
| AssumableByAnyPrincipalWithConditions | Medium | A wildcard trust principal is limited by a condition that still requires review. | Weak or misconfigured conditions may leave a broad role-assumption path. |
| AssumableByComputeService | Low | The trust policy allows one of the recognized compute service prefixes: EC2, EKS, ECS tasks, or Lambda. | A compromised workload may expose the role's permissions. |

The category severities are defined in `src/risk.py`. Findings sort critical, high, medium, then low; ties follow the explicit definition order. Reports count category matches separately from distinct IAM action names because independent categories may overlap.

AWS access levels are shown separately from the impact categories. For example, S3 object writes have AWS access level `Write` and impact category `DataModification`; EC2 security-group ingress has AWS access level `Write` and impact category `NetworkExposure`. `s3:BypassGovernanceRetention` and `s3:ObjectOwnerOverrideToBucketOwner` retain their Policy Sentry `Permissions management` metadata while being classified by their data-retention and object-ownership effects.

For the reviewed S3 resource-policy, ACL, ownership-control, and Access Grants actions, the AWS Service Authorization Reference lists `Permissions management` and `Write`; the metadata adapter supplements the pinned Policy Sentry result with those two labels. This metadata does not decide the risk category. Access Grants deletion actions are classified as `InfrastructureModification` because their documented effects remove grants, locations, instance configuration, or cross-account permissions. Bucket and access-point policy deletion remains `ResourceExposure` because deleting an unknown policy can remove either access-granting Allow statements or restrictive Deny statements. ACL and ownership-control actions remain `ResourceExposure` because their effect depends on the configured ACL or ownership mode. Detailed action notes and official references are in [detection-rules.md](detection-rules.md).

As an independent enhancement, each category now includes a least-privilege remediation recommendation in HTML and JSON output. Recommendations identify practical direction such as narrowing resource ARNs, replacing action wildcards, or constraining trusted principals. They are generic guidance, not generated policy patches; review the workload and AWS condition support before applying them.

## Scope and limits

Policy-level categories come from individual policy documents; the four assumable-role categories are generated only from role trust policies during account scans. The separate public resource-policy CLI reports exposed actions, but they are not mapped into these risk groups or account reports.

Severity does not express certainty or full coverage. The action metadata is pinned to Policy Sentry 0.15.2 and the action catalogs are finite; read [detection-rules.md](detection-rules.md) for unsupported semantics and analysis limits. In particular, an empty report is not a safe-policy conclusion.
