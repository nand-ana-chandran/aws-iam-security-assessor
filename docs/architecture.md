# Architecture

The assessor is a local Python application with an optional React interface. Its analysis flow is:

1. `parser.py` loads and validates IAM policy JSON while retaining actions, resources, effects, conditions, and negated fields.
2. `action_metadata.py` uses the pinned Policy Sentry action database for action expansion and AWS access-level/resource metadata.
3. `detector.py` applies the project’s sensitive-action catalogs and security-impact rules, preserving scope uncertainty in analysis notes.
4. `exclusions.py` validates and applies policy, principal, and action filters.
5. `risk.py` assigns severity, explanations, and remediation guidance.
6. `report.py` generates JSON and self-contained HTML reports.
7. `cli.py` exposes local policy, account-snapshot, and resource-policy scans. `web.py` provides optional FastAPI endpoints used by the React interface.

The modules have focused responsibilities and share the same assessment flow. Account scanning reads a saved IAM authorization-details snapshot and associates policy findings with users, groups, and roles. AWS collection is a separate, explicit CLI operation. Offline policy and snapshot scans do not connect to AWS.

## Analysis boundaries

The assessor does not calculate complete effective permissions. It preserves conditions but does not evaluate their AWS semantics; unresolved Allow/Deny scope interactions are marked indeterminate. Permission boundaries, organization controls, session policies, and all surrounding authorization context are not combined into a final authorization decision. See [detection rules and limitations](detection-rules.md).

## Testing

Tests use synthetic policies, synthetic authorization-detail snapshots, and fake AWS clients. The suite covers parsing, detection, exclusions, reports, CLI behavior, API handlers, account relationships, and AWS collection request handling without contacting AWS.
