# Exclusion behavior

`src/exclusions.py` supports these optional list fields: `policies`, `roles`, `users`, `groups`, `include-actions`, `exclude-actions`, and `known-accounts`. Unknown fields and non-list/non-string values are rejected. Empty patterns and blank known-account values are ignored.

With no configuration supplied, `Exclusions()` uses the built-in policy, role, and sensitive-read action patterns. These include AWS service-role patterns, common administrator policy names, and read actions used for include-action overrides. Passing an explicit configuration, including `{}`, replaces those defaults; it does not merge with them. `create-exclusions` writes a template containing the defaults so the behavior is visible and editable.

Names match case-insensitively. Exclusion patterns support exact names, a trailing `*` prefix match, or a leading `*` suffix match. A pattern with wildcards at both ends is not treated as a general glob. Principal checks accept User, Group, and Role (case-insensitive type names). Include-actions entries override a matching action exclusion; action lists are deduplicated while preserving their input order.

`load_exclusions` reads JSON or flat YAML mappings whose values are lists of scalar strings. It supports comments, quoted strings, and empty list fields. It is a deliberately small reader, not a general YAML implementation: nested maps, anchors, flow-style lists, and advanced scalar types are unsupported. Invalid or unsupported syntax raises `ExclusionsValidationError` rather than silently accepting a partial configuration.

`filter_detection` filters action categories, removes escalation paths that require excluded actions, filters service wildcards, and preserves notices identifying `NotAction` statements that were expanded using Policy Sentry metadata. Principal and policy exclusions are applied by account scanning; policy-level scanning applies the exclusion for its supplied policy name. Inline policy exclusions can use either the policy name or the SHA-256 ID of its JSON document serialized with Python's default `json.dumps` settings.

The YAML reader supports only the documented subset. The exclusion filter is deterministic and preserves action ordering.
