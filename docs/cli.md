# Command-line interface

Run commands from the repository root with Python 3.10 or newer. After `python -m pip install -e .`, you can use the installed `aws-iam-security-assessor` entry point instead of `python -m src.cli`.

```text
python -m src.cli scan-policy --input-file examples/wildcard-policy.json
python -m src.cli expand-policy --input-file examples/wildcard-policy.json
python -m src.cli scan-policy -i policy.json -e exclusions.yml --output-json findings.json --output-html report.html
python -m src.cli scan-account -i authorization-details.json --output-json account-findings.json
python -m src.cli scan-resource-policy -i examples/broad-resource-policy.json --output-json resource-findings.json
python -m src.cli scan-multi-account --config accounts.yml --role-name SecurityAudit --profile source --output-directory reports --write-data-file
python -m src.cli create-exclusions --output-file exclusions.yml
python -m src.cli create-multi-account-config-file --output-file accounts.yml
python -m src.cli download --profile audit --output-dir .
```

`scan-policy` reads a policy file or JSON from standard input, applies optional exclusions, detects supported risks, and can write HTML and/or JSON reports. It prints a concise finding list to standard output. `create-exclusions` refuses to overwrite an existing path.

`expand-policy` prints the input policy with all supported `Action` wildcards expanded by the pinned Policy Sentry action database. It writes the expanded JSON to standard output and makes no AWS request.

`create-multi-account-config-file` creates an example `accounts:` mapping with three placeholder aliases and account IDs. Edit these values before use. It refuses to overwrite an existing file. Creating the template does not make an AWS request.

`scan-policy`, `scan-account`, and `scan-multi-account` accept `--high-priority-only` to keep Privilege Escalation, Resource Exposure, and Data Exfiltration categories, repeatable `--filter-severity CRITICAL|HIGH|MEDIUM|LOW|NONE` options, and `--flag-all-risky-actions` to include catalogued matches for resource-constrained actions. Conditional findings are always retained and annotated because condition semantics are not evaluated. Reports refuse existing output paths and input/output collisions. `download` stores output by default under `~/.aws-iam-security-assessor/` in the current user's home directory and refuses to overwrite existing files; treat those files as sensitive account data. All-risky mode remains limited to the implementation's documented local action catalog.

`scan-resource-policy` checks a local resource-based policy for actions allowed to broad principals or broad recognized conditions. It can write a small versioned JSON report. This is a local file analysis; it does not retrieve resource policies from AWS or evaluate all IAM policy semantics.

`scan-account` reads an already-downloaded IAM authorization-details file, scans its included managed policies (including unattached policies present in the input), inline policies, and role trust policies, and optionally writes versioned JSON and/or standalone HTML account reports. It is offline and does not access AWS.

`scan-multi-account` loads the same alias-to-account-ID mapping, explicitly assumes the named role in each target account, retrieves authorization details, and writes one HTML report per alias. `--write-data-file` also writes per-account JSON. The output directory must exist, and existing report files are never overwritten. The source profile needs `sts:AssumeRole` permission for the target roles; each target role needs `iam:GetAccountAuthorizationDetails`. This command performs live STS and IAM calls when invoked and is not exercised against AWS in tests.

`download` uses a named AWS profile (or the default profile), the read-only IAM authorization-details API, and writes `<profile>.json` (or `default.json`). It requires optional Boto3/botocore and the AWS permission `iam:GetAccountAuthorizationDetails`. No AWS call is made by `--help`, scan-policy, or create-exclusions. The download command is deliberately not exercised against AWS in tests.

Account scanning evaluates role trust policies, but does not retrieve resource policies automatically or calculate permissions boundaries and merged effective permissions. Multi-account scanning supports local HTML/JSON output; S3 report upload and profile enumeration are not implemented.
