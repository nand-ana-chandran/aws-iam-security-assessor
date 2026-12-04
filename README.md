# AWS IAM Security Assessor

A local Python tool and React interface for reviewing AWS IAM policies for potentially excessive or risky permissions. It produces risk-prioritized JSON and HTML findings and can analyze a saved IAM authorization-details snapshot.

## Why it is useful

Broad actions, wildcard resources, sensitive reads, privilege-escalation paths, and exposed resources can make IAM policies difficult to review. This assessor applies documented rule catalogs to help prioritize manual review before policy changes are deployed.

## How it works

```text
IAM policy JSON or saved authorization-details JSON
                  │
              parser.py
                  │
              detector.py ── action metadata
                  │
              exclusions.py
                  │
                risk.py
                  │
          report.py → JSON / HTML
             ↑             ↑
          cli.py         web.py ← React UI
```

The parser validates supported input structure; the detector matches permissions against versioned catalogs; exclusions filter policy, principal, and action findings; risk classification adds impact, severity, and remediation; and the report layer renders JSON and standalone HTML. See [architecture](docs/architecture.md) and [detection rules](docs/detection-rules.md).

## Features

- Scan one IAM policy or an uploaded/local account authorization-details snapshot.
- Assess a bounded batch of IAM policy JSON files independently, retaining valid findings and per-file validation failures together.
- Detect broad resource exposure, sensitive data reads, data and infrastructure modifications, tagging/ABAC changes, network exposure, credentials exposure, privilege escalation, and service wildcards.
- Display AWS access-level metadata separately from security-impact categories.
- Apply YAML exclusions for policies, principals, and actions.
- Generate schema-compatible JSON and standalone HTML reports with severity donut charts, risk-category bars, bulk per-policy severity charts, concise executive summaries, category-grouped findings and print-friendly methodology/limitations.
- Filter bulk findings by severity, source filename, available IAM principals, or service/action; download consolidated JSON and HTML reports.
- Generate proposal-only least-privilege reviews from single-policy findings or a selected account-snapshot finding, compare and structurally validate the associated policy, and download it only after explicit user acknowledgement.
- Save completed single, bulk, and account assessments to local SQLite history; reopen results without rescanning, compare two assessments, and remove individual or all history records.
- Run offline with local files. AWS collection commands are separate, optional CLI operations and are never run by the web interface.

## Synthetic-data scope and security

All checked-in files in `examples/` are synthetic fixtures. Names, policies, and account identifiers are fictional and are provided for testing and demonstrations only. The web interface analyzes the policy or authorization-details snapshot supplied by the user and does not connect to AWS. Tests use synthetic data and fake AWS clients. The CLI includes separate AWS collection commands; those make network calls only when explicitly invoked by the user. Treat downloaded account snapshots and generated reports as sensitive.

Assessment history is saved only when the user selects **Save current assessment**. It stays in the local user profile and is never sent to an external service. The database keeps at most 100 saved results; it does not retain source policy files or exact statement excerpts. The sanitizer removes fields with common credential-related names and redacts several recognizable credential patterns, but it is not a secret scanner and cannot guarantee that arbitrary secret text is removed. Findings, action/resource names, policy labels, and principal details may still be sensitive; use the history delete or clear controls when finished. See [local scan history and schema](docs/scan-history.md).

This tool is a heuristic assessment aid, not a complete AWS IAM policy evaluator. It does not compute effective permissions across every AWS policy type and context. Conditions are not semantically evaluated; some resource/effect overlaps and unsupported constructs are marked conditional, indeterminate, or unsupported. A clean scan is not proof that a policy is safe. See [detection rules and limitations](docs/detection-rules.md).

## Architecture

The repository keeps the implementation in a small set of focused modules under `src/`: `parser.py`, `detector.py`, `action_metadata.py`, `exclusions.py`, `risk.py`, `assessment.py`, `bulk_assessment.py`, `account_scan.py`, `remediation.py`, `report.py`, `aws_integration.py`, and `cli.py`/`web.py`. Tests are in `tests/`; synthetic inputs are in `examples/`; focused technical notes are in `docs/`.

## Technologies

- Python 3.10+
- Policy Sentry 0.15.2 action metadata
- FastAPI and Uvicorn for the optional local API
- React and Vite for the optional browser interface
- Boto3 is optional and used only by explicit AWS collection commands

## Installation

From the repository root, create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
```

For WSL2/Linux, activate with `source .venv/bin/activate`. To install the optional local web app, run `python -m pip install -e ".[web]"`, then `cd web` and `npm ci`. AWS collection additionally requires Boto3 (`python -m pip install boto3`).

## Run scans

Scan a synthetic policy and create reports in a local output directory:

```powershell
New-Item -ItemType Directory -Force reports
python -m src.cli scan-policy --input-file examples/wildcard-policy.json --output-json reports/findings.json --output-html reports/report.html
```

Scan the synthetic account snapshot offline:

```powershell
python -m src.cli scan-account --input-file examples/authorization-details.json --output-json reports/account-findings.json
```

Run the local browser app after installing the optional web dependencies:

```powershell
python -m src.web
```

Open `http://127.0.0.1:8000/`. The UI supports single-policy, bulk-policy, and account snapshot modes, optional YAML exclusions, severity filtering, JSON/HTML report downloads, and opt-in local assessment history. Bulk assessment supports up to 20 files, 1 MiB per file, and 10 MiB total. For result details and API format, see [bulk assessment](docs/bulk-assessment.md). For Vite development mode and detailed commands, see [the web application guide](docs/web-application.md). For all CLI options, run `python -m src.cli --help` or read [CLI documentation](docs/cli.md).

After a Single Policy Scan, open **Policy Remediation** and generate a proposal. Review the original and proposed JSON, validation, remaining findings, and each suggested review item. The current rule set deliberately marks wildcard permissions, sensitive permissions, and privilege-escalation findings for manual review because findings do not establish workload requirements. The proposal therefore remains unchanged unless a future evidence-supported rule can safely narrow it. Check the acknowledgement box to enable the JSON download. This does not deploy or apply policy changes. See [remediation proposal behavior and limitations](docs/remediation.md).

## Screenshots

Screenshots are not currently checked into this repository. To capture current UI screenshots locally, start the built web app as described above and capture (1) the policy scan input/results view and (2) the account snapshot summary/findings view. Add reviewed, synthetic-data-only captures under `docs/images/` before publication; do not include real account identifiers, policy names, or authorization data.

## Example input and output

The smallest example is [`examples/safe-policy.json`](examples/safe-policy.json). Broader synthetic examples and the authorization-details snapshot are in [`examples/`](examples/). JSON output includes grouped findings, category-match and unique-action counts, severity summaries, analysis statuses, and limitations. HTML reports begin with a concise executive summary and charts, then show category counts and category-grouped findings with expandable action-level evidence, AWS access-level metadata, and corrective actions beside each finding. Single Policy, Bulk and Account-Level reports retain their assessment context. The dashboard likewise groups related actions under each category and derives counts from the returned findings. The browser UI can download both report formats. See [reporting](docs/reporting.md).

## Testing

Run the Python suite with `python -m unittest discover -s tests -v`. Run static checks with `ruff check .` and `python -m compileall -q src tests`. To build the frontend, run `npm ci` and `npm run build` from `web/`.

## Limitations

- The action metadata is a pinned snapshot and can lag AWS service updates.
- The supported parser grammar and rule catalogs do not model every IAM feature or every service-specific semantic.
- Remediation is currently a conservative, proposal-only review workflow, not an automatic policy-minimization engine. Single-policy and account-level findings can be reviewed against their associated policy; no permissions are removed merely because they are flagged. Proposal validation is structural and heuristic, not an AWS policy simulator or a proof of safety. The application never applies or deploys a proposal to AWS.
- Conditions, policy interactions, resource policies, permissions boundaries, and organization-level controls are not fully evaluated as one effective-permission result.
- Account scans analyze the provided snapshot; stale or incomplete snapshots may omit current account state.
- The local web server has no authentication or multi-user deployment protections. History is stored in a local SQLite database only. Keep the server bound to loopback and do not expose it to an untrusted network.
- AWS download and multi-account commands can access AWS when explicitly invoked. The web interface and offline tests do not.
