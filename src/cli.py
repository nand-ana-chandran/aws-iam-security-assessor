"""Command-line interface for offline scans and explicitly requested AWS downloads."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Sequence

from src.account_scan import AccountScanError, scan_authorization_details
from src.action_metadata import expand_policy_document
from src.assessment import assess_policy
from src.aws_integration import (
    AwsIntegrationError,
    create_assumed_role_iam_client,
    create_iam_client,
    get_authorization_details,
    write_authorization_details,
)
from src.exclusions import Exclusions, ExclusionsValidationError, load_exclusions
from src.multi_account import MultiAccountConfigError, load_multi_account_config
from src.parser import PolicyValidationError, load_policy, parse_policy
from src.report import (
    write_account_html_report,
    write_account_json_report,
    write_html_report,
    write_json_report,
)
from src.resource_policy import ResourcePolicyDocument, ResourcePolicyError
from src.risk import RiskAssessment, RiskFinding


EXCLUSIONS_TEMPLATE = """# Policy names to exclude from evaluation
# Suggestion: Add policies here that are known to be overly permissive by design, after you run the initial report.
policies:
  - "AWSServiceRoleFor*"
  - "*ServiceRolePolicy"
  - "*ServiceLinkedRolePolicy"
  - "AdministratorAccess" # Otherwise, this will take a long time
  - "service-role*"
  - "aws-service-role*"
  - "/service-role*"
  - "/aws-service-role*"
  - "MyRole"
# Don't evaluate these roles, users, or groups as part of the evaluation
roles:
  - "service-role*"
  - "aws-service-role*"
users:
  - ""
groups:
  - ""
# Read-only actions to include in the results, such as s3:GetObject
# By default, it includes Actions that could lead to Data Exfiltration
include-actions:
  - "s3:GetObject"
  - "ssm:GetParameter"
  - "ssm:GetParameters"
  - "ssm:GetParametersByPath"
  - "secretsmanager:GetSecretValue"
  - "rds:CopyDBSnapshot"
  - "rds:CreateDBSnapshot"
# Write actions to include from the results, such as kms:Decrypt
exclude-actions:
  - ""
# Known AWS Account IDs to exclude from assume role analysis.
# Add your organization's account IDs and third-party vendor account IDs here.
known-accounts:
  - ""
"""

MULTI_ACCOUNT_CONFIG_TEMPLATE = """accounts:
  default_account: 123456789012
  prod: 123456789013
  test: 123456789014
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-iam-security-assessor",
        description="Assess local IAM policies and optionally retrieve read-only IAM authorization details.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan-policy",
        aliases=["scan-policy-file"],
        help="Analyze one local IAM policy JSON document (or read JSON from stdin).",
    )
    scan.add_argument("-i", "--input-file", help="IAM policy JSON file; defaults to stdin.")
    scan.add_argument("-e", "--exclusions-file", help="Optional JSON or supported flat-list YAML exclusions file.")
    scan.add_argument("--policy-name", help="Policy name shown in generated reports.")
    scan.add_argument("--include-conditional", action="store_true", help="Compatibility option; conditional findings are always retained and annotated as unevaluated.")
    scan.add_argument(
        "--flag-all-risky-actions",
        action="store_true",
        help="Include catalogued findings for resource-constrained actions; conditions remain unevaluated and annotated.",
    )
    _add_finding_filters(scan)
    scan.add_argument("--output-json", help="Write a JSON report to this file.")
    scan.add_argument("--output-html", help="Write an HTML report to this file.")
    scan.set_defaults(handler=_scan_policy)

    expand = commands.add_parser(
        "expand-policy",
        help="Expand IAM Action wildcards and print the resulting policy JSON.",
    )
    expand.add_argument("-i", "--input-file", required=True, help="IAM policy JSON file.")
    expand.set_defaults(handler=_expand_policy)

    account = commands.add_parser(
        "scan-account",
        aliases=["scan"],
        help="Scan a local IAM authorization-details JSON file without contacting AWS.",
    )
    account.add_argument("-i", "--input-file", required=True, help="Downloaded authorization-details JSON file.")
    account.add_argument("-e", "--exclusions-file", help="Optional JSON or supported flat-list YAML exclusions file.")
    account.add_argument("--include-conditional", action="store_true", help="Compatibility option; conditional findings are always retained and annotated as unevaluated.")
    account.add_argument(
        "--flag-all-risky-actions",
        action="store_true",
        help="Include catalogued findings for resource-constrained actions; conditions remain unevaluated and annotated.",
    )
    _add_finding_filters(account)
    account.add_argument("--output-json", help="Write an account-level JSON report to this file.")
    account.add_argument("--output-html", help="Write an account-level HTML report to this file.")
    account.set_defaults(handler=_scan_account)

    resource_policy = commands.add_parser(
        "scan-resource-policy",
        help="Check a local resource-based policy for broad-principal access.",
    )
    resource_policy.add_argument("-i", "--input-file", required=True, help="Resource-based policy JSON file.")
    resource_policy.add_argument("--output-json", help="Write structured findings to this file.")
    resource_policy.set_defaults(handler=_scan_resource_policy)

    exclusions = commands.add_parser(
        "create-exclusions",
        aliases=["create-exclusions-file"],
        help="Create a starter exclusions file without overwriting existing files.",
    )
    exclusions.add_argument("-o", "--output-file", default="exclusions.yml", help="Output file path.")
    exclusions.set_defaults(handler=_create_exclusions)

    account_config = commands.add_parser(
        "create-multi-account-config-file",
        aliases=["create-multi-account-config"],
        help="Create an example account-alias configuration file.",
    )
    account_config.add_argument(
        "-o",
        "--output-file",
        default="multi-account-config.yml",
        help="Output file path.",
    )
    account_config.set_defaults(handler=_create_multi_account_config)

    multi_account = commands.add_parser(
        "scan-multi-account",
        help="Scan configured AWS accounts by explicitly assuming a role in each account.",
    )
    multi_account.add_argument("-c", "--config", required=True, help="Accounts YAML or JSON config file.")
    multi_account.add_argument("-r", "--role-name", required=True, help="Same read-only IAM role name in each target account.")
    multi_account.add_argument("-p", "--profile", help="Source AWS profile used to assume target roles.")
    multi_account.add_argument("-e", "--exclusions-file", help="Optional JSON or supported flat-list YAML exclusions file.")
    multi_account.add_argument("-o", "--output-directory", required=True, help="Existing directory for per-account reports.")
    multi_account.add_argument("--write-data-file", action="store_true", help="Also write a JSON report for each account.")
    multi_account.add_argument(
        "--flag-all-risky-actions",
        action="store_true",
        help="Include catalogued matches for resource-constrained actions; conditions remain unevaluated and annotated.",
    )
    _add_finding_filters(multi_account)
    multi_account.set_defaults(handler=_scan_multi_account)

    download = commands.add_parser("download", help="Download read-only IAM authorization details for one profile.")
    download.add_argument("-p", "--profile", help="AWS profile; omit to use the default profile.")
    download.add_argument("--region", default="us-east-1", help="Region for client configuration (default: us-east-1).")
    download.add_argument(
        "-o", "--output-dir", default=None,
        help="Output directory (default: ~/.aws-iam-security-assessor under the current user's home directory).",
    )
    download.add_argument(
        "--include-non-default-policy-versions",
        action="store_true",
        help="Keep every returned AWS-managed policy version (increases file size).",
    )
    download.set_defaults(handler=_download)
    return parser


def _add_finding_filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--high-priority-only",
        action="store_true",
        help="Keep only privilege escalation, resource exposure, and data exfiltration findings.",
    )
    parser.add_argument(
        "--filter-severity",
        action="append",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        type=str.upper,
        help="Keep findings at this severity; may be repeated.",
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run a CLI command and return its process status."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (
        AccountScanError,
        MultiAccountConfigError,
        PolicyValidationError,
        ResourcePolicyError,
        ExclusionsValidationError,
        AwsIntegrationError,
        OSError,
        json.JSONDecodeError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _scan_policy(args: argparse.Namespace) -> int:
    if args.input_file:
        policy = load_policy(args.input_file)
        policy_name = args.policy_name or Path(args.input_file).stem
    else:
        try:
            policy = parse_policy(json.load(sys.stdin))
        except json.JSONDecodeError as exc:
            raise PolicyValidationError(f"Invalid JSON from stdin at line {exc.lineno}, column {exc.colno}.") from exc
        policy_name = args.policy_name or "stdin policy"

    _validate_output_paths(args.input_file, (args.output_json, args.output_html))

    exclusions = load_exclusions(args.exclusions_file) if args.exclusions_file else Exclusions()
    assessment = assess_policy(
        policy,
        exclusions,
        include_conditional=args.include_conditional or args.flag_all_risky_actions,
        include_resource_constrained=args.flag_all_risky_actions,
    )
    assessment = _filter_assessment(assessment, args)

    if args.output_json and args.output_html:
        if Path(args.output_json).resolve() == Path(args.output_html).resolve():
            raise OSError("JSON and HTML reports must use different output paths.")
    if args.output_json:
        write_json_report(assessment, args.output_json, policy_name, policy.raw)
    if args.output_html:
        write_html_report(assessment, args.output_html, policy_name, policy.raw)
    _print_assessment(assessment)
    if args.output_json:
        print(f"JSON report saved to {args.output_json}")
    if args.output_html:
        print(f"HTML report saved to {args.output_html}")
    return 0


def _expand_policy(args: argparse.Namespace) -> int:
    input_path = Path(args.input_file)
    with input_path.open(encoding="utf-8") as policy_file:
        document = json.load(policy_file)
    expanded = expand_policy_document(document)
    print(json.dumps(expanded, indent=4))
    return 0


def _create_exclusions(args: argparse.Namespace) -> int:
    path = Path(args.output_file)
    try:
        with path.open("x", encoding="utf-8") as exclusions_file:
            exclusions_file.write(EXCLUSIONS_TEMPLATE)
    except FileExistsError as exc:
        raise OSError(f"Refusing to overwrite existing exclusions file: {path}") from exc
    print(f"Exclusions template written to {path}")
    return 0


def _create_multi_account_config(args: argparse.Namespace) -> int:
    path = Path(args.output_file)
    try:
        with path.open("x", encoding="utf-8") as config_file:
            config_file.write(MULTI_ACCOUNT_CONFIG_TEMPLATE)
    except FileExistsError as exc:
        raise OSError(f"Refusing to overwrite existing multi-account config file: {path}") from exc
    print(f"Multi-account config template written to {path}")
    print("The account aliases and IDs are examples; edit them before use.")
    print("Use scan-multi-account to assume the configured role and retrieve each account's authorization details.")
    return 0


def _scan_account(args: argparse.Namespace) -> int:
    _validate_output_paths(args.input_file, (args.output_json, args.output_html))
    with Path(args.input_file).open(encoding="utf-8") as account_file:
        authorization_details = json.load(account_file)
    exclusions = load_exclusions(args.exclusions_file) if args.exclusions_file else Exclusions()
    assessments = scan_authorization_details(
        authorization_details,
        exclusions,
        include_conditional=args.include_conditional or args.flag_all_risky_actions,
        include_resource_constrained=args.flag_all_risky_actions,
    )
    assessments = tuple(
        replace(policy, assessment=_filter_assessment(policy.assessment, args))
        for policy in assessments
    )
    if args.output_json and args.output_html:
        if Path(args.output_json).resolve() == Path(args.output_html).resolve():
            raise OSError("JSON and HTML reports must use different output paths.")
    finding_policies = 0
    for policy in assessments:
        print(f"{policy.source.title()} policy: {policy.name} ({len(policy.attached_to)} principal attachment(s))")
        if policy.assessment.findings:
            finding_policies += 1
        _print_assessment(policy.assessment)
    if not assessments:
        print("No included managed or inline policies were found.")
    if args.output_json:
        output_path = write_account_json_report(assessments, args.output_json, Path(args.input_file).name)
        print(f"Account JSON report saved to {output_path}")
    if args.output_html:
        output_path = write_account_html_report(assessments, args.output_html, Path(args.input_file).name)
        print(f"Account HTML report saved to {output_path}")
    print(f"Scanned {len(assessments)} policies; {finding_policies} had catalogued findings.")
    return 0


def _scan_resource_policy(args: argparse.Namespace) -> int:
    input_path = Path(args.input_file)
    with input_path.open(encoding="utf-8") as policy_file:
        policy_document = json.load(policy_file)
    exposed_actions = ResourcePolicyDocument(policy_document).internet_accessible_actions
    findings = [
        {
            "category": "BroadPrincipalAccess",
            "actions": sorted(set(exposed_actions), key=str.casefold),
            "description": "An Allow statement is accessible through a broad principal or condition.",
        }
    ] if exposed_actions else []
    report = {
        "schema_version": "1.0",
        "source": input_path.name,
        "summary": {"finding_count": len(findings), "action_count": len(set(exposed_actions))},
        "findings": findings,
    }
    if args.output_json:
        output_path = Path(args.output_json)
        if output_path.resolve() == input_path.resolve():
            raise OSError("The JSON report must not overwrite the resource policy input file.")
        _validate_output_paths(str(input_path), (str(output_path),))
        with output_path.open("x", encoding="utf-8") as report_file:
            report_file.write(json.dumps(report, indent=2) + "\n")
    if findings:
        print("BroadPrincipalAccess:")
        for action in findings[0]["actions"]:
            print(f"  - {action}")
    else:
        print("No broad-principal actions were detected.")
    if args.output_json:
        print(f"JSON report saved to {args.output_json}")
    return 0


def _scan_multi_account(args: argparse.Namespace) -> int:
    accounts = load_multi_account_config(args.config)
    output_directory = Path(args.output_directory)
    if not output_directory.is_dir():
        raise OSError(f"Output directory does not exist: {output_directory}")
    output_paths = [
        (alias, account_id, output_directory / f"{alias}.html", output_directory / f"{alias}.json")
        for alias, account_id in accounts
    ]
    paths_to_write = [html_path for _, _, html_path, _ in output_paths]
    if args.write_data_file:
        paths_to_write.extend(json_path for _, _, _, json_path in output_paths)
    existing = [path for path in paths_to_write if path.exists()]
    if existing:
        raise OSError(f"Refusing to overwrite existing multi-account report(s): {', '.join(map(str, existing))}")

    exclusions = load_exclusions(args.exclusions_file) if args.exclusions_file else Exclusions()
    for alias, account_id, html_path, json_path in output_paths:
        print(f"Scanning account: {alias} ({account_id})")
        client = create_assumed_role_iam_client(account_id, args.role_name, profile=args.profile)
        details = get_authorization_details(client)
        assessments = scan_authorization_details(
            details,
            exclusions,
            include_conditional=args.flag_all_risky_actions,
            include_resource_constrained=args.flag_all_risky_actions,
        )
        assessments = tuple(
            replace(policy, assessment=_filter_assessment(policy.assessment, args))
            for policy in assessments
        )
        source_name = f"{alias} ({account_id})"
        write_account_html_report(assessments, html_path, source_name)
        print(f"HTML report saved to {html_path}")
        if args.write_data_file:
            write_account_json_report(assessments, json_path, source_name)
            print(f"JSON report saved to {json_path}")
    print(f"Scanned {len(accounts)} account(s). This command used cross-account role assumption.")
    return 0


def _download(args: argparse.Namespace) -> int:
    output_directory = (
        Path(args.output_dir).expanduser()
        if args.output_dir
        else Path.home() / ".aws-iam-security-assessor"
    )
    if args.output_dir is None:
        output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not output_directory.is_dir():
        raise OSError(f"Output directory does not exist: {output_directory}")
    profile_label = args.profile or "default"
    if Path(profile_label).name != profile_label or profile_label in (".", ".."):
        raise OSError("Profile name cannot contain path separators.")
    output_path = output_directory / f"{profile_label}.authorization-details.json"
    if output_path.resolve().parent != output_directory.resolve():
        raise OSError("Profile name cannot contain path separators.")
    if output_path.exists():
        raise OSError(f"Refusing to overwrite existing AWS authorization-details file: {output_path}")
    client = create_iam_client(profile=args.profile, region=args.region)
    details = get_authorization_details(
        client,
        include_non_default_policy_versions=args.include_non_default_policy_versions,
    )
    write_authorization_details(details, output_path)
    print(f"Authorization details saved to {output_path}")
    return 0


def _validate_output_paths(input_path: str | None, outputs: Sequence[str | None]) -> None:
    """Refuse output collisions, input replacement, and silent overwrites."""
    paths = [Path(output).expanduser().resolve() for output in outputs if output]
    if len(set(paths)) != len(paths):
        raise OSError("Report outputs must use different paths.")
    if input_path:
        source = Path(input_path).expanduser().resolve()
        if source in paths:
            raise OSError(f"Refusing to overwrite input file: {source}")
    existing = [path for path in paths if path.exists()]
    if existing:
        raise OSError(f"Refusing to overwrite existing output file(s): {', '.join(map(str, existing))}")


def _print_assessment(assessment) -> None:
    if not assessment.findings:
        print("No catalogued risks were detected.")
    for finding in assessment.findings:
        print(f"{finding.category} ({finding.severity.upper()}):")
        for item in finding.items:
            print(f"  - {item}")
    for note in assessment.analysis_notes:
        print(f"Note: {note}")


def _filter_assessment(assessment: RiskAssessment, args: argparse.Namespace) -> RiskAssessment:
    """Apply high-priority and severity output filters."""
    high_priority_categories = {"PrivilegeEscalation", "ResourceExposure", "DataExfiltration"}
    findings: tuple[RiskFinding, ...] = assessment.findings
    if args.high_priority_only:
        findings = tuple(finding for finding in findings if finding.category in high_priority_categories)
    severities = {value.casefold() for value in (args.filter_severity or [])}
    if severities:
        findings = tuple(finding for finding in findings if finding.severity in severities)
    return RiskAssessment(findings=findings, analysis_notes=assessment.analysis_notes)


if __name__ == "__main__":
    raise SystemExit(main())
