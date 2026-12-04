"""Local FastAPI wrapper for the independent policy analysis engine."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.assessment import assess_policy
from src.account_scan import AccountScanError, policy_assessment_key, scan_authorization_details
from src.bulk_assessment import BulkAssessmentError, MAX_BULK_REQUEST_BYTES, assess_bulk_policies
from src.exclusions import Exclusions, ExclusionsValidationError, parse_exclusions
from src.parser import PolicyValidationError, parse_policy
from src.report import render_account_html, render_bulk_html, render_html, to_account_json_data, to_json_data
from src.remediation import compare_policies, propose_remediation, validate_proposal
from src.risk import classify
from src.scan_history import (
    HistoryError,
    ASSESSMENT_TYPES,
    clear_history,
    compare_assessments,
    delete_assessment,
    get_assessment,
    get_history_db_path,
    list_assessments,
    normalize_assessment_timestamp,
    save_assessment,
    summarize_result,
)
from src.trust_policy import TrustPolicyError, detect_trust_policy


app = FastAPI(
    title="AWS IAM Security Assessor",
    version="0.1.0",
    description="Analyze a local IAM policy document without contacting AWS.",
)

WEB_BUILD = Path(__file__).resolve().parent.parent / "web" / "dist"
if (WEB_BUILD / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=WEB_BUILD / "assets"), name="assets")


@app.get("/api/health")
def health() -> dict[str, str]:
    """Report that the local analysis API is ready."""
    return {"status": "ok"}


@app.get("/api/history")
def assessment_history_endpoint() -> dict[str, Any]:
    """List the locally saved assessment records, newest first."""
    try:
        db_path = get_history_db_path()
        return {"assessments": list_assessments(db_path=db_path)}
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/history")
def save_assessment_history_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Save a completed JSON assessment result locally, without storing source documents."""
    if not isinstance(request, Mapping) or set(request) - {"assessment_type", "name", "result", "assessment_time"} or not {"assessment_type", "name", "result"}.issubset(request):
        raise HTTPException(status_code=422, detail="Request must contain assessment_type, name, and result; assessment_time is optional.")
    if not isinstance(request.get("assessment_type"), str) or not isinstance(request.get("name"), str):
        raise HTTPException(status_code=422, detail="assessment_type and name must be text.")
    if request["assessment_type"] not in ASSESSMENT_TYPES or not isinstance(request.get("result"), Mapping):
        raise HTTPException(status_code=422, detail="Unsupported assessment type or invalid result object.")
    if request.get("assessment_time") is not None and not isinstance(request["assessment_time"], str):
        raise HTTPException(status_code=422, detail="assessment_time must be an ISO-8601 timestamp string.")
    try:
        summarize_result(request["assessment_type"], request["result"])
        normalize_assessment_timestamp(request.get("assessment_time"))
    except HistoryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        if len(json.dumps(request.get("result"), ensure_ascii=False).encode("utf-8")) > 22 * 1_048_576:
            raise HTTPException(status_code=413, detail="Assessment result exceeds the local history size limit.")
        return save_assessment(
            request["assessment_type"], request["name"], request["result"],
            assessment_time=request.get("assessment_time"), db_path=get_history_db_path(),
        )
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise HTTPException(status_code=422, detail="Assessment result is not valid JSON report data.") from exc


@app.get("/api/history/{assessment_id}")
def open_assessment_history_endpoint(assessment_id: str) -> dict[str, Any]:
    """Return a saved report as-is; this endpoint never reruns the assessment."""
    try:
        record = get_assessment(assessment_id, db_path=get_history_db_path())
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="Saved assessment was not found.")
    return record


@app.post("/api/history/compare")
def compare_assessment_history_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Compare two stored results without rescanning their source policies."""
    if not isinstance(request, Mapping) or set(request) != {"first_id", "second_id"}:
        raise HTTPException(status_code=422, detail="Request must contain first_id and second_id only.")
    first_id, second_id = request.get("first_id"), request.get("second_id")
    if not isinstance(first_id, str) or not isinstance(second_id, str) or first_id == second_id:
        raise HTTPException(status_code=422, detail="Choose two different saved assessment IDs.")
    try:
        db_path = get_history_db_path()
        first, second = get_assessment(first_id, db_path=db_path), get_assessment(second_id, db_path=db_path)
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if first is None or second is None:
        raise HTTPException(status_code=404, detail="One or both saved assessments were not found.")
    return {
        "first": {key: first[key] for key in ("assessment_id", "created_at", "assessment_type", "name")},
        "second": {key: second[key] for key in ("assessment_id", "created_at", "assessment_type", "name")},
        "comparison": compare_assessments(first, second),
    }


@app.delete("/api/history/{assessment_id}")
def delete_assessment_history_endpoint(assessment_id: str) -> dict[str, Any]:
    """Delete one locally saved assessment result."""
    try:
        deleted = delete_assessment(assessment_id, db_path=get_history_db_path())
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Saved assessment was not found.")
    return {"deleted": True, "assessment_id": assessment_id}


@app.delete("/api/history")
def clear_assessment_history_endpoint() -> dict[str, int]:
    """Clear all locally saved assessments after the UI's confirmation step."""
    try:
        return {"deleted_count": clear_history(db_path=get_history_db_path())}
    except HistoryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/scan")
def scan_policy_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Analyze a legacy raw policy or a policy plus optional exclusions YAML."""
    assessment, policy_name = _assess_request(request)
    return to_json_data(assessment, policy_name, _request_policy_document(request))


@app.post("/api/report/html", response_class=HTMLResponse)
def html_report_endpoint(request: dict[str, Any] = Body(...)) -> HTMLResponse:
    """Create an HTML attachment using the same assessment and report code as the CLI."""
    assessment_request = {key: value for key, value in request.items() if key != "remediation_review"}
    assessment, policy_name = _assess_request(assessment_request)
    remediation_review = None
    review_spec = request.get("remediation_review")
    if review_spec is not None:
        if not isinstance(review_spec, Mapping) or review_spec != {"kind": "single"}:
            raise HTTPException(status_code=422, detail="Single-policy remediation_review must be {kind: 'single'}.")
        remediation_review = _build_single_remediation_proposal(
            assessment, policy_name, _request_policy_document(assessment_request)
        )
    filename = _safe_report_filename(policy_name)
    return HTMLResponse(
        content=render_html(
            assessment, policy_name, _request_policy_document(assessment_request),
            remediation_review=remediation_review,
        ),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/scan/account")
def account_scan_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Scan an uploaded authorization-details snapshot without contacting AWS."""
    assessments = _assess_account_request(request)
    return to_account_json_data(assessments, "uploaded authorization-details snapshot")


@app.post("/api/scan/bulk")
async def bulk_scan_endpoint(request: Request) -> dict[str, object]:
    """Analyze multiple uploaded policy texts independently, retaining all outcomes."""
    payload = await _read_bulk_payload(request)
    try:
        return assess_bulk_policies(payload["policies"], payload.get("exclusions_yaml"))
    except BulkAssessmentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/api/report/bulk/html", response_class=HTMLResponse)
async def bulk_html_report_endpoint(request: Request) -> HTMLResponse:
    """Render the consolidated bulk assessment through the existing HTML report layer."""
    payload = await _read_bulk_payload(request)
    try:
        report = assess_bulk_policies(payload["policies"], payload.get("exclusions_yaml"))
    except BulkAssessmentError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return HTMLResponse(
        content=render_bulk_html(report),
        headers={"Content-Disposition": 'attachment; filename="iam-bulk-assessment.html"'},
    )


@app.post("/api/report/account/html", response_class=HTMLResponse)
def account_html_report_endpoint(request: dict[str, Any] = Body(...)) -> HTMLResponse:
    """Create an account-level HTML attachment from the uploaded snapshot."""
    assessment_request = {key: value for key, value in request.items() if key != "remediation_review"}
    assessments = _assess_account_request(assessment_request)
    remediation_review = None
    review_spec = request.get("remediation_review")
    if review_spec is not None:
        if (
            not isinstance(review_spec, Mapping)
            or set(review_spec) != {"kind", "policy_key", "finding_category"}
            or review_spec.get("kind") != "account"
            or not isinstance(review_spec.get("policy_key"), str)
            or not isinstance(review_spec.get("finding_category"), str)
        ):
            raise HTTPException(status_code=422, detail="Account remediation_review must identify an account policy_key and finding_category.")
        remediation_request = {
            **assessment_request,
            "policy_key": review_spec["policy_key"],
            "finding_category": review_spec["finding_category"],
        }
        remediation_review = account_remediation_proposal_endpoint(remediation_request)
    filename = "iam-account-assessment.html"
    return HTMLResponse(
        content=render_account_html(
            assessments, "uploaded authorization-details snapshot",
            remediation_review=remediation_review,
        ),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/remediation/propose")
def remediation_proposal_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Generate a conservative, proposal-only policy from a policy scan."""
    assessment, policy_name = _assess_request(request)
    policy_document = _request_policy_document(request)
    return _build_single_remediation_proposal(assessment, policy_name, policy_document)


def _build_single_remediation_proposal(assessment, policy_name, policy_document):
    """Recompute a single-policy proposal from the validated assessment input."""
    findings = [
        {"category": item.category, "items": list(item.items), "recommendation": item.recommendation}
        for item in assessment.findings
    ]
    proposal = propose_remediation(policy_document, findings)
    remaining = to_json_data(assessment, policy_name, policy_document)
    proposal["assessment"] = remaining
    proposal["validation"]["remaining_findings"] = remaining["findings"]
    proposal["validation"]["analysis_notes"] = remaining["analysis_notes"]
    return proposal


@app.post("/api/remediation/account/propose")
def account_remediation_proposal_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Review one account finding and return a proposal for its exact policy record."""
    if not isinstance(request, Mapping):
        raise HTTPException(status_code=422, detail="Request body must be a JSON object.")
    allowed = {"authorization_details", "exclusions_yaml", "policy_key", "finding_category"}
    unexpected = set(request) - allowed
    if unexpected:
        names = ", ".join(sorted(map(str, unexpected)))
        raise HTTPException(status_code=422, detail=f"Unknown account remediation field(s): {names}.")
    policy_key = request.get("policy_key")
    category = request.get("finding_category")
    if not isinstance(policy_key, str) or not policy_key:
        raise HTTPException(status_code=422, detail="Request field 'policy_key' is required.")
    if not isinstance(category, str) or not category:
        raise HTTPException(status_code=422, detail="Request field 'finding_category' is required.")

    assessment_request = {
        key: request[key] for key in ("authorization_details", "exclusions_yaml") if key in request
    }
    policies = _assess_account_request(assessment_request)
    matches = [policy for policy in policies if policy_assessment_key(policy) == policy_key]
    if len(matches) != 1:
        raise HTTPException(status_code=422, detail="The selected account policy could not be matched uniquely. Rescan the snapshot and choose the finding again.")
    policy = matches[0]
    if not isinstance(policy.policy_document, Mapping):
        raise HTTPException(status_code=422, detail="The selected policy document is unavailable for proposal review.")

    serialized_policy = next(
        item for item in to_account_json_data(policies)["policies"]
        if item["assessment_key"] == policy_key
    )
    selected_finding = next(
        (finding for finding in serialized_policy["assessment"]["findings"] if finding["category"] == category),
        None,
    )
    if selected_finding is None:
        raise HTTPException(status_code=422, detail="The selected finding does not belong to this policy. Rescan and choose a finding from that policy.")

    proposal = propose_remediation(policy.policy_document, [{
        "category": selected_finding["category"],
        "items": selected_finding["items"],
        "recommendation": selected_finding["recommendation"],
    }])
    exclusions_yaml = request.get("exclusions_yaml")
    remaining = _remaining_account_policy_report(policy, proposal["proposed_policy"], exclusions_yaml)
    proposal["assessment"] = remaining
    proposal["validation"]["remaining_findings"] = remaining["findings"]
    proposal["validation"]["analysis_notes"] = remaining["analysis_notes"]
    proposal["account_policy"] = {
        "policy_key": policy_key,
        "source": policy.source,
        "name": policy.name,
        "policy_id": policy.policy_id,
        "arn": policy.arn,
        "attached_to": [_principal_data(principal) for principal in policy.attached_to],
        "inherited_by": [_principal_data(principal) for principal in policy.inherited_by],
    }
    proposal["selected_finding"] = selected_finding
    proposal["proposal_only"] = True
    return proposal


@app.post("/api/remediation/compare")
def remediation_compare_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Compare original and proposed policies and flag unproven expansion."""
    original, proposed = _comparison_documents(request)
    return compare_policies(original, proposed)


@app.post("/api/remediation/validate")
def remediation_validate_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Validate a proposed document structurally against its original policy."""
    original, proposed = _comparison_documents(request)
    validation = validate_proposal(original, proposed)
    remaining = _remaining_policy_report(proposed, request.get("exclusions_yaml"))
    validation["remaining_findings"] = remaining["findings"]
    validation["analysis_notes"] = remaining["analysis_notes"]
    return validation


@app.post("/api/remediation/export")
def remediation_export_endpoint(request: dict[str, Any] = Body(...)) -> JSONResponse:
    """Return a validated policy proposal only after an explicit review acknowledgement."""
    if request.get("user_approved") is not True:
        raise HTTPException(status_code=422, detail="Review the proposal and set user_approved to true before downloading.")
    original, proposed = _comparison_documents(request)
    validation = validate_proposal(original, proposed)
    remaining = _remaining_policy_report(proposed, request.get("exclusions_yaml"))
    validation["remaining_findings"] = remaining["findings"]
    validation["analysis_notes"] = remaining["analysis_notes"]
    if not validation["valid"]:
        raise HTTPException(status_code=422, detail={"message": "Proposed policy failed validation.", "validation": validation})
    return JSONResponse(
        content=proposed,
        headers={"Content-Disposition": 'attachment; filename="iam-policy-proposal.json"'},
    )


def _request_policy_document(request: Mapping[str, Any]) -> Mapping[str, Any]:
    """Extract the raw policy shape accepted by both legacy and envelope scans."""
    if "policy" in request and "Statement" not in request:
        document = request.get("policy")
    else:
        document = request
    if not isinstance(document, Mapping):
        raise HTTPException(status_code=422, detail="Request must contain an IAM policy object.")
    return document


async def _read_bulk_payload(request: Request) -> Mapping[str, Any]:
    """Read bounded JSON upload requests without buffering unlimited request bodies."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BULK_REQUEST_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Bulk request exceeds the {MAX_BULK_REQUEST_BYTES // 1_048_576} MiB request limit.",
            )
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Bulk request body must be valid JSON.") from exc
    if not isinstance(payload, Mapping):
        raise HTTPException(status_code=422, detail="Bulk request body must be a JSON object.")
    unexpected = set(payload) - {"policies", "exclusions_yaml"}
    if unexpected:
        fields = ", ".join(sorted(map(str, unexpected)))
        raise HTTPException(status_code=422, detail=f"Unknown bulk request field(s): {fields}.")
    if "policies" not in payload:
        raise HTTPException(status_code=422, detail="Bulk request requires a 'policies' array.")
    return payload


def _comparison_documents(request: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    if not isinstance(request, Mapping) or set(request) - {"original_policy", "proposed_policy", "exclusions_yaml", "user_approved"}:
        raise HTTPException(status_code=422, detail="Request requires original_policy and proposed_policy objects.")
    if not {"original_policy", "proposed_policy"} <= set(request):
        raise HTTPException(status_code=422, detail="Request requires original_policy and proposed_policy objects.")
    original, proposed = request["original_policy"], request["proposed_policy"]
    if not isinstance(original, Mapping) or not isinstance(proposed, Mapping):
        raise HTTPException(status_code=422, detail="original_policy and proposed_policy must be JSON objects.")
    if request.get("exclusions_yaml") is not None and not isinstance(request.get("exclusions_yaml"), str):
        raise HTTPException(status_code=422, detail="Request field 'exclusions_yaml' must be text.")
    if isinstance(request.get("exclusions_yaml"), str):
        try:
            parse_exclusions(request["exclusions_yaml"])
        except ExclusionsValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    return original, proposed


def _remaining_policy_report(policy_document: Mapping[str, Any], exclusions_yaml: str | None) -> dict[str, Any]:
    """Rerun the existing assessment engine for a proposed document."""
    try:
        parsed = parse_policy(policy_document)
        exclusions = parse_exclusions(exclusions_yaml) if exclusions_yaml is not None else Exclusions()
        report = to_json_data(assess_policy(parsed, exclusions), "Proposed IAM policy")
    except (PolicyValidationError, ExclusionsValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return report


def _remaining_account_policy_report(policy, policy_document: Mapping[str, Any], exclusions_yaml: str | None) -> dict[str, Any]:
    """Rerun the correct existing detector for a proposed account policy document."""
    if policy.source != "trust":
        report = _remaining_policy_report(policy_document, exclusions_yaml)
        report["policy"]["name"] = policy.name
        return report

    try:
        exclusions = parse_exclusions(exclusions_yaml) if exclusions_yaml is not None else Exclusions()
        arn_parts = (policy.arn or "").split(":")
        account_id = arn_parts[4] if len(arn_parts) > 4 and arn_parts[4].isdigit() else None
        detection = detect_trust_policy(
            policy_document,
            current_account_id=account_id,
            exclusions=exclusions,
        )
    except (TrustPolicyError, ExclusionsValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return to_json_data(classify(detection), policy.name, policy.raw)


def _principal_data(principal) -> dict[str, str | None]:
    return {
        "type": principal.principal_type,
        "name": principal.name,
        "id": principal.principal_id,
        "arn": principal.arn,
    }


def _assess_account_request(request: dict[str, Any]):
    """Validate an account scan envelope and reuse the CLI account scanner."""
    if not isinstance(request, Mapping):
        raise HTTPException(status_code=422, detail="Request body must be a JSON object.")
    unexpected = set(request) - {"authorization_details", "exclusions_yaml"}
    if unexpected:
        names = ", ".join(sorted(map(str, unexpected)))
        raise HTTPException(status_code=422, detail=f"Unknown account scan request field(s): {names}.")
    details = request.get("authorization_details")
    if not isinstance(details, Mapping):
        raise HTTPException(
            status_code=422,
            detail="Request field 'authorization_details' must be a JSON object.",
        )
    exclusions_text = request.get("exclusions_yaml")
    if exclusions_text is None:
        exclusions = Exclusions()
    elif not isinstance(exclusions_text, str):
        raise HTTPException(status_code=422, detail="Request field 'exclusions_yaml' must be text.")
    else:
        try:
            exclusions = parse_exclusions(exclusions_text)
        except ExclusionsValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        return scan_authorization_details(details, exclusions)
    except AccountScanError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _assess_request(request: dict[str, Any]):
    """Unpack backward-compatible requests and run the shared policy flow."""
    if not isinstance(request, Mapping):
        raise HTTPException(status_code=422, detail="Request body must be a JSON object.")

    is_envelope = "policy" in request and "Statement" not in request
    if "exclusions_yaml" in request and not is_envelope:
        raise HTTPException(
            status_code=422,
            detail="When providing exclusions_yaml, send the policy in the 'policy' field.",
        )

    if is_envelope:
        unexpected = set(request) - {"policy", "exclusions_yaml"}
        if unexpected:
            names = ", ".join(sorted(map(str, unexpected)))
            raise HTTPException(status_code=422, detail=f"Unknown scan request field(s): {names}.")
        policy_document = request.get("policy")
        if not isinstance(policy_document, Mapping):
            raise HTTPException(status_code=422, detail="Request field 'policy' must be a JSON object.")
        exclusions_text = request.get("exclusions_yaml")
        if exclusions_text is None:
            exclusions = Exclusions()
        elif not isinstance(exclusions_text, str):
            raise HTTPException(status_code=422, detail="Request field 'exclusions_yaml' must be text.")
        else:
            try:
                exclusions = parse_exclusions(exclusions_text)
            except ExclusionsValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        # Keep existing raw-policy requests byte-for-byte compatible at the API boundary.
        policy_document = request
        exclusions = Exclusions()

    try:
        parsed = parse_policy(policy_document)
    except PolicyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    assessment = assess_policy(parsed, exclusions)
    policy_name = policy_document.get("PolicyName", "Uploaded IAM policy")
    return assessment, policy_name


def _safe_report_filename(policy_name: Any) -> str:
    """Build a short ASCII filename safe for a Content-Disposition header."""
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", str(policy_name)).strip(".-_")[:60]
    return f"{name or 'iam-policy'}-assessment.html"


@app.get("/", include_in_schema=False)
def frontend() -> FileResponse:
    """Serve the production React build when it has been created."""
    index_file = WEB_BUILD / "index.html"
    if not index_file.is_file():
        raise HTTPException(
            status_code=404,
            detail="Frontend build is missing. Run `npm run build` in the web directory.",
        )
    return FileResponse(index_file)


def main() -> None:
    """Start the API on loopback only; AWS credentials are never used here."""
    import uvicorn

    # Pass this module's app object directly. When launched with
    # `python -m src.web`, importing `src.web:app` again can create a second
    # module instance and serve a different route table than this entry point.
    uvicorn.run(app, host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
