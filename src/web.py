"""Local FastAPI wrapper for the independent policy analysis engine."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from src.assessment import assess_policy
from src.account_scan import AccountScanError, scan_authorization_details
from src.exclusions import Exclusions, ExclusionsValidationError, parse_exclusions
from src.parser import PolicyValidationError, parse_policy
from src.report import render_account_html, render_html, to_account_json_data, to_json_data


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


@app.post("/api/scan")
def scan_policy_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Analyze a legacy raw policy or a policy plus optional exclusions YAML."""
    assessment, policy_name = _assess_request(request)
    return to_json_data(assessment, policy_name)


@app.post("/api/report/html", response_class=HTMLResponse)
def html_report_endpoint(request: dict[str, Any] = Body(...)) -> HTMLResponse:
    """Create an HTML attachment using the same assessment and report code as the CLI."""
    assessment, policy_name = _assess_request(request)
    filename = _safe_report_filename(policy_name)
    return HTMLResponse(
        content=render_html(assessment, policy_name),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/scan/account")
def account_scan_endpoint(request: dict[str, Any] = Body(...)) -> dict[str, object]:
    """Scan an uploaded authorization-details snapshot without contacting AWS."""
    assessments = _assess_account_request(request)
    return to_account_json_data(assessments, "uploaded authorization-details snapshot")


@app.post("/api/report/account/html", response_class=HTMLResponse)
def account_html_report_endpoint(request: dict[str, Any] = Body(...)) -> HTMLResponse:
    """Create an account-level HTML attachment from the uploaded snapshot."""
    assessments = _assess_account_request(request)
    filename = "iam-account-assessment.html"
    return HTMLResponse(
        content=render_account_html(assessments, "uploaded authorization-details snapshot"),
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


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
