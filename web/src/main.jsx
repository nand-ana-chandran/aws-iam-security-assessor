import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { createDashboardModel, filterDashboardRows, findingDetailId } from "./dashboard-model.js";
import "./style.css";

const BULK_FILE_LIMIT = 20;
const BULK_FILE_SIZE_LIMIT = 1024 * 1024;
const BULK_TOTAL_SIZE_LIMIT = 10 * 1024 * 1024;

function App() {
  const [mode, setMode] = useState("single");
  const [policyText, setPolicyText] = useState(
    JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
      },
      null,
      2,
    ),
  );
  const [accountText, setAccountText] = useState("");
  const [accountFileName, setAccountFileName] = useState("");
  const [result, setResult] = useState(null);
  const [accountResult, setAccountResult] = useState(null);
  const [scanSnapshot, setScanSnapshot] = useState(null);
  const [accountSnapshot, setAccountSnapshot] = useState(null);
  const [bulkUploads, setBulkUploads] = useState([]);
  const [bulkResult, setBulkResult] = useState(null);
  const [bulkSnapshot, setBulkSnapshot] = useState(null);
  const [bulkPolicyFilter, setBulkPolicyFilter] = useState("all");
  const [bulkPrincipalFilter, setBulkPrincipalFilter] = useState("all");
  const [bulkActionFilter, setBulkActionFilter] = useState("");
  const [error, setError] = useState("");
  const [htmlError, setHtmlError] = useState("");
  const [remediation, setRemediation] = useState(null);
  const [remediationError, setRemediationError] = useState("");
  const [remediationBusy, setRemediationBusy] = useState(false);
  const [remediationApproved, setRemediationApproved] = useState(false);
  const [accountRemediationTarget, setAccountRemediationTarget] = useState(null);
  const [accountRemediation, setAccountRemediation] = useState(null);
  const [accountRemediationError, setAccountRemediationError] = useState("");
  const [accountRemediationBusy, setAccountRemediationBusy] = useState(false);
  const [accountRemediationApproved, setAccountRemediationApproved] = useState(false);
  const [exclusionsText, setExclusionsText] = useState(null);
  const [exclusionsFileName, setExclusionsFileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [htmlBusy, setHtmlBusy] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [historyItems, setHistoryItems] = useState([]);
  const [assessmentTimes, setAssessmentTimes] = useState({});
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [historyMessage, setHistoryMessage] = useState("");
  const [savedAssessmentIds, setSavedAssessmentIds] = useState({});
  const [historicalAssessment, setHistoricalAssessment] = useState(null);
  const [historySelection, setHistorySelection] = useState([]);
  const [historyComparison, setHistoryComparison] = useState(null);
  const exclusionsInput = useRef(null);

  useEffect(() => { refreshHistory(); }, []);

  async function refreshHistory() {
    try {
      const data = await getJson("/api/history", "Local scan history could not be loaded.");
      setHistoryItems(data.assessments || []);
      setHistoryError("");
    } catch (loadError) {
      setHistoryError(loadError instanceof Error ? loadError.message : "Local scan history could not be loaded.");
    }
  }

  async function saveCurrentAssessment() {
    if (!activeResult) return;
    setHistoryBusy(true);
    setHistoryError("");
    setHistoryMessage("");
    const assessmentType = { single: "single_policy", bulk: "bulk_policy", account: "account_snapshot" }[mode];
    const assessmentName = mode === "single"
      ? result?.policy?.name || "Single policy"
      : mode === "account"
        ? accountSnapshot?.input_file_name || "Account snapshot"
        : `${bulkResult?.summary?.policies_uploaded || bulkSnapshot?.policies?.length || 0} policy files`;
    try {
      const saved = await postJson("/api/history", {
        assessment_type: assessmentType,
        name: assessmentName,
        assessment_time: assessmentTimes[mode] || new Date().toISOString(),
        result: activeResult,
      }, "The assessment could not be saved to local history.");
      setSavedAssessmentIds((ids) => ({ ...ids, [mode]: saved.assessment_id }));
      setHistoryMessage("Assessment saved locally. Source policy files and exact statement text are not retained.");
      await refreshHistory();
    } catch (saveError) {
      setHistoryError(saveError instanceof Error ? saveError.message : "The assessment could not be saved to local history.");
    } finally {
      setHistoryBusy(false);
    }
  }

  async function openHistoricalAssessment(assessmentId) {
    setHistoryBusy(true);
    setHistoryError("");
    setHistoryMessage("");
    try {
      setHistoricalAssessment(await getJson(`/api/history/${encodeURIComponent(assessmentId)}`, "The saved assessment could not be opened."));
      setHistoryComparison(null);
    } catch (openError) {
      setHistoryError(openError instanceof Error ? openError.message : "The saved assessment could not be opened.");
    } finally {
      setHistoryBusy(false);
    }
  }

  async function compareHistoricalAssessments() {
    if (historySelection.length !== 2) return;
    setHistoryBusy(true);
    setHistoryError("");
    try {
      setHistoryComparison(await postJson("/api/history/compare", {
        first_id: historySelection[0],
        second_id: historySelection[1],
      }, "The selected assessments could not be compared."));
    } catch (compareError) {
      setHistoryError(compareError instanceof Error ? compareError.message : "The selected assessments could not be compared.");
    } finally {
      setHistoryBusy(false);
    }
  }

  async function removeHistoricalAssessment(assessmentId) {
    if (!window.confirm("Delete this saved assessment from local history?")) return;
    setHistoryBusy(true);
    setHistoryError("");
    try {
      await deleteRequest(`/api/history/${encodeURIComponent(assessmentId)}`);
      setHistoryItems((items) => items.filter((item) => item.assessment_id !== assessmentId));
      setHistorySelection((items) => items.filter((item) => item !== assessmentId));
      if (historicalAssessment?.assessment_id === assessmentId) setHistoricalAssessment(null);
      setSavedAssessmentIds((ids) => Object.fromEntries(Object.entries(ids).map(([key, value]) => [key, value === assessmentId ? "" : value])));
      setHistoryComparison(null);
    } catch (deleteError) {
      setHistoryError(deleteError instanceof Error ? deleteError.message : "The assessment could not be deleted.");
    } finally {
      setHistoryBusy(false);
    }
  }

  async function removeAllHistory() {
    if (!window.confirm("Permanently clear all saved local assessment history?")) return;
    setHistoryBusy(true);
    setHistoryError("");
    try {
      await deleteRequest("/api/history");
      setHistoryItems([]);
      setHistorySelection([]);
      setHistoricalAssessment(null);
      setHistoryComparison(null);
      setSavedAssessmentIds({});
      setHistoryMessage("Local assessment history cleared.");
    } catch (clearError) {
      setHistoryError(clearError instanceof Error ? clearError.message : "Local history could not be cleared.");
    } finally {
      setHistoryBusy(false);
    }
  }

  async function scan(event) {
    event.preventDefault();
    setError("");
    setHtmlError("");
    setRemediation(null);
    setRemediationError("");
    setRemediationApproved(false);
    setSavedAssessmentIds((ids) => ({ ...ids, [mode]: "" }));
    setHistoryMessage("");
    setHistoricalAssessment(null);
    setHistoryComparison(null);
    setBusy(true);
    if (mode === "single") {
      setResult(null);
      setScanSnapshot(null);
    } else if (mode === "account") {
      setAccountResult(null);
      setAccountSnapshot(null);
      clearAccountRemediation();
    } else {
      setBulkResult(null);
      setBulkSnapshot(null);
    }
    try {
      if (mode === "single") {
        const policy = JSON.parse(policyText);
        const requestBody = exclusionsText === null
          ? policy
          : { policy, exclusions_yaml: exclusionsText };
        const data = await postJson("/api/scan", requestBody, "The policy could not be analyzed.");
        setResult(data);
      setAssessmentTimes((times) => ({ ...times, [mode]: new Date().toISOString() }));
        setScanSnapshot({ policy, exclusions_yaml: exclusionsText, exclusions_file_name: exclusionsFileName });
      } else if (mode === "account") {
        const authorizationDetails = JSON.parse(accountText);
        const requestBody = { authorization_details: authorizationDetails };
        if (exclusionsText !== null) requestBody.exclusions_yaml = exclusionsText;
        const data = await postJson("/api/scan/account", requestBody, "The account snapshot could not be analyzed.");
        setAccountResult(data);
      setAssessmentTimes((times) => ({ ...times, [mode]: new Date().toISOString() }));
        setAccountSnapshot({
          authorization_details: authorizationDetails,
          exclusions_yaml: exclusionsText,
          exclusions_file_name: exclusionsFileName,
          input_file_name: accountFileName,
        });
      } else {
        if (bulkUploads.length > BULK_FILE_LIMIT) {
          throw new Error(`Select no more than ${BULK_FILE_LIMIT} policy files per assessment. All selected filenames remain listed below.`);
        }
        const totalSize = bulkPolicyContentSize(bulkUploads);
        if (totalSize > BULK_TOTAL_SIZE_LIMIT) {
          throw new Error("Combined policy file size exceeds 10 MiB. Remove files or split the assessment into smaller batches.");
        }
        const requestBody = { policies: bulkUploads };
        if (exclusionsText !== null) requestBody.exclusions_yaml = exclusionsText;
        setBulkBusy(true);
        const data = await postJson("/api/scan/bulk", requestBody, "The policy batch could not be analyzed.");
        setBulkResult(data);
      setAssessmentTimes((times) => ({ ...times, [mode]: new Date().toISOString() }));
        setBulkSnapshot({ policies: bulkUploads, exclusions_yaml: exclusionsText, exclusions_file_name: exclusionsFileName });
      }
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "Unexpected scan error.");
    } finally {
      setBusy(false);
      setBulkBusy(false);
    }
  }

  async function loadPolicyFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      setPolicyText(await file.text());
      setError("");
      setResult(null);
      setScanSnapshot(null);
    } catch {
      setError("Could not read the selected policy file.");
    }
  }

  async function loadAccountFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!/\.json$/i.test(file.name)) {
      setAccountText("");
      setAccountFileName("");
      setAccountResult(null);
      setAccountSnapshot(null);
      clearAccountRemediation();
      setError("Choose an authorization-details file with a .json extension.");
      event.target.value = "";
      return;
    }
    try {
      setAccountText(await file.text());
      setAccountFileName(file.name);
      setError("");
      setAccountResult(null);
      setAccountSnapshot(null);
      clearAccountRemediation();
    } catch {
      setError("Could not read the selected authorization-details file.");
    }
  }

  async function loadBulkFiles(event) {
    const files = Array.from(event.target.files || []);
    setBulkResult(null);
    setBulkSnapshot(null);
    setError("");
    if (files.length > BULK_FILE_LIMIT) {
      setBulkUploads(files.map((file) => ({ filename: file.name, content: "", size_bytes: file.size })));
      setError(`You selected ${files.length} files. The batch limit is ${BULK_FILE_LIMIT}; no files will be omitted automatically.`);
      return;
    }
    const eligibleSize = files.reduce((sum, file) => sum + (/\.json$/i.test(file.name) && file.size <= BULK_FILE_SIZE_LIMIT ? file.size : 0), 0);
    if (eligibleSize > BULK_TOTAL_SIZE_LIMIT) {
      setBulkUploads(files.map((file) => ({ filename: file.name, content: "", size_bytes: file.size })));
      setError("Combined eligible JSON content exceeds 10 MiB. Split the selection into smaller batches; oversized files will be reported individually when within the request limit.");
      return;
    }
    const uploads = await Promise.all(files.map(async (file) => {
      if (!/\.json$/i.test(file.name)) {
        return { filename: file.name, content: "", size_bytes: file.size, client_error: "Choose a .json policy file." };
      }
      if (file.size > BULK_FILE_SIZE_LIMIT) {
        return { filename: file.name, content: "", size_bytes: file.size };
      }
      try {
        return { filename: file.name, content: await file.text(), size_bytes: file.size };
      } catch {
        return { filename: file.name, content: "", size_bytes: file.size, client_error: "The browser could not read this file." };
      }
    }));
    setBulkUploads(uploads);
    if (uploads.length > BULK_FILE_LIMIT) {
      setError(`You selected ${uploads.length} files. The batch limit is ${BULK_FILE_LIMIT}; no files will be omitted automatically.`);
    }
  }

  async function loadExclusionsFile(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!/\.ya?ml$/i.test(file.name)) {
      clearExclusions();
      setError("Choose an exclusions file with a .yml or .yaml extension.");
      event.target.value = "";
      return;
    }
    try {
      setExclusionsText(await file.text());
      setExclusionsFileName(file.name);
      setError("");
    } catch {
      clearExclusions();
      setError("Could not read the selected exclusions file.");
    }
  }

  function clearExclusions() {
    setExclusionsText(null);
    setExclusionsFileName("");
    if (exclusionsInput.current) exclusionsInput.current.value = "";
  }

  function downloadJsonReport() {
    if (mode === "single" && result) {
      downloadBlob(new Blob([JSON.stringify(result, null, 2)], { type: "application/json" }), "iam-policy-findings.json");
    } else if (mode === "account" && accountResult) {
      downloadBlob(new Blob([JSON.stringify(accountResult, null, 2)], { type: "application/json" }), "iam-account-findings.json");
    } else if (mode === "bulk" && bulkResult) {
      downloadBlob(new Blob([JSON.stringify(bulkResult, null, 2)], { type: "application/json" }), "iam-bulk-findings.json");
    }
  }

  async function downloadHtmlReport() {
    const singleSnapshot = mode === "single" ? scanSnapshot : null;
    const accountInput = mode === "account" ? accountSnapshot : null;
    const bulkInput = mode === "bulk" ? bulkSnapshot : null;
    if (!singleSnapshot && !accountInput && !bulkInput) return;
    setHtmlBusy(true);
    setHtmlError("");
    try {
      let endpoint;
      let requestBody;
      let fallbackFilename;
      if (singleSnapshot) {
        endpoint = "/api/report/html";
        requestBody = singleSnapshot.exclusions_yaml === null
          ? singleSnapshot.policy
          : { policy: singleSnapshot.policy, exclusions_yaml: singleSnapshot.exclusions_yaml };
        if (remediation) requestBody.remediation_review = { kind: "single" };
        fallbackFilename = "iam-policy-assessment.html";
      } else if (accountInput) {
        endpoint = "/api/report/account/html";
        requestBody = { authorization_details: accountInput.authorization_details };
        if (accountInput.exclusions_yaml !== null) requestBody.exclusions_yaml = accountInput.exclusions_yaml;
        if (accountRemediation && accountRemediationTarget) {
          requestBody.remediation_review = {
            kind: "account",
            policy_key: accountRemediationTarget.policy_key,
            finding_category: accountRemediationTarget.finding_category,
          };
        }
        fallbackFilename = "iam-account-assessment.html";
      } else {
        endpoint = "/api/report/bulk/html";
        requestBody = { policies: bulkInput.policies };
        if (bulkInput.exclusions_yaml !== null) requestBody.exclusions_yaml = bulkInput.exclusions_yaml;
        fallbackFilename = "iam-bulk-assessment.html";
      }
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      if (!response.ok) {
        let detail = "The HTML report could not be generated.";
        try {
          const data = await response.json();
          detail = formatApiError(data.detail, detail);
        } catch {
          // Keep the fallback when the server did not return JSON.
        }
        throw new Error(detail);
      }
      const blob = await response.blob();
      if (!blob.size) throw new Error("The server returned an empty HTML report.");
      downloadBlob(blob, getDownloadFilename(response.headers.get("Content-Disposition"), fallbackFilename));
    } catch (downloadError) {
      setHtmlError(downloadError instanceof Error ? downloadError.message : "The HTML report download failed.");
    } finally {
      setHtmlBusy(false);
    }
  }

  async function generateRemediation() {
    if (!scanSnapshot) return;
    setRemediationBusy(true);
    setRemediationError("");
    setRemediationApproved(false);
    try {
      const requestBody = scanSnapshot.exclusions_yaml === null
        ? scanSnapshot.policy
        : { policy: scanSnapshot.policy, exclusions_yaml: scanSnapshot.exclusions_yaml };
      setRemediation(await postJson("/api/remediation/propose", requestBody, "A remediation proposal could not be generated."));
    } catch (proposalError) {
      setRemediationError(proposalError instanceof Error ? proposalError.message : "A remediation proposal could not be generated.");
    } finally {
      setRemediationBusy(false);
    }
  }

  function clearAccountRemediation() {
    setAccountRemediationTarget(null);
    setAccountRemediation(null);
    setAccountRemediationError("");
    setAccountRemediationBusy(false);
    setAccountRemediationApproved(false);
  }

  function selectAccountFinding(target) {
    setAccountRemediationTarget(target);
    setAccountRemediation(null);
    setAccountRemediationError("");
    setAccountRemediationApproved(false);
  }

  async function generateAccountRemediation() {
    if (!accountSnapshot || !accountRemediationTarget) return;
    setAccountRemediationBusy(true);
    setAccountRemediationError("");
    setAccountRemediationApproved(false);
    try {
      const requestBody = {
        authorization_details: accountSnapshot.authorization_details,
        policy_key: accountRemediationTarget.policy_key,
        finding_category: accountRemediationTarget.finding_category,
      };
      if (accountSnapshot.exclusions_yaml !== null) requestBody.exclusions_yaml = accountSnapshot.exclusions_yaml;
      setAccountRemediation(await postJson(
        "/api/remediation/account/propose",
        requestBody,
        "An account-policy remediation review could not be generated.",
      ));
    } catch (proposalError) {
      setAccountRemediationError(proposalError instanceof Error ? proposalError.message : "An account-policy remediation review could not be generated.");
    } finally {
      setAccountRemediationBusy(false);
    }
  }

  async function downloadRemediation() {
    if (!scanSnapshot || !remediation || !remediationApproved || !remediation.validation?.valid) return;
    setRemediationError("");
    try {
      await downloadPolicyProposal(remediation, scanSnapshot.exclusions_yaml);
    } catch (exportError) {
      setRemediationError(exportError instanceof Error ? exportError.message : "The proposal could not be downloaded.");
    }
  }

  async function downloadAccountRemediation() {
    if (!accountSnapshot || !accountRemediation || !accountRemediationApproved || !accountRemediation.validation?.valid) return;
    setAccountRemediationError("");
    try {
      await downloadPolicyProposal(accountRemediation, accountSnapshot.exclusions_yaml);
    } catch (exportError) {
      setAccountRemediationError(exportError instanceof Error ? exportError.message : "The proposal could not be downloaded.");
    }
  }

  const activeResult = mode === "single" ? result : mode === "account" ? accountResult : bulkResult;
  const hasSuccessfulScan = mode === "single"
    ? Boolean(result && scanSnapshot)
    : mode === "account" ? Boolean(accountResult && accountSnapshot) : Boolean(bulkResult && bulkSnapshot);
  const dashboardProposal = mode === "single" ? remediation : mode === "account" ? accountRemediation : null;
  const dashboardApproval = mode === "single" ? remediationApproved : mode === "account" ? accountRemediationApproved : false;
  const dashboardModel = activeResult
    ? createDashboardModel(mode, activeResult, dashboardProposal, dashboardApproval, accountRemediationTarget)
    : null;

  return (
    <main className="shell">
      <header className="hero">
        <p className="eyebrow">LOCAL POLICY REVIEW</p>
        <h1>AWS IAM Security Assessor</h1>
        <p className="intro">Inspect IAM policies for risky permissions. Analysis runs in the local Python backend; this page does not connect to AWS.</p>
      </header>

      <section className="panel editor-panel" aria-labelledby="scan-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">INPUT</p>
            <h2 id="scan-heading">{mode === "single" ? "IAM policy document" : mode === "account" ? "Account authorization details" : "Multiple IAM policy documents"}</h2>
          </div>
          <label className="mode-picker">Scan mode
            <select value={mode} onChange={(event) => { setMode(event.target.value); setError(""); setHtmlError(""); }}>
              <option value="single">Single Policy Scan</option>
              <option value="account">Account-Level Scan</option>
              <option value="bulk">Bulk Policy Assessment</option>
            </select>
          </label>
          {mode === "single" ? (
            <label className="file-picker">Choose JSON file<input type="file" accept=".json,application/json" onChange={loadPolicyFile} /></label>
          ) : mode === "account" ? (
            <label className="file-picker">Choose snapshot JSON<input type="file" accept=".json,application/json" onChange={loadAccountFile} /></label>
          ) : (
            <label className="file-picker">Choose policy JSON files<input type="file" accept=".json,application/json" multiple onChange={loadBulkFiles} /></label>
          )}
        </div>

        {mode === "single" ? (
          <form onSubmit={scan}>
            <label className="sr-only" htmlFor="policy">Policy JSON</label>
            <textarea id="policy" spellCheck="false" value={policyText} onChange={(event) => setPolicyText(event.target.value)} />
            <p className="muted input-help">Use synthetic or sanitized policy files. The browser sends the policy to the local API.</p>
            <ExclusionsPicker
              fileName={exclusionsFileName}
              inputRef={exclusionsInput}
              onChange={loadExclusionsFile}
              onClear={clearExclusions}
            />
            <div className="form-footer">
              <p className="muted">A supplied exclusions file replaces the default exclusions configuration. <code>include-actions</code> can override <code>exclude-actions</code>.</p>
              <button type="submit" disabled={busy}>{busy ? "Analyzing…" : "Analyze policy"}</button>
            </div>
          </form>
        ) : mode === "account" ? (
          <form onSubmit={scan}>
            <p className="snapshot-note">Upload a local AWS IAM authorization-details snapshot. This analyzes the snapshot only and does not connect to AWS.</p>
            <p className="muted file-name">{accountFileName || "No authorization-details file selected"}</p>
            <ExclusionsPicker
              fileName={exclusionsFileName}
              inputRef={exclusionsInput}
              onChange={loadExclusionsFile}
              onClear={clearExclusions}
            />
            <p className="muted exclusions-help">Exclusions support policies, users, groups, roles, <code>include-actions</code> and <code>exclude-actions</code>. A supplied file replaces defaults; included actions override excluded actions.</p>
            <div className="form-footer">
              <p className="muted">The upload stays in this local app session; no AWS API is called.</p>
              <button type="submit" disabled={busy || !accountText}>{busy ? "Analyzing…" : "Analyze account snapshot"}</button>
            </div>
          </form>
        ) : (
          <form onSubmit={scan}>
            <p className="snapshot-note">Select up to {BULK_FILE_LIMIT} JSON policies (1 MiB each, 10 MiB total). Each file is validated independently; invalid and duplicate uploads remain in the results with a reason.</p>
            <p className="muted file-name">{bulkUploads.length ? `${bulkUploads.length} file(s) selected` : "No policy files selected"}</p>
            {bulkUploads.length > 0 && <ul className="bulk-file-list">{bulkUploads.map((file, index) => (
              <li key={`${file.filename}-${index}`}><strong>{file.filename}</strong><span>{formatBytes(file.size_bytes)}</span>{file.client_error && <span className="error-text">{file.client_error}</span>}{file.size_bytes > BULK_FILE_SIZE_LIMIT && <span className="error-text">Exceeds per-file limit; retained as a failed result.</span>}</li>
            ))}</ul>}
            <ExclusionsPicker
              fileName={exclusionsFileName}
              inputRef={exclusionsInput}
              onChange={loadExclusionsFile}
              onClear={clearExclusions}
            />
            <p className="muted exclusions-help">The same YAML exclusions configuration is applied to each valid policy.</p>
            <div className="form-footer">
              <p className="muted">Results retain each source filename. No AWS account is accessed.</p>
              <button type="submit" disabled={busy || bulkBusy || !bulkUploads.length || bulkUploads.length > BULK_FILE_LIMIT || bulkPolicyContentSize(bulkUploads) > BULK_TOTAL_SIZE_LIMIT}>{busy || bulkBusy ? "Analyzing policies…" : "Analyze policy batch"}</button>
            </div>
          </form>
        )}
      </section>

      {error && <section className="message error" role="alert"><strong>Scan failed</strong><p>{error}</p></section>}

      {dashboardModel && <AssessmentDashboard model={dashboardModel} onNavigateToFinding={() => setSeverityFilter("all")} />}

      <ScanHistory
        currentAssessment={activeResult}
        currentMode={mode}
        savedAssessmentId={savedAssessmentIds[mode] || ""}
        historyItems={historyItems}
        busy={historyBusy}
        error={historyError}
        message={historyMessage}
        historicalAssessment={historicalAssessment}
        selection={historySelection}
        comparison={historyComparison}
        onSave={saveCurrentAssessment}
        onRefresh={refreshHistory}
        onOpen={openHistoricalAssessment}
        onCompare={compareHistoricalAssessments}
        onSelect={(id) => {
          setHistorySelection((current) => current.includes(id)
            ? current.filter((item) => item !== id)
            : current.length < 2 ? [...current, id] : [current[1], id]);
          setHistoryComparison(null);
        }}
        onDelete={removeHistoricalAssessment}
        onClear={removeAllHistory}
        onCloseHistorical={() => setHistoricalAssessment(null)}
        onDownloadHistoricalJson={(record) => downloadBlob(
          new Blob([JSON.stringify(record.result, null, 2)], { type: "application/json" }),
          `${safeFilename(record.name)}-assessment.json`,
        )}
      />

      {activeResult && mode === "single" && (
        <SingleResults
          result={result}
          snapshot={scanSnapshot}
          exclusionsFileName={exclusionsFileName}
          severityFilter={severityFilter}
          setSeverityFilter={setSeverityFilter}
          onDownloadJson={downloadJsonReport}
          onDownloadHtml={downloadHtmlReport}
          htmlBusy={htmlBusy}
          htmlError={htmlError}
          remediation={remediation}
          remediationError={remediationError}
          remediationBusy={remediationBusy}
          remediationApproved={remediationApproved}
          onGenerateRemediation={generateRemediation}
          onApproveRemediation={setRemediationApproved}
          onDownloadRemediation={downloadRemediation}
        />
      )}
      {activeResult && mode === "account" && (
        <AccountResults
          result={accountResult}
          snapshot={accountSnapshot}
          severityFilter={severityFilter}
          setSeverityFilter={setSeverityFilter}
          onDownloadJson={downloadJsonReport}
          onDownloadHtml={downloadHtmlReport}
          htmlBusy={htmlBusy}
          htmlError={htmlError}
          hasSuccessfulScan={hasSuccessfulScan}
          remediationTarget={accountRemediationTarget}
          remediation={accountRemediation}
          remediationError={accountRemediationError}
          remediationBusy={accountRemediationBusy}
          remediationApproved={accountRemediationApproved}
          onSelectFinding={selectAccountFinding}
          onGenerateRemediation={generateAccountRemediation}
          onApproveRemediation={setAccountRemediationApproved}
          onDownloadRemediation={downloadAccountRemediation}
        />
      )}
      {activeResult && mode === "bulk" && (
        <BulkResults
          result={bulkResult}
          severityFilter={severityFilter}
          setSeverityFilter={setSeverityFilter}
          policyFilter={bulkPolicyFilter}
          setPolicyFilter={setBulkPolicyFilter}
          principalFilter={bulkPrincipalFilter}
          setPrincipalFilter={setBulkPrincipalFilter}
          actionFilter={bulkActionFilter}
          setActionFilter={setBulkActionFilter}
          onDownloadJson={downloadJsonReport}
          onDownloadHtml={downloadHtmlReport}
          htmlBusy={htmlBusy}
          htmlError={htmlError}
          hasSuccessfulScan={hasSuccessfulScan}
          snapshot={bulkSnapshot}
        />
      )}
    </main>
  );
}

function ScanHistory({ currentAssessment, currentMode, savedAssessmentId, historyItems, busy, error, message, historicalAssessment, selection, comparison, onSave, onRefresh, onOpen, onCompare, onSelect, onDelete, onClear, onCloseHistorical, onDownloadHistoricalJson }) {
  const currentType = { single: "single_policy", bulk: "bulk_policy", account: "account_snapshot" }[currentMode];
  return (
    <section className="panel scan-history" aria-labelledby="history-heading">
      <div className="section-heading history-heading">
        <div><p className="eyebrow">LOCAL SQLITE · THIS DEVICE</p><h2 id="history-heading">Assessment history</h2></div>
        <div className="history-actions">
          <button type="button" onClick={onSave} disabled={!currentAssessment || busy || Boolean(savedAssessmentId)}>{busy ? "Working…" : savedAssessmentId ? "Current assessment saved" : "Save current assessment"}</button>
          <button className="secondary" type="button" onClick={onRefresh} disabled={busy}>Refresh</button>
          <button className="text-button" type="button" onClick={onClear} disabled={busy || !historyItems.length}>Clear history</button>
        </div>
      </div>
      <p className="muted">Saved results stay in the local SQLite database. Raw policy documents and exact statement excerpts are not retained. History keeps at most 100 assessments; clear or delete records here at any time.</p>
      {error && <section className="message error" role="alert"><strong>History action failed</strong><p>{error}</p></section>}
      {message && <p className="history-message" role="status">{message}</p>}
      <div className="history-toolbar">
        <p className="muted">Select two saved assessments to compare their findings.</p>
        <button className="secondary" type="button" onClick={onCompare} disabled={busy || selection.length !== 2}>Compare selected ({selection.length}/2)</button>
      </div>
      {historyItems.length === 0 ? <div className="message">No saved assessments yet. Run a scan, then save its results here.</div> : (
        <div className="history-list">
          {historyItems.map((item) => (
            <article className="history-row" key={item.assessment_id}>
              <label className="history-select"><input type="checkbox" checked={selection.includes(item.assessment_id)} onChange={() => onSelect(item.assessment_id)} disabled={busy || (!selection.includes(item.assessment_id) && selection.length >= 2)} aria-label={`Select ${item.name} for comparison`} /></label>
              <div className="history-record">
                <strong>{item.name}</strong>
                <span>{historyTypeLabel(item.assessment_type)} · {new Date(item.created_at).toLocaleString()}</span>
                <span>{item.policy_count} policies · {item.total_findings} finding matches · {item.status}</span>
                <span className="history-severities">{Object.entries(item.severity_distribution || {}).map(([level, count]) => `${level}: ${count}`).join(" · ") || "No findings"}</span>
              </div>
              <div className="history-row-actions">
                <button className="secondary" type="button" onClick={() => onOpen(item.assessment_id)} disabled={busy}>Open</button>
                <button className="text-button danger-text" type="button" onClick={() => onDelete(item.assessment_id)} disabled={busy}>Delete</button>
              </div>
            </article>
          ))}
        </div>
      )}
      {comparison && <HistoryComparison comparison={comparison} />}
      {historicalAssessment && <HistoricalAssessment record={historicalAssessment} onClose={onCloseHistorical} onDownload={onDownloadHistoricalJson} />}
    </section>
  );
}

function historyTypeLabel(type) {
  return ({ single_policy: "Single policy", bulk_policy: "Bulk policies", account_snapshot: "Account snapshot" })[type] || type;
}

function HistoryComparison({ comparison }) {
  const { comparison: result, first, second } = comparison;
  const sections = [
    ["New findings", result.new_findings],
    ["No longer detected", result.resolved_findings],
    ["Still detected", result.remaining_findings],
    ["Severity changes", result.severity_changes],
    ["Policy/principal moved or renamed", result.moved_or_renamed_findings],
  ];
  return (
    <section className="history-comparison" aria-labelledby="history-comparison-heading">
      <div className="section-heading"><div><p className="eyebrow">COMPARISON</p><h3 id="history-comparison-heading">{first.name} → {second.name}</h3></div></div>
      <p className="muted">Matching prefers the same category, action and policy/principal identity. If identity changes but the category and action remain, the finding is reported as moved or renamed rather than resolved.</p>
      <div className="history-deltas">
        <SummaryCard label="New" value={result.summary.new} severity={result.summary.new ? "high" : undefined} />
        <SummaryCard label="Resolved by comparison" value={result.summary.resolved} />
        <SummaryCard label="Remaining" value={result.summary.remaining} />
        <SummaryCard label="Severity changed" value={result.summary.severity_changed} />
        <SummaryCard label="Moved or renamed" value={result.summary.moved_or_renamed} />
        <SummaryCard label="Affected policies · before → after" value={`${result.affected_policies.before} → ${result.affected_policies.after}`} detail={`Change ${result.affected_policies.delta >= 0 ? "+" : ""}${result.affected_policies.delta}`} />
        <SummaryCard label="Affected principals · before → after" value={`${result.affected_principals.before} → ${result.affected_principals.after}`} detail={`Change ${result.affected_principals.delta >= 0 ? "+" : ""}${result.affected_principals.delta}`} />
      </div>
      {sections.map(([title, entries]) => <details className="history-diff-list" key={title}><summary>{title} ({entries.length})</summary>{entries.length ? <ul>{entries.map((entry, index) => <li key={`${entry.category}-${entry.item}-${index}`}>
        {entry.before ? <><strong>Before:</strong> {entry.before.category} · {entry.before.item || entry.before.item_type} · {entry.before.severity} · {entry.before.policy || "policy unknown"} → <strong>After:</strong> {entry.after.category} · {entry.after.item || entry.after.item_type} · {entry.after.severity} · {entry.after.policy || "policy unknown"}</> : <>{entry.category} · {entry.item || entry.item_type} · {entry.severity} · {entry.policy || "policy unknown"}{entry.principal?.length ? ` · ${entry.principal.join(", ")}` : ""}</>}
      </li>)}</ul> : <p className="muted">None</p>}</details>)}
    </section>
  );
}

function HistoricalAssessment({ record, onClose, onDownload }) {
  const findings = historicalFindings(record);
  return (
    <section className="historical-assessment" aria-labelledby="historical-assessment-heading">
      <div className="section-heading"><div><p className="eyebrow">SAVED RESULT · READ ONLY</p><h3 id="historical-assessment-heading">{record.name}</h3><p className="muted">{historyTypeLabel(record.assessment_type)} · {new Date(record.created_at).toLocaleString()}</p></div><div className="history-row-actions"><button className="secondary" type="button" onClick={() => onDownload(record)}>Download saved JSON</button><button className="text-button" type="button" onClick={onClose}>Close</button></div></div>
      <div className="summary-grid">
        <SummaryCard label="Policies analyzed" value={record.policy_count} />
        <SummaryCard label="Finding matches" value={record.total_findings} />
        {Object.entries(record.severity_distribution || {}).map(([level, count]) => <SummaryCard key={level} label={`${level} matches`} value={count} severity={level} />)}
      </div>
      <p className="muted">Historical results reopen from saved assessment data and do not rerun the scan. Original policy files and exact statement text were not stored, so HTML regeneration and remediation proposals from this history record are unavailable.</p>
      {findings.length ? <div className="finding-list">{findings.map((finding, index) => <FindingCard key={`${finding.category}-${finding.policy_filename}-${index}`} finding={finding} detailId={findingDetailId(`history-${record.assessment_id}`, `${finding.category}-${index}`)} />)}</div> : <div className="message">This saved assessment has no findings.</div>}
      {record.assessment_type === "bulk_policy" && record.result.policies.some((policy) => policy.status === "failed") && <section className="message"><strong>Files not analyzed</strong><ul>{record.result.policies.filter((policy) => policy.status === "failed").map((policy) => <li key={policy.upload_id}>{policy.filename}: {policy.error}</li>)}</ul></section>}
    </section>
  );
}

function historicalFindings(record) {
  const { assessment_type: type, result } = record;
  if (type === "single_policy") {
    return (result.findings || []).map((finding) => ({ ...finding, policy_filename: result.policy?.name || record.name }));
  }
  if (type === "bulk_policy") {
    return (result.policies || []).filter((policy) => policy.status === "analysed").flatMap((policy) => (policy.assessment?.findings || []).map((finding) => ({
      ...finding, policy_filename: policy.filename, policy_upload_id: policy.upload_id,
      policy_name: policy.policy_name, principals: policy.principals || [],
    })));
  }
  return (result.policies || []).flatMap((policy) => (policy.assessment?.findings || []).map((finding) => ({
    ...finding, policy_filename: policy.name, attached_to: policy.attached_to || [],
    principals: [...(policy.attached_to || []), ...(policy.inherited_by || [])].map((principal) => `${principal.type}: ${principal.name}`),
  })));
}

function ExclusionsPicker({ fileName, inputRef, onChange, onClear }) {
  return (
    <div className="exclusions-upload">
      <label className="file-picker">Choose exclusions YAML<input ref={inputRef} type="file" accept=".yml,.yaml,application/yaml,text/yaml" onChange={onChange} /></label>
      <span className="muted">{fileName || "Optional .yml or .yaml file"}</span>
      {fileName && <button className="text-button" type="button" onClick={onClear}>Clear exclusions</button>}
    </div>
  );
}

function SingleResults({ result, snapshot, exclusionsFileName, severityFilter, setSeverityFilter, onDownloadJson, onDownloadHtml, htmlBusy, htmlError, remediation, remediationError, remediationBusy, remediationApproved, onGenerateRemediation, onApproveRemediation, onDownloadRemediation }) {
  const visibleFindings = result.findings.filter((finding) => severityFilter === "all" || finding.severity === severityFilter);
  return (
    <section className="results" aria-live="polite">
      <ResultsHeading title={result.policy.name} severityFilter={severityFilter} setSeverityFilter={setSeverityFilter} onDownloadJson={onDownloadJson} onDownloadHtml={onDownloadHtml} htmlBusy={htmlBusy} />
      {snapshot?.exclusions_yaml !== null && snapshot && <p className="exclusions-applied">Exclusions from <strong>{snapshot.exclusions_file_name || exclusionsFileName || "the selected YAML file"}</strong> were applied to this scan.</p>}
      {htmlError && <ReportError message={htmlError} />}
      {result.findings.length === 0 ? <div className="message">No catalogued risks were detected.</div> : visibleFindings.length === 0 ? <div className="message">No findings match this risk level.</div> : (
        <div className="finding-list">{visibleFindings.map((finding) => <FindingCard finding={finding} detailId={findingDetailId("single", finding.category)} key={finding.category} />)}</div>
      )}
      {result.analysis_notes.length > 0 && <AnalysisNotes notes={result.analysis_notes} />}
      <RemediationPanel
        proposal={remediation}
        error={remediationError}
        busy={remediationBusy}
        approved={remediationApproved}
        onGenerate={onGenerateRemediation}
        onApprove={onApproveRemediation}
        onDownload={onDownloadRemediation}
      />
      <p className="disclaimer">An empty result is not a safety verdict. Review the report limitations and evaluate the complete AWS authorization context.</p>
    </section>
  );
}

function RemediationPanel({ proposal, error, busy, approved, onGenerate, onApprove, onDownload }) {
  return (
    <section className="panel remediation-panel" aria-labelledby="remediation-heading">
      <div className="section-heading">
        <div><p className="eyebrow">REVIEW ONLY · NO AWS CHANGES</p><h2 id="remediation-heading">Policy Remediation</h2></div>
        {!proposal && <button type="button" onClick={onGenerate} disabled={busy}>{busy ? "Preparing proposal…" : "Generate remediation proposal"}</button>}
      </div>
      <p className="muted">The assessor cannot infer workload requirements from findings alone. It will not guess replacement actions or resource ARNs, and it never applies a policy to AWS.</p>
      {error && <section className="message error" role="alert"><strong>Remediation failed</strong><p>{error}</p></section>}
      {proposal && <>
        <div className="proposal-status"><strong>Status:</strong> <span className={`proposal-label ${proposal.status}`}>{statusLabel(proposal.status)}</span></div>
        <p className="muted">{proposal.message}</p>
        <div className="policy-comparison">
          <div><h3>Original policy</h3><pre>{JSON.stringify(proposal.original_policy, null, 2)}</pre></div>
          <div><h3>Proposed policy</h3><pre>{JSON.stringify(proposal.proposed_policy, null, 2)}</pre></div>
        </div>
        <div className="proposal-summary">
          <p><strong>Validation:</strong> {proposal.validation?.valid ? "Structure valid; no expansion detected" : "Validation failed"}. This does not prove effective permissions or policy safety.</p>
          <p><strong>Findings addressed:</strong> {proposal.findings_addressed?.length || 0}</p>
          <p><strong>Permissions added:</strong> {proposal.comparison?.added_permissions?.length ? proposal.comparison.added_permissions.join(", ") : "None"}</p>
          <p><strong>Permissions removed:</strong> {proposal.comparison?.removed_permissions?.length ? proposal.comparison.removed_permissions.join(", ") : "None"}</p>
          <p><strong>Modified statements:</strong> {proposal.comparison?.modified_statements?.length ? JSON.stringify(proposal.comparison.modified_statements) : "None"}</p>
          <p><strong>Resource scope changes:</strong> {proposal.comparison?.resource_scope_changes?.length ? JSON.stringify(proposal.comparison.resource_scope_changes) : "None"}</p>
          <p><strong>Items requiring manual review:</strong> {proposal.findings_requiring_manual_review?.length || 0}</p>
          <p><strong>Remaining findings:</strong> {proposal.validation?.remaining_findings?.length || 0}</p>
        </div>
        <h3>Remaining findings after this proposal</h3>
        {proposal.validation?.remaining_findings?.length ? <ul className="remaining-finding-list">{proposal.validation.remaining_findings.map((finding, index) => (
          <li key={`${finding.category}-${index}`}><span className={`badge ${finding.severity}`}>{finding.severity}</span> <strong>{finding.category}</strong> — {(finding.items || []).join(", ") || "No items listed"}</li>
        ))}</ul> : <p className="muted">No catalogued findings remain in the detector output. This is not a policy-safety verdict.</p>}
        <h3>Suggested review items</h3>
        {proposal.findings_requiring_manual_review?.length ? <ul className="recommendation-list">{proposal.findings_requiring_manual_review.map((item) => (
          <li key={item.id}><span className={`proposal-label ${item.status}`}>{statusLabel(item.status)}</span><strong>{item.title || item.category || "Permission review"}</strong><p>{item.explanation}</p><p className="muted">Suggested direction: {item.suggestion}</p></li>
        ))}</ul> : <p className="muted">No manual review items were generated from the current findings.</p>}
        {proposal.unsupported_constructs?.length > 0 && <p className="message">Unsupported constructs: {proposal.unsupported_constructs.join(", ")}</p>}
        {proposal.validation?.analysis_notes?.length > 0 && <div className="message"><strong>Analysis limitations</strong><ul>{proposal.validation.analysis_notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}</ul></div>}
        {proposal.validation?.errors?.length > 0 && <ul className="error-list">{proposal.validation.errors.map((item) => <li key={item}>{item}</li>)}</ul>}
        <label className="approval-check"><input type="checkbox" checked={approved} onChange={(event) => onApprove(event.target.checked)} disabled={!proposal.validation?.valid} /> I reviewed this proposal and understand it is only a local policy document.</label>
        <button type="button" onClick={onDownload} disabled={!approved || !proposal.validation?.valid}>Download Remediated Policy</button>
      </>}
    </section>
  );
}

function statusLabel(status) {
  return ({
    automatically_proposed: "Automatically proposed",
    requires_manual_review: "Requires manual review",
    not_remediable_automatically: "Not remediable automatically",
  })[status] || status;
}

function AccountResults({ result, snapshot, severityFilter, setSeverityFilter, onDownloadJson, onDownloadHtml, htmlBusy, htmlError, hasSuccessfulScan, remediationTarget, remediation, remediationError, remediationBusy, remediationApproved, onSelectFinding, onGenerateRemediation, onApproveRemediation, onDownloadRemediation }) {
  const policiesWithFindings = result.policies.filter((policy) => policy.assessment.findings.length > 0).length;
  const selectedPolicy = result.policies.find((policy) => policy.assessment_key === remediationTarget?.policy_key);
  const selectedFinding = selectedPolicy?.assessment.findings.find((finding) => finding.category === remediationTarget?.finding_category);
  return (
    <section className="results" aria-live="polite">
      <ResultsHeading title="Account snapshot assessment" severityFilter={severityFilter} setSeverityFilter={setSeverityFilter} onDownloadJson={onDownloadJson} onDownloadHtml={onDownloadHtml} htmlBusy={htmlBusy} hasSuccessfulScan={hasSuccessfulScan} />
      <p className="snapshot-note result-snapshot">Analyzed snapshot: <strong>{snapshot.input_file_name || "authorization-details JSON"}</strong>. No AWS connection was made.</p>
      {snapshot.exclusions_yaml !== null && <p className="exclusions-applied">Exclusions from <strong>{snapshot.exclusions_file_name || "the selected YAML file"}</strong> were applied to this scan.</p>}
      {htmlError && <ReportError message={htmlError} />}
      <p className="muted">{policiesWithFindings} of {result.summary.policy_count} analyzed policies have findings.</p>
      {result.policies.length === 0 ? <div className="message">No included managed, inline, or trust policies were found.</div> : (
        <div className="finding-list account-policy-list">
          {result.policies.map((policy, index) => {
            const visibleFindings = policy.assessment.findings.filter((finding) => severityFilter === "all" || finding.severity === severityFilter);
            const principals = policy.attached_to || [];
            const inheritedBy = policy.inherited_by || [];
            return (
              <article className="panel finding account-policy" key={`${policy.source}-${policy.name}-${index}`}>
                <div className="finding-title"><div><p className="eyebrow">{policy.source} policy</p><h3>{policy.name}</h3></div><span className="policy-finding-count">{policy.assessment.findings.length ? `${policy.assessment.findings.length} finding categories` : "No catalogued findings"}</span></div>
                <p className="principal-context"><strong>Attached to:</strong> {principals.length ? principals.map((principal) => `${principal.type}: ${principal.name}`).join(", ") : "No included principal attachment"}</p>
                {inheritedBy.length > 0 && <p className="principal-context"><strong>Inherited by:</strong> {inheritedBy.map((principal) => `${principal.type}: ${principal.name}`).join(", ")}</p>}
                {visibleFindings.length > 0 ? <div className="finding-list">{visibleFindings.map((finding) => <FindingCard
                  finding={{ ...finding, attached_to: principals }}
                  detailId={findingDetailId(`account-${index}`, finding.category)}
                  key={finding.category}
                  remediationSelected={policy.assessment_key === remediationTarget?.policy_key && finding.category === remediationTarget?.finding_category}
                  onReviewRemediation={() => onSelectFinding({
                    policy_key: policy.assessment_key,
                    policy_name: policy.name,
                    policy_source: policy.source,
                    finding_category: finding.category,
                    finding_severity: finding.severity,
                    finding_items: finding.items,
                    statement_numbers: finding.statement_numbers || [],
                  })}
                />)}</div> : policy.assessment.findings.length > 0 ? <p className="muted">No findings match this risk level.</p> : null}
                {policy.assessment.analysis_notes.length > 0 && <AnalysisNotes notes={policy.assessment.analysis_notes} />}
              </article>
            );
          })}
        </div>
      )}
      {selectedPolicy && selectedFinding && <>
        <section className="message selected-remediation-context" aria-live="polite">
          <p className="eyebrow">SELECTED ACCOUNT FINDING</p>
          <h3>{selectedFinding.category} · {selectedPolicy.name}</h3>
          <p><strong>Policy source:</strong> {selectedPolicy.source}; <strong>policy ID:</strong> {selectedPolicy.policy_id || "not assigned"}</p>
          <p><strong>Associated statement:</strong> {selectedFinding.statement_numbers?.length ? selectedFinding.statement_numbers.join(", ") : "Could not be confidently resolved; the proposal will review the complete policy document."}</p>
          <p><strong>Principal scope:</strong> {[...(selectedPolicy.attached_to || []), ...(selectedPolicy.inherited_by || [])].map((principal) => `${principal.type}: ${principal.name}`).join(", ") || "No principal attachment recorded"}</p>
          <p className="muted">The proposal uses this policy record and its exact source document. Managed policies can apply to all listed attachments; inline and trust policies remain tied to their selected record.</p>
        </section>
        <RemediationPanel
          proposal={remediation}
          error={remediationError}
          busy={remediationBusy}
          approved={remediationApproved}
          onGenerate={onGenerateRemediation}
          onApprove={onApproveRemediation}
          onDownload={onDownloadRemediation}
        />
      </>}
      <p className="disclaimer">Account results summarize the uploaded authorization-details snapshot. This tool does not calculate complete effective permissions; review report limitations before making security decisions.</p>
    </section>
  );
}

function BulkResults({ result, severityFilter, setSeverityFilter, policyFilter, setPolicyFilter, principalFilter, setPrincipalFilter, actionFilter, setActionFilter, onDownloadJson, onDownloadHtml, htmlBusy, htmlError, hasSuccessfulScan, snapshot }) {
  const analyzed = result.policies.filter((policy) => policy.status === "analysed");
  const principals = [...new Set(analyzed.flatMap((policy) => policy.principals || []))].sort();
  const flattened = analyzed.flatMap((policy) => policy.assessment.findings.map((finding) => ({
    ...finding,
    policy_filename: policy.filename,
    policy_upload_id: policy.upload_id,
    policy_name: policy.policy_name,
    principals: policy.principals || [],
  })));
  const query = actionFilter.trim().toLowerCase();
  const visibleFindings = flattened.filter((finding) => {
    if (severityFilter !== "all" && finding.severity !== severityFilter) return false;
    if (policyFilter !== "all" && finding.policy_upload_id !== policyFilter) return false;
    if (principalFilter !== "all" && !finding.principals.includes(principalFilter)) return false;
    if (query && !finding.items.some((item) => item.toLowerCase().includes(query))) return false;
    return true;
  });
  const policiesWithFindings = analyzed.filter((policy) => policy.assessment.findings.length > 0).length;
  return (
    <section className="results" aria-live="polite">
      <ResultsHeading title="Bulk policy assessment" severityFilter={severityFilter} setSeverityFilter={setSeverityFilter} onDownloadJson={onDownloadJson} onDownloadHtml={onDownloadHtml} htmlBusy={htmlBusy} hasSuccessfulScan={hasSuccessfulScan} />
      {snapshot?.exclusions_yaml !== null && <p className="exclusions-applied">Exclusions from <strong>{snapshot.exclusions_file_name || "the selected YAML file"}</strong> were applied to this batch.</p>}
      {htmlError && <ReportError message={htmlError} />}
      <p className="muted">{result.summary.policies_analysed} of {result.summary.policies_uploaded} files analyzed; {result.summary.policies_failed} failed; {policiesWithFindings} analyzed policies have findings.</p>
      <div className="bulk-filters panel">
        <label>Severity<select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option value="all">All severities</option>{["critical", "high", "medium", "low"].map((level) => <option key={level} value={level}>{level[0].toUpperCase() + level.slice(1)}</option>)}</select></label>
        <label>Policy filename<select value={policyFilter} onChange={(event) => setPolicyFilter(event.target.value)}><option value="all">All files</option>{result.policies.map((policy) => <option key={policy.upload_id} value={policy.upload_id}>{policy.filename} ({policy.upload_id})</option>)}</select></label>
        <label>Principal<select value={principalFilter} onChange={(event) => setPrincipalFilter(event.target.value)}><option value="all">All principals</option>{principals.map((principal) => <option key={principal} value={principal}>{principal}</option>)}</select></label>
        <label>AWS service or action<input type="search" value={actionFilter} onChange={(event) => setActionFilter(event.target.value)} placeholder="e.g. s3 or s3:GetObject" /></label>
      </div>
      {result.policies.some((policy) => policy.status === "failed") && <section className="message bulk-failures"><strong>Files not analyzed</strong><ul>{result.policies.filter((policy) => policy.status === "failed").map((policy) => <li key={policy.upload_id}><strong>{policy.filename}</strong> · {policy.failure_code}: {policy.error}</li>)}</ul></section>}
      {visibleFindings.length ? <div className="finding-list">{visibleFindings.map((finding, index) => <FindingCard finding={finding} detailId={findingDetailId(finding.policy_upload_id || finding.policy_filename, finding.category)} key={`${finding.policy_filename}-${finding.category}-${index}`} />)}</div> : <div className="message">No findings match the selected filters.</div>}
      <p className="disclaimer">Each valid uploaded policy was assessed independently. Findings are rule-based indicators, and the report is not a complete AWS IAM effective-permissions evaluation.</p>
    </section>
  );
}

function AssessmentDashboard({ model, onNavigateToFinding }) {
  const [severity, setSeverity] = useState("all");
  const [policy, setPolicy] = useState("all");
  const [category, setCategory] = useState("all");
  const filteredRows = filterDashboardRows(model.rows, { severity, policy, category });
  const policies = [...new Set(model.rows.map((row) => row.policy))].sort((left, right) => left.localeCompare(right));
  const categories = [...new Set(model.rows.map((row) => row.category))].sort((left, right) => left.localeCompare(right));

  return (
    <section className="assessment-dashboard panel" aria-labelledby="dashboard-heading" aria-live="polite">
      <div className="dashboard-heading">
        <div><p className="eyebrow">CURRENT ASSESSMENT</p><h2 id="dashboard-heading">Security dashboard</h2></div>
        <p className="dashboard-basis">Live summary from the current {model.mode === "bulk" ? "multi-policy" : model.mode === "account" ? "account snapshot" : "single-policy"} assessment.</p>
      </div>

      <div className="dashboard-metrics">
        <SummaryCard label="Policies scanned" value={model.policiesScanned} />
        <SummaryCard label="Category matches" value={model.totalFindings} detail="An action can match more than one category." />
        <SummaryCard label="Unique IAM actions" value={model.uniqueActionCount} />
        {[["high", "High-risk matches"], ["medium", "Medium-risk matches"], ["low", "Low-risk matches"]]
          .map(([level, label]) => <SummaryCard key={level} label={label} value={model.severityCounts[level]} severity={level} />)}
        {model.severityCounts.critical > 0 && <SummaryCard label="Critical matches" value={model.severityCounts.critical} severity="critical" />}
      </div>
      <p className="dashboard-note">Category matches are rule matches, not unique vulnerabilities. Counts come from the findings in this assessment; this view does not calculate effective AWS permissions.</p>
      {(model.mode === "bulk" && model.failedPolicies > 0) && <p className="muted">{model.failedPolicies} uploaded policy file(s) could not be analyzed.</p>}

      <div className="dashboard-charts">
        <DashboardBarChart title="Findings by severity" entries={[
          { label: "Critical", count: model.severityCounts.critical, tone: "critical" },
          { label: "High", count: model.severityCounts.high, tone: "high" },
          { label: "Medium", count: model.severityCounts.medium, tone: "medium" },
          { label: "Low", count: model.severityCounts.low, tone: "low" },
        ]} />
        <DashboardBarChart title="Risk categories" entries={model.categoryCounts.map((entry) => ({ ...entry, tone: "category" }))} emptyText="No risk categories were detected." />
      </div>

      <div className="dashboard-findings-heading">
        <div><h3>Findings</h3><p className="muted">Select a risk category to open its explanation and evidence.</p></div>
        <span className="dashboard-visible-count">{filteredRows.length} of {model.rows.length} categories</span>
      </div>
      <div className="dashboard-filters">
        <label>Severity<select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option>{["critical", "high", "medium", "low"].map((level) => <option key={level} value={level}>{level[0].toUpperCase() + level.slice(1)}</option>)}</select></label>
        <label>Policy<select value={policy} onChange={(event) => setPolicy(event.target.value)}><option value="all">All policies</option>{policies.map((name) => <option key={name} value={name}>{name}</option>)}</select></label>
        <label>Risk category<select value={category} onChange={(event) => setCategory(event.target.value)}><option value="all">All categories</option>{categories.map((name) => <option key={name} value={name}>{name}</option>)}</select></label>
      </div>
      {filteredRows.length ? (
        <div className="dashboard-table-wrap">
          <table className="dashboard-table">
            <thead><tr><th>Risk category</th><th>Severity</th>{model.mode !== "single" && <th>Affected policy</th>}{model.mode === "account" && <th>Affected principal</th>}<th>Relevant IAM actions</th><th>Remediation status</th></tr></thead>
            <tbody>{filteredRows.map((row) => <tr key={row.id}>
              <td><a className="dashboard-finding-link" href={`#${row.detailId}`} onClick={(event) => {
                event.preventDefault();
                onNavigateToFinding();
                window.requestAnimationFrame(() => {
                  const detail = document.getElementById(row.detailId);
                  if (detail) {
                    detail.focus({ preventScroll: true });
                    detail.scrollIntoView({ block: "center" });
                  }
                });
              }}>{row.category}</a></td>
              <td><span className={`badge ${row.severity}`}>{row.severity}</span></td>
              {model.mode !== "single" && <td>{row.policy}</td>}
              {model.mode === "account" && <td>{row.principal}</td>}
              <td>{row.actions.length ? <details className="dashboard-action-list"><summary>{row.actions.length} {row.itemType}</summary><ul>{row.actions.map((action) => <li key={action}><code>{action}</code></li>)}</ul></details> : "—"}</td>
              <td>{row.remediationStatus || "—"}</td>
            </tr>)}</tbody>
          </table>
        </div>
      ) : <div className="dashboard-empty" role="status">{model.totalFindings === 0 ? "No findings were returned for this assessment." : "No findings match the selected filters."}</div>}
    </section>
  );
}

function DashboardBarChart({ title, entries, emptyText = "No findings were returned." }) {
  const shownEntries = entries.slice(0, 6);
  const maximum = Math.max(1, ...shownEntries.map((entry) => entry.count));
  return (
    <section className="dashboard-chart" aria-label={title}>
      <h3>{title}</h3>
      {shownEntries.length ? <ul>{shownEntries.map((entry) => (
        <li key={entry.label}>
          <div className="chart-label"><span>{entry.label}</span><strong>{entry.count}</strong></div>
          <div className="chart-track" aria-hidden="true"><span className={`chart-bar ${entry.tone || "category"}`} style={{ width: `${Math.max(entry.count ? 3 : 0, entry.count / maximum * 100)}%` }} /></div>
        </li>
      ))}</ul> : <p className="dashboard-empty chart-empty">{emptyText}</p>}
    </section>
  );
}

function ResultsHeading({ title, severityFilter, setSeverityFilter, onDownloadJson, onDownloadHtml, htmlBusy, hasSuccessfulScan = true }) {
  return (
    <div className="section-heading results-heading">
      <div><p className="eyebrow">ASSESSMENT</p><h2>{title}</h2></div>
      <div className="result-actions">
        <label className="filter-label">Risk level
          <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
            <option value="all">All findings</option>
            {["critical", "high", "medium", "low"].map((level) => <option value={level} key={level}>{level[0].toUpperCase() + level.slice(1)}</option>)}
          </select>
        </label>
        <button className="secondary" type="button" onClick={onDownloadJson} disabled={!hasSuccessfulScan}>Download JSON</button>
        <button className="secondary" type="button" onClick={onDownloadHtml} disabled={!hasSuccessfulScan || htmlBusy}>{htmlBusy ? "Preparing HTML…" : "Download HTML report"}</button>
      </div>
    </div>
  );
}

function FindingCard({ finding, detailId, onReviewRemediation, remediationSelected = false }) {
  const statements = finding.affected_statements || [];
  const actions = (finding.items || []).filter((item) => finding.item_type === "actions");
  const resources = finding.affected_resources || [...new Set(statements.flatMap(({ statement }) => {
    const resource = statement?.Resource;
    return Array.isArray(resource) ? resource : typeof resource === "string" ? [resource] : [];
  }))];
  return (
    <article id={detailId} className="finding finding-detail" tabIndex="-1">
      <div className="finding-title"><h3>{finding.title || finding.category || "Security finding"}</h3><span className={`badge ${finding.severity || "low"}`}>{finding.severity || "Severity unavailable"}</span></div>
      <p className="finding-category"><strong>Risk category:</strong> {finding.category || "Unknown category"}</p>
      {finding.policy_filename && <p className="principal-context"><strong>Source policy:</strong> {finding.policy_filename}{finding.policy_upload_id ? ` (${finding.policy_upload_id})` : ""}{finding.statement_numbers?.length ? ` · Statement ${finding.statement_numbers.join(", ")}` : " · statement association unresolved"}</p>}
      {finding.principals?.length > 0 && <p className="principal-context"><strong>Principal:</strong> {finding.principals.join(", ")}</p>}
      {finding.attached_to?.length > 0 && <p className="principal-context"><strong>Affected principal:</strong> {finding.attached_to.map((principal) => `${principal.type}: ${principal.name}`).join(", ")}</p>}
      <p><strong>Why this is risky:</strong> {finding.explanation || finding.trigger || "The detector matched a configured rule; category details are unavailable."}</p>
      <p className="muted"><strong>Potential impact:</strong> {finding.potential_impact || "Impact details are unavailable for this finding."}</p>
      <p className="remediation"><strong>Recommended corrective action:</strong> {finding.recommendation || "Review this permission against the documented workload requirement."}</p>
      <p className="finding-review-status"><strong>Remediation status:</strong> No proposal generated for this finding. Use Policy Remediation to check whether an evidence-supported proposal is possible; a person must review any proposal before use.</p>
      {actions.length > 0 && <section><h4>Detected IAM actions</h4><ul>{actions.map((item) => {
        const metadata = finding.action_metadata?.find((entry) => entry.action === item);
        return <li key={item}><code>{item}</code>{metadata?.aws_access_levels?.length ? <span className="muted"> — AWS access level: {metadata.aws_access_levels.join(", ")}</span> : null}</li>;
      })}</ul></section>}
      {finding.item_type !== "actions" && <p><strong>Affected {finding.item_type || "items"}:</strong> {(finding.items || []).join(", ") || "Not available"}</p>}
      {resources.length > 0 && <p><strong>Resources in matched statements:</strong> {resources.map((resource) => <code className="finding-resource" key={resource}>{resource}</code>)}</p>}
      {statements.length > 0 ? <details className="finding-statements"><summary>Matched policy statement{statements.length === 1 ? "" : "s"}</summary>{statements.map((entry) => <div key={entry.statement_number}><h4>Statement {entry.statement_number}</h4><pre>{JSON.stringify(entry.statement, null, 2)}</pre></div>)}</details> : <p className="muted">Exact statement association is unavailable for this finding.</p>}
      {finding.analysis_notes?.length > 0 && <section><h4>Related analysis notes</h4><ul>{finding.analysis_notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}</ul></section>}
      {onReviewRemediation && <button className={`secondary finding-remediation-button${remediationSelected ? " selected" : ""}`} type="button" aria-pressed={remediationSelected} onClick={onReviewRemediation}>{remediationSelected ? "Selected for remediation review" : "Review remediation for this finding"}</button>}
    </article>
  );
}

function SummaryCard({ label, value, severity, detail }) {
  return <article className={`summary-card${severity ? ` severity-${severity}` : ""}`}><span>{label}</span><strong>{value}</strong>{detail && <small>{detail}</small>}</article>;
}

function AnalysisNotes({ notes }) {
  return <div className="message"><strong>Analysis notes</strong><ul>{notes.map((note, index) => <li key={`${index}-${note}`}>{note}</li>)}</ul></div>;
}

function ReportError({ message }) {
  return <section className="message error" role="alert"><strong>HTML report failed</strong><p>{message}</p></section>;
}

async function postJson(endpoint, requestBody, fallback) {
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(requestBody),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(formatApiError(data.detail, fallback));
  return data;
}

async function getJson(endpoint, fallback) {
  const response = await fetch(endpoint);
  const data = await response.json();
  if (!response.ok) throw new Error(formatApiError(data.detail, fallback));
  return data;
}

async function deleteRequest(endpoint) {
  const response = await fetch(endpoint, { method: "DELETE" });
  const data = await response.json();
  if (!response.ok) throw new Error(formatApiError(data.detail, "The local history request failed."));
  return data;
}

function safeFilename(value) {
  return String(value || "assessment").replace(/[^a-z0-9._-]+/gi, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "assessment";
}

function formatApiError(detail, fallback) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((item) => item.msg || JSON.stringify(item)).join("; ");
  return fallback;
}

function getDownloadFilename(contentDisposition, fallback) {
  const encoded = contentDisposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  const regular = contentDisposition?.match(/filename="?([^";]+)"?/i)?.[1];
  let filename = regular;
  if (encoded) {
    try { filename = decodeURIComponent(encoded); } catch { filename = regular; }
  }
  return !filename || /[\\/\0-\x1f]/.test(filename) || !filename.toLowerCase().endsWith(".html") ? fallback : filename;
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function downloadPolicyProposal(proposal, exclusionsYaml) {
  const response = await fetch("/api/remediation/export", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      original_policy: proposal.original_policy,
      proposed_policy: proposal.proposed_policy,
      ...(exclusionsYaml !== null ? { exclusions_yaml: exclusionsYaml } : {}),
      user_approved: true,
    }),
  });
  if (!response.ok) {
    let detail = "The proposal could not be downloaded.";
    try { detail = formatApiError((await response.json()).detail, detail); } catch { /* use fallback */ }
    throw new Error(detail);
  }
  const blob = await response.blob();
  if (!blob.size) throw new Error("The server returned an empty policy file.");
  downloadBlob(blob, "iam-policy-proposal.json");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function bulkPolicyContentSize(uploads) {
  return uploads.reduce((sum, file) => sum + (file.filename.toLowerCase().endsWith(".json") && file.size_bytes <= BULK_FILE_SIZE_LIMIT ? file.size_bytes : 0), 0);
}

createRoot(document.getElementById("root")).render(<App />);
