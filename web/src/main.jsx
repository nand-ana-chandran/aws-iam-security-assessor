import React, { useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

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
  const [error, setError] = useState("");
  const [htmlError, setHtmlError] = useState("");
  const [exclusionsText, setExclusionsText] = useState(null);
  const [exclusionsFileName, setExclusionsFileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [htmlBusy, setHtmlBusy] = useState(false);
  const [severityFilter, setSeverityFilter] = useState("all");
  const exclusionsInput = useRef(null);

  async function scan(event) {
    event.preventDefault();
    setError("");
    setHtmlError("");
    setBusy(true);
    if (mode === "single") {
      setResult(null);
      setScanSnapshot(null);
    } else {
      setAccountResult(null);
      setAccountSnapshot(null);
    }
    try {
      if (mode === "single") {
        const policy = JSON.parse(policyText);
        const requestBody = exclusionsText === null
          ? policy
          : { policy, exclusions_yaml: exclusionsText };
        const data = await postJson("/api/scan", requestBody, "The policy could not be analyzed.");
        setResult(data);
        setScanSnapshot({ policy, exclusions_yaml: exclusionsText, exclusions_file_name: exclusionsFileName });
      } else {
        const authorizationDetails = JSON.parse(accountText);
        const requestBody = { authorization_details: authorizationDetails };
        if (exclusionsText !== null) requestBody.exclusions_yaml = exclusionsText;
        const data = await postJson("/api/scan/account", requestBody, "The account snapshot could not be analyzed.");
        setAccountResult(data);
        setAccountSnapshot({
          authorization_details: authorizationDetails,
          exclusions_yaml: exclusionsText,
          exclusions_file_name: exclusionsFileName,
          input_file_name: accountFileName,
        });
      }
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "Unexpected scan error.");
    } finally {
      setBusy(false);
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
    } catch {
      setError("Could not read the selected authorization-details file.");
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
    }
  }

  async function downloadHtmlReport() {
    const singleSnapshot = mode === "single" ? scanSnapshot : null;
    const accountInput = mode === "account" ? accountSnapshot : null;
    if (!singleSnapshot && !accountInput) return;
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
        fallbackFilename = "iam-policy-assessment.html";
      } else {
        endpoint = "/api/report/account/html";
        requestBody = { authorization_details: accountInput.authorization_details };
        if (accountInput.exclusions_yaml !== null) requestBody.exclusions_yaml = accountInput.exclusions_yaml;
        fallbackFilename = "iam-account-assessment.html";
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

  const activeResult = mode === "single" ? result : accountResult;
  const hasSuccessfulScan = mode === "single" ? Boolean(result && scanSnapshot) : Boolean(accountResult && accountSnapshot);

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
            <h2 id="scan-heading">{mode === "single" ? "IAM policy document" : "Account authorization details"}</h2>
          </div>
          <label className="mode-picker">Scan mode
            <select value={mode} onChange={(event) => { setMode(event.target.value); setError(""); setHtmlError(""); }}>
              <option value="single">Single Policy Scan</option>
              <option value="account">Account-Level Scan</option>
            </select>
          </label>
          {mode === "single" ? (
            <label className="file-picker">Choose JSON file<input type="file" accept=".json,application/json" onChange={loadPolicyFile} /></label>
          ) : (
            <label className="file-picker">Choose snapshot JSON<input type="file" accept=".json,application/json" onChange={loadAccountFile} /></label>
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
        ) : (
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
        )}
      </section>

      {error && <section className="message error" role="alert"><strong>Scan failed</strong><p>{error}</p></section>}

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
        />
      )}
    </main>
  );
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

function SingleResults({ result, snapshot, exclusionsFileName, severityFilter, setSeverityFilter, onDownloadJson, onDownloadHtml, htmlBusy, htmlError }) {
  const visibleFindings = result.findings.filter((finding) => severityFilter === "all" || finding.severity === severityFilter);
  return (
    <section className="results" aria-live="polite">
      <ResultsHeading title={result.policy.name} severityFilter={severityFilter} setSeverityFilter={setSeverityFilter} onDownloadJson={onDownloadJson} onDownloadHtml={onDownloadHtml} htmlBusy={htmlBusy} />
      {snapshot?.exclusions_yaml !== null && snapshot && <p className="exclusions-applied">Exclusions from <strong>{snapshot.exclusions_file_name || exclusionsFileName || "the selected YAML file"}</strong> were applied to this scan.</p>}
      {htmlError && <ReportError message={htmlError} />}
      <div className="summary-grid">
        <SummaryCard label="Risk categories" value={result.summary.risk_category_count} />
        <SummaryCard label="Category matches" value={result.summary.category_match_count ?? result.summary.indicator_count} />
        <SummaryCard label="Unique IAM actions" value={result.summary.unique_action_count ?? result.summary.indicator_count} />
        {Object.entries(result.summary.indicators_by_severity).map(([severity, count]) => <SummaryCard label={`${severity} category matches`} value={count} severity={severity} key={severity} />)}
      </div>
      {result.findings.length === 0 ? <div className="message">No catalogued risks were detected.</div> : visibleFindings.length === 0 ? <div className="message">No findings match this risk level.</div> : (
        <div className="finding-list">{visibleFindings.map((finding) => <FindingCard finding={finding} key={finding.category} />)}</div>
      )}
      {result.analysis_notes.length > 0 && <AnalysisNotes notes={result.analysis_notes} />}
      <p className="disclaimer">An empty result is not a safety verdict. Review the report limitations and evaluate the complete AWS authorization context.</p>
    </section>
  );
}

function AccountResults({ result, snapshot, severityFilter, setSeverityFilter, onDownloadJson, onDownloadHtml, htmlBusy, htmlError, hasSuccessfulScan }) {
  const policiesWithFindings = result.policies.filter((policy) => policy.assessment.findings.length > 0).length;
  return (
    <section className="results" aria-live="polite">
      <ResultsHeading title="Account snapshot assessment" severityFilter={severityFilter} setSeverityFilter={setSeverityFilter} onDownloadJson={onDownloadJson} onDownloadHtml={onDownloadHtml} htmlBusy={htmlBusy} hasSuccessfulScan={hasSuccessfulScan} />
      <p className="snapshot-note result-snapshot">Analyzed snapshot: <strong>{snapshot.input_file_name || "authorization-details JSON"}</strong>. No AWS connection was made.</p>
      {snapshot.exclusions_yaml !== null && <p className="exclusions-applied">Exclusions from <strong>{snapshot.exclusions_file_name || "the selected YAML file"}</strong> were applied to this scan.</p>}
      {htmlError && <ReportError message={htmlError} />}
      <div className="summary-grid">
        <SummaryCard label="Policies scanned" value={result.summary.policy_count} />
        <SummaryCard label="Policies with findings" value={policiesWithFindings} />
        <SummaryCard label="Category matches" value={result.summary.category_match_count ?? result.summary.indicator_count} />
        <SummaryCard label="Unique IAM actions" value={result.summary.unique_action_count ?? result.summary.indicator_count} />
        {Object.entries(result.summary.indicators_by_severity).map(([severity, count]) => <SummaryCard label={`${severity} category matches`} value={count} severity={severity} key={severity} />)}
      </div>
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
                {visibleFindings.length > 0 ? <div className="finding-list">{visibleFindings.map((finding) => <FindingCard finding={finding} key={finding.category} />)}</div> : policy.assessment.findings.length > 0 ? <p className="muted">No findings match this risk level.</p> : null}
                {policy.assessment.analysis_notes.length > 0 && <AnalysisNotes notes={policy.assessment.analysis_notes} />}
              </article>
            );
          })}
        </div>
      )}
      <p className="disclaimer">Account results summarize the uploaded authorization-details snapshot. This tool does not calculate complete effective permissions; review report limitations before making security decisions.</p>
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

function FindingCard({ finding }) {
  return (
    <article className="finding finding-detail">
      <div className="finding-title"><h3>{finding.category}</h3><span className={`badge ${finding.severity}`}>{finding.severity}</span></div>
      <p>{finding.trigger}</p><p className="muted">{finding.potential_impact}</p>
      <p className="remediation"><strong>Suggested remediation:</strong> {finding.recommendation}</p>
      <ul>{finding.items.map((item) => {
        const metadata = finding.action_metadata?.find((entry) => entry.action === item);
        return <li key={item}><code>{item}</code>{metadata?.aws_access_levels?.length ? <span className="muted"> — AWS access level: {metadata.aws_access_levels.join(", ")}</span> : null}</li>;
      })}</ul>
    </article>
  );
}

function SummaryCard({ label, value, severity }) {
  return <article className={`summary-card${severity ? ` severity-${severity}` : ""}`}><span>{label}</span><strong>{value}</strong></article>;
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

createRoot(document.getElementById("root")).render(<App />);
