# Local web application

The optional React interface is served by the local FastAPI application and uses the same Python analysis engine as the CLI. It supports single-policy, bounded multi-policy, and account-snapshot scans, optional YAML exclusions, severity filtering, JSON/HTML report downloads, and opt-in local assessment history. It binds to `127.0.0.1`; history uses the Python standard-library SQLite module. See [bulk assessment limits and response details](bulk-assessment.md) and [history storage and comparison](scan-history.md).

## Install and run

From the repository root, install the optional API dependencies and frontend packages:

```powershell
python -m pip install -e ".[web]"
cd web
npm ci
npm run build
cd ..
python -m src.web
```

Open `http://127.0.0.1:8000/`. FastAPI endpoint documentation is at `http://127.0.0.1:8000/docs`. For Vite development mode, start `python -m src.web` in one terminal, then run `npm run dev` from `web/` in a second terminal. Open the local URL printed by Vite; its `/api` requests proxy to the loopback API on port 8000.

## Input and privacy

The interface reads the selected policy or authorization-details snapshot in the browser and sends it to the local API for analysis. The account mode analyzes only the supplied snapshot and does not fetch AWS data. Results are persisted only after the user selects **Save current assessment**. Source policy files and exact policy statement excerpts are not stored; findings and associated policy/principal labels can still be sensitive. The history panel supports reopening, comparing, deleting, or clearing stored assessments. Use synthetic or sanitized inputs; downloaded account data should be handled as sensitive.

The interface and API do not authenticate users and are intended for one local user. There is no production deployment configuration or multi-user protection. Do not expose the development server to a network. Bulk requests are limited to a maximum of 20 policies, 1 MiB per policy, 10 MiB total policy content, and a 22 MiB encoded request body. Single-policy and account snapshot routes have their existing behavior and do not use the bulk file-count limits.

## Verification

Automated API behavior is covered by offline tests. Build the React app with `npm run build` from `web/` and run Python tests with `python -m unittest discover -s tests` from the repository root. Tests and fixtures are synthetic; AWS collection commands are not part of the web application.
