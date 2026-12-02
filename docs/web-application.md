# Local web application

The optional React interface is served by the local FastAPI application and uses the same Python analysis engine as the CLI. It supports single-policy and account-snapshot scans, optional YAML exclusions, severity filtering, and JSON/HTML report downloads. It binds to `127.0.0.1` and has no database or AWS client.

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

The interface reads the selected policy or authorization-details snapshot in the browser and sends it to the local API for analysis. The account mode analyzes only the supplied snapshot and does not fetch AWS data. Scans are not persisted. Use synthetic or sanitized inputs; downloaded account data should be handled as sensitive.

The interface and API do not authenticate users and are intended for one local user. There is no production deployment configuration or multi-user protection. Do not expose the development server to a network. Request-size limits are not currently configured, so very large input documents can consume local memory.

## Verification

Automated API behavior is covered by offline tests. Build the React app with `npm run build` from `web/` and run Python tests with `python -m unittest discover -s tests` from the repository root. Tests and fixtures are synthetic; AWS collection commands are not part of the web application.
