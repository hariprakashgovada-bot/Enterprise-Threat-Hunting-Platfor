# Enterprise Threat Hunting and Attack-Chain Detection Platform

A prototype SOC-oriented platform that ingests security events, applies custom detection rules, maps alerts to MITRE ATT&CK, correlates related alerts, and displays results in a React dashboard.

## Current implementation status

- FastAPI backend and REST endpoints.
- PostgreSQL persistence.
- Wazuh alert JSON adapter protected by an API key.
- Five custom detection rules.
- MITRE ATT&CK technique mapping.
- 30-minute alert correlation window.
- Three rule-based threat-hunting checks.
- React + Vite SOC dashboard.
- Local tests have used **simulated Wazuh-format JSON**. A live Wazuh Manager/Agent deployment and genuine endpoint telemetry validation are still pending.

## Project structure

```text
backend/             FastAPI API, models, services and database layer
detection-engine/    Detection rules, MITRE mapper, correlation and hunting
data/                Normal and simulated event samples
frontend/             React + Vite dashboard
scripts/              Engine test scripts
tests/                Additional tests (if present)
docs/                 Project documentation (if present)
```

## Requirements

- Python 3.12 recommended
- Node.js and npm compatible with the Vite version in `frontend/package.json`
- PostgreSQL 16 (or a compatible PostgreSQL instance)

## Backend setup (Windows PowerShell)

```powershell
cd Enterprise-Threat-Hunting-Platform
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set `DATABASE_URL` and a strong `WAZUH_API_KEY`. Do not commit `.env`.

Start the backend:

```powershell
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8081
```

API documentation: http://127.0.0.1:8081/docs

## Frontend setup

Open a second PowerShell window:

```powershell
cd Enterprise-Threat-Hunting-Platform\frontend
npm install
npm run dev
```

Open the local Vite URL shown in the terminal (typically http://localhost:5173).

Create a production build:

```powershell
npm run build
```

## Configuration and security

- `.env` is intentionally excluded from version control.
- Use `.env.example` only as a template; replace all placeholder values locally.
- Never commit API keys, database passwords, access tokens, private keys, or production event data.
- Use synthetic or sanitized event data in a public repository.
- The Wazuh ingestion endpoint expects the configured API key in the `X-API-Key` header.

## Testing

Run the included engine checks from the project root:

```powershell
python scripts/test_detection_engine.py
python scripts/test_mitre_mapper.py
python scripts/test_correlation.py
python scripts/test_hunting_engine.py
```

These scripts validate local detection components. They do not prove live Wazuh integration.

## Known limitations / next steps

- Configure and validate a real Wazuh Manager and Agent integration.
- Verify end-to-end ingestion from genuine endpoint telemetry.
- Persist correlation state across backend restarts.
- Add deployment guidance and capture reproducible test evidence.

## Disclaimer

This is an academic cybersecurity prototype. Test only with systems and event data you own or are authorized to monitor.
