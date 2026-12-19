# CyberAgent — Local AI Cybersecurity Assessment Platform

A locally running, defensive cybersecurity assessment platform built for Windows 11 with **no Docker** and **no WSL** required. It integrates a React + TypeScript security operations dashboard, a FastAPI + SQLite backend, a local **Ollama** LLM (`huihui_ai/dolphin3-abliterated:latest`), and validated wrappers for security scanning tools.

> **Security Scope:** Default target policy strictly permits `localhost`, `127.0.0.1`, `::1`, and workspace directories under `agent_workspace/projects/`. External targets are blocked by default. Active scanning and source code modifications require explicit user approval. All secrets are redacted before logging, storage, or reporting.

---

## Architecture

- **Frontend (`frontend/`)**: React 18, TypeScript, Vite, Tailwind CSS, Lucide Icons, Recharts, React Router. Dark-first SaaS interface with optional light mode.
- **Backend (`backend/`)**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, SQLite (WAL mode), WebSockets.
- **AI Agent (`backend/app/agent/`)**:
  - `OllamaClient`: Local Ollama API client (`http://localhost:11434`) with retries, timeouts, context truncation, JSON extraction, and strict Pydantic validation.
  - `SecurityPlanner`: Inspects workspace project structure, detects languages/frameworks, and builds a deterministic assessment plan.
  - `AgentOrchestrator`: Runs one resource-constrained assessment at a time (`max_concurrent_scans = 1`), streams live updates over WebSockets, normalizes and deduplicates findings into SQLite.
  - `FindingAnalyzer` & `VulnerabilityPrioritizer`: Grounded defensive AI triage (clearly labeled as hypotheses) and transparent priority scoring.
  - `RemediationEngine`: Proposes minimal fixes as unified diffs, creates mandatory timestamped backups in `agent_workspace/backups/`, requires explicit approval before editing disk, and supports rollback.
  - `VerificationEngine`: Re-runs the detection tool after remediation before marking any vulnerability fixed.
- **Security Policy (`backend/app/security/`)**:
  - `SecurityPolicyManager`: Workspace-only path enforcement, path traversal prevention, forbidden sensitive path tokens (`.ssh`, browser profiles, credentials), target allowlisting, safe argument validation, and approval gates.
  - `redactor.py`: Redacts API keys, AWS/GitHub/Slack/Stripe/Google tokens, JWTs, private keys, Authorization headers, and password assignments.
- **Tool Wrappers (`backend/app/tools/`)**:
  - **Built-in**: `http_inspector` (Python Requests security header/cookie/CORS analyzer), `dependency_analyzer` (offline `requirements.txt` & `package.json` analyzer).
  - **External CLI/API**: `semgrep`, `gitleaks`, `trivy`, `nmap`, `owasp_zap`.

---

## Project Structure

```text
CyberAgent/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI REST endpoints
│   │   ├── agent/          # Ollama client, planner, orchestrator, remediation, verification
│   │   ├── core/           # Settings and redacted rotating logger
│   │   ├── database/       # SQLite engine & session
│   │   ├── models/         # SQLAlchemy ORM models
│   │   ├── reports/        # HTML, JSON, Markdown report generator
│   │   ├── schemas/        # Pydantic v2 API schemas
│   │   ├── security/       # Policy manager & secret redactor
│   │   ├── services/       # Audit logs, settings service, WebSocket manager
│   │   ├── tools/          # Validated security tool wrappers & ToolManager
│   │   └── main.py         # FastAPI entrypoint + WebSockets
│   ├── tests/              # pytest automated test suite
│   └── requirements.txt
├── frontend/               # React + TypeScript + Vite dashboard
├── agent_workspace/        # Runtime data (projects, scans, reports, backups, logs, temp)
│   └── projects/
│       └── vulnerable_sample_app/  # Safe local fixture for testing SAST/SCA/secrets
├── local_tools/            # Portable local scanner binaries (gitleaks, trivy, etc.)
├── config/
│   ├── default_config.yaml
│   └── semgrep_local_rules.yml
├── docs/
│   └── setup_guide.md
├── check_environment.bat
├── start_backend.bat
├── start_frontend.bat
├── start_application.bat
└── README.md
```

---

## Prerequisites & Setup (Windows 11)

### 1. Core Runtimes

- **Python 3.12** (`winget install --id Python.Python.3.12 --scope user`)
- **Node.js LTS** (`winget install --id OpenJS.NodeJS.LTS`) — Note: Windows may display a UAC prompt for the `.msi` installer. Alternatively, see `docs/setup_guide.md` for portable zip usage.
- **Git** (`winget install --id Git.Git`)
- **Ollama** running locally on `http://localhost:11434` with `huihui_ai/dolphin3-abliterated:latest`.

### 2. Backend Setup (PowerShell)

```powershell
cd C:\Users\moses\Desktop\CyberAgent\backend
& "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Run backend tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Frontend Setup (PowerShell)

```powershell
cd C:\Users\moses\Desktop\CyberAgent\frontend
npm install
npm run build
```

### 4. Launching the Application

Double-click **`start_application.bat`** or run:

**CMD:**
```cmd
start_application.bat
```

**PowerShell:**
```powershell
.\start_application.bat
```

Open:
- **Dashboard:** `http://localhost:5173`
- **Backend API Docs:** `http://127.0.0.1:8000/api/docs`

---

## Security Tool Installation (Windows)

- **HTTP Security Inspector & Dependency Analyzer:** Built-in, no install required.
- **Gitleaks:** Official Windows x64 zip extracted to `local_tools/gitleaks/gitleaks.exe`.
- **Semgrep:** Installed in an isolated venv at `local_tools/semgrep_venv/` (via `python -m pip install semgrep`) to avoid dependency conflicts with FastAPI/Starlette, and invoked via `python.exe -m semgrep` with `config/semgrep_local_rules.yml`.
- **Trivy:** Official Windows zip extracted to `local_tools/trivy/trivy.exe`. *(Note: On Windows 11 systems with Smart App Control / Application Control enabled, unsigned binaries may be blocked by OS policy.)*
- **Nmap:** Requires administrator elevation for Npcap: `winget install --id Insecure.Nmap`.
- **OWASP ZAP:** Requires Java JRE + administrator install: `winget install --id ZAP.ZAP`. Run ZAP daemon bound to `127.0.0.1:8080`.

---

## Workflow Guide

1. **Create a Project:** Go to **Projects & Targets**, create a project, and select `agent_workspace/projects/vulnerable_sample_app` (or register an authorized `http://localhost:3000` app).
2. **Run a Scan:** Open **New Security Scan**, choose categories/tools and intensity, review the exact plan, tick the explicit authorization checkbox, and launch.
3. **Monitor Live:** Watch WebSocket task updates and live redacted logs on `/scans/:id`.
4. **Analyze Findings:** Open **Findings** to filter, search, inspect redacted evidence, run local AI triage, or ask questions in **AI Security Analyst**.
5. **Remediate Safely:** In **AI Remediation**, generate a patch proposal, review the before/after unified diff, explicitly approve (automatic backup saved), then run **Verify Fix**.
6. **Export Reports:** In **Reports**, generate and download **HTML**, **JSON**, or **Markdown** reports.
7. **Compare Scans:** In **Scan History**, compare any two scans to track new, resolved, and persisting findings.

---

## Troubleshooting & Known Limitations

- **Windows Smart App Control / Application Control:** May block unsigned `.exe` wrappers (e.g., `pytest.exe`, `trivy.exe`). For Python tools, always invoke via `python.exe -m <module>` (e.g., `python.exe -m pytest`, `python.exe -m uvicorn`).
- **Node.js / Git UAC prompts:** System-wide `.msi`/`.exe` installers triggered via `winget` require clicking **Yes** on the Windows UAC prompt.
- **No external targets by default:** `localhost` / `127.0.0.1` / `::1` only.
- **Offline dependency analyzer scope:** Checks manifest hygiene and a small built-in legacy-version catalog; pair with Trivy for full CVE database coverage.
- **OWASP Juice Shop:** Not auto-started by CyberAgent. See `docs/setup_guide.md` for local-only setup instructions bound to `127.0.0.1`.
