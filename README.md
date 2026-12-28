# CyberAgent — Local AI Security Assessment Platform

CyberAgent is a defensive security assessment platform that runs entirely on your own machine. It plans and runs security tools against your local projects and against external targets you are authorized to test, normalizes and deduplicates the results, triages them with a **local** LLM through [Ollama](https://ollama.com), proposes code fixes you approve, verifies them, and exports reports.

No cloud services, no Docker and no WSL: a FastAPI + SQLite backend, a React + TypeScript console, and the tools you install.

> **Use responsibly.** CyberAgent is built for assessing systems you own or have written permission to test. External scanning is opt-in: each target needs an explicit authorization record and an approved scope, and every scan is checked against that scope before and during execution.

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Running](#running)
- [Configuration](#configuration)
- [Security tools](#security-tools)
- [Usage](#usage)
- [Security model](#security-model)
- [API overview](#api-overview)
- [Project structure](#project-structure)
- [Development and testing](#development-and-testing)
- [Troubleshooting](#troubleshooting)

---

## Features

**Local project assessments**
- A planner inspects a workspace project (languages, frameworks, manifests) and builds a reviewable scan plan.
- SAST, secret detection, dependency (SCA) and HTTP security checks, run one assessment at a time.
- Live progress and logs over WebSockets; a running scan can be stopped and its tool process is killed.
- Findings are normalized, deduplicated by fingerprint, scored with a transparent priority formula and tracked across scans.

**External target assessments**
- Register a domain, URL or public IP, confirm your authorization, and define the approved scope (hostnames, IPs, ports, paths).
- Scan profiles: **Safe Discovery** (Nmap TCP connect + light service detection), **Web Baseline** (HTTP headers, cookies, CORS, HTTPS redirect, OWASP ZAP passive baseline) and **Comprehensive** (both, with explicit confirmation).
- Passive reconnaissance: DNS records, TLS certificate details, HTTP headers and technology fingerprinting, without port scanning or attack traffic.
- Run-to-run comparison: new, resolved and persisting findings.

**AI assistance (local model, clearly labelled as hypotheses)**
- Per-finding triage: explanation, impact, false-positive likelihood, remediation steps.
- Automatic triage of the top findings after each scan, plus an executive summary.
- An analyst chat grounded strictly in the findings stored in the database, scoped to a project, a scan, an external target or an external run.

**Remediation and verification**
- Fix proposals as unified diffs, reviewed hunk by hunk.
- Mandatory timestamped backup before any file is changed, explicit approval, and one-click rollback.
- Verification re-runs the original detection tool before a finding can be marked fixed.

**Operations console**
- Dashboard with KPIs and trends across local and external assessments.
- Findings table for both sources with filters, bulk triage and a detail drawer.
- Reports in HTML, JSON and Markdown for local scans and external runs.
- Command palette (`Ctrl/Cmd + K`), keyboard shortcuts, dark and light themes.

---

## How it works

```text
  React console (Vite, :5173)
        │  REST /api/*      WebSocket /ws/scans
        ▼
  FastAPI backend (:8000)
   ├─ Security policy ── path, target, scope, argument and approval checks
   ├─ Planner ────────── project inspection → scan plan
   ├─ Orchestrator ───── runs tools, normalizes + deduplicates findings
   ├─ External scanner ─ scope-enforced Nmap / HTTP inspector / ZAP runs
   ├─ AI services ────── Ollama client, triage, analyst, executive summaries
   ├─ Remediation ────── diff proposals, backups, rollback, verification
   └─ Reports ────────── HTML / JSON / Markdown
        │
        ├── SQLite (WAL) in agent_workspace/
        ├── Security tools (local_tools/ or PATH)
        └── Ollama (127.0.0.1:11434)
```

| Layer | Stack |
| --- | --- |
| Frontend | React 18, TypeScript (strict), Vite 6, Tailwind CSS, React Router, Recharts, Lucide |
| Backend | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, SQLite (WAL), WebSockets |
| AI | Ollama with any local chat model you choose |

---

## Requirements

| Component | Version | Notes |
| --- | --- | --- |
| Windows | 10 / 11 | The launch scripts are `.bat` files. The backend and frontend themselves are cross-platform. |
| Python | 3.12 | |
| Node.js | 20 LTS or newer | Includes npm. |
| Git | any recent | |
| Ollama | any recent | Optional; AI features degrade gracefully without it. |

Install the runtimes with winget if needed:

```powershell
winget install --id Python.Python.3.12 --scope user
winget install --id OpenJS.NodeJS.LTS
winget install --id Git.Git
winget install --id Ollama.Ollama
```

---

## Installation

Clone the repository and open a terminal in its root folder:

```powershell
git clone https://github.com/<your-account>/CyberAgent-LLM-.git
cd CyberAgent-LLM-
```

### Backend

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..
```

### Frontend

```powershell
cd frontend
npm install
cd ..
```

### Local model (optional)

Pull any chat model that fits your hardware, then select it later under **Settings**:

```powershell
ollama pull <model-name>
```

A 7–8B instruction-tuned model works on a GPU with 8 GB of VRAM. Until a model is selected, scans still run and AI steps are skipped with a logged reason.

### Check the environment

```powershell
.\check_environment.bat
```

It reports which runtimes, security tools and Ollama models were found.

---

## Running

Start both services with one script:

```powershell
.\start_application.bat
```

Or start them separately, each in its own terminal:

```powershell
.\start_backend.bat
```

```powershell
.\start_frontend.bat
```

Then open:

| What | URL |
| --- | --- |
| Console | http://localhost:5173 |
| API docs (Swagger UI) | http://127.0.0.1:8000/api/docs |
| Health check | http://127.0.0.1:8000/api/health |

The Vite dev server proxies `/api` and `/ws` to the backend, so the console only needs port 5173.

---

## Configuration

Settings are read from environment variables with the `CYBERAGENT_` prefix, or from a `.env` file in the repository root. Values changed in the **Settings** page (model, Ollama URL, approval switches) are stored in the database and override the defaults.

Example `.env`:

```dotenv
# Ollama
CYBERAGENT_OLLAMA_BASE_URL=http://127.0.0.1:11434
CYBERAGENT_OLLAMA_DEFAULT_MODEL=
CYBERAGENT_OLLAMA_TIMEOUT_SECONDS=120

# Safety
CYBERAGENT_REQUIRE_APPROVAL_FOR_ACTIVE_SCANS=true
CYBERAGENT_REQUIRE_APPROVAL_FOR_REMEDIATION=true
CYBERAGENT_DEFAULT_TOOL_TIMEOUT_SECONDS=180

# External scans
CYBERAGENT_EXTERNAL_AI_TRIAGE_LIMIT=5
CYBERAGENT_ZAP_API_URL=http://127.0.0.1:8080
CYBERAGENT_ZAP_API_KEY=

# Paths default to agent_workspace/ and local_tools/ in the repository root.
# Use absolute paths when overriding them.
# CYBERAGENT_WORKSPACE_DIR=D:/CyberAgentData/workspace
# CYBERAGENT_LOCAL_TOOLS_DIR=D:/CyberAgentData/tools
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Ollama API. `localhost` is rewritten to `127.0.0.1` to avoid slow IPv6 fallbacks on Windows. |
| `OLLAMA_DEFAULT_MODEL` | empty | Model used for triage and the analyst. Usually set in **Settings**. |
| `REQUIRE_APPROVAL_FOR_ACTIVE_SCANS` | `true` | Active tools need an explicit confirmation per scan. |
| `REQUIRE_APPROVAL_FOR_REMEDIATION` | `true` | Fixes are written to disk only after approval. |
| `DEFAULT_TOOL_TIMEOUT_SECONDS` | `180` | Per-tool timeout for local scans. |
| `EXTERNAL_TOOL_TIMEOUTS` | nmap 420, ZAP 900, HTTP 45 | Per-tool timeouts for external scans (JSON object). |
| `EXTERNAL_AI_TRIAGE_LIMIT` | `5` | How many top findings of an external run are triaged automatically. |
| `TOOL_DETECTION_TTL_SECONDS` | `120` | How long tool detection results are cached. |
| `ZAP_API_URL` / `ZAP_API_KEY` | `http://127.0.0.1:8080` / empty | OWASP ZAP daemon API. |
| `WORKSPACE_DIR` | `<repo>/agent_workspace` | Database, projects, scans, reports, backups and logs. |

Runtime data under `agent_workspace/` (database, reports, backups, logs) is ignored by git.

---

## Security tools

CyberAgent detects each tool in `local_tools/` first, then on `PATH`. Missing tools are shown on the **Settings** page and skipped during scans with the reason in the log.

| Tool | Used for | Install |
| --- | --- | --- |
| HTTP inspector | Security headers, cookies, CORS, HTTPS redirect | Built in |
| Dependency analyzer | Offline manifest checks (`requirements.txt`, `package.json`) | Built in |
| Semgrep | SAST with `config/semgrep_local_rules.yml` | `py -3.12 -m venv local_tools\semgrep_venv` then `local_tools\semgrep_venv\Scripts\python.exe -m pip install semgrep` |
| Gitleaks | Secret detection | Extract the Windows release to `local_tools\gitleaks\gitleaks.exe` |
| Trivy | Dependency and filesystem vulnerability scanning | Extract the Windows release to `local_tools\trivy\trivy.exe` |
| Nmap | Port and service discovery (external scans) | `winget install --id Insecure.Nmap` (needs administrator rights for Npcap) |
| OWASP ZAP | Passive web baseline (external scans) | `winget install --id ZAP.ZAP`, then run the daemon on `127.0.0.1:8080` |

Semgrep lives in its own virtual environment so its dependencies never conflict with the backend's.

To start the ZAP daemon for external web scans:

```powershell
& "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" -daemon -host 127.0.0.1 -port 8080
```

If you enable an API key in ZAP, set the same value in `CYBERAGENT_ZAP_API_KEY`.

---

## Usage

### Assess a local project

1. Put the project inside `agent_workspace/projects/`. A deliberately vulnerable sample, `vulnerable_sample_app`, is included for trying things out.
2. **Projects → New project**: pick the folder. The detected languages and frameworks are shown on the card.
3. **New Scan**: choose the target and tool categories, review the generated plan, confirm authorization and start.
4. Follow the pipeline (planner → tools → normalize → AI triage) and the live log on the scan page. **Stop** ends the scan and the running tool.
5. **Findings**: filter, bulk-triage (false positive, accepted risk, …), open a finding for evidence and the AI hypothesis.
6. **Remediation**: generate a proposal, review the diff, approve (a backup is written first), then **Verify**. **Roll back** restores the backup.
7. **Reports** and **History**: export the scan, or compare two scans.

### Assess an external target

1. **External Targets → Add target**: enter a domain, URL or public IP and confirm you own it or are authorized to test it.
2. Review the approved scope: hostnames, IPs, ports and paths. Scans never leave this scope.
3. Optionally run **Passive recon** first.
4. **External Scans**: choose a profile, confirm, and start. Logs stream live; **Stop** kills the running tool.
5. Results appear in **External Scans**, and in **Findings** next to local findings (source filter: *external*). Triage decisions such as *false positive* carry over to later runs of the same target.
6. Ask the **AI Analyst** about the target, or generate a report from the run.

For each target, **Findings** and the **Dashboard** show the latest finished run of each scan profile, so a later port scan does not hide the web findings of an earlier web scan.

### Keyboard shortcuts

| Keys | Action |
| --- | --- |
| `Ctrl/Cmd + K` | Command palette: jump to pages, scans and findings, run actions |
| `g d` / `g p` / `g n` / `g f` / `g a` / `g r` / `g s` | Dashboard / Projects / New scan / Findings / Analyst / Remediation / History |
| `/` | Focus the page search |
| `?` | Show all shortcuts |
| `Esc` | Close dialogs and drawers |

---

## Security model

- **Workspace confinement.** Local scans and remediation only touch paths inside `agent_workspace/projects/`. Path traversal and sensitive locations (SSH keys, browser profiles, credential stores) are rejected.
- **Target policy.** Local web targets are limited to `localhost`, `127.0.0.1` and `::1`. External targets require an authorization record and an approved scope.
- **SSRF and DNS rebinding protection.** External hosts that resolve to private, loopback, link-local, multicast or reserved addresses are refused. DNS is re-validated before each tool runs, and HTTP redirects are followed only while they stay in scope.
- **Least privilege per run.** An external scan's tool policy allows only the one authorized host.
- **Safe execution.** Tools run without a shell, with validated arguments, timeouts and cooperative cancellation.
- **Approval gates.** Active scanning and any change to source files need explicit approval. Every fix is backed up first and can be rolled back.
- **Redaction.** API keys, cloud and VCS tokens, JWTs, private keys, authorization headers and password assignments are redacted before they are logged, stored, sent to the model or written to a report.
- **Grounded AI.** Model output is labelled as a hypothesis, prompts tell the model not to invent CWE IDs, CVSS scores or evidence, and the analyst only sees findings recorded in the database. A finding is marked fixed only after the detection tool confirms it.
- **Audit log.** Project and target registration, external target authorization and scope changes, scans, remediation decisions, verifications, model changes and report generation are recorded.

---

## API overview

Full interactive documentation is served at `/api/docs`. Main groups:

| Area | Endpoints |
| --- | --- |
| System | `GET /api/health`, `GET /api/dashboard`, `GET /api/tools`, `GET/PATCH /api/settings`, `GET /api/audit-logs` |
| Models | `GET /api/models`, `GET /api/models/status`, `GET/PUT /api/models/selected` |
| Projects | `GET/POST /api/projects`, `GET/PATCH/DELETE /api/projects/{id}`, `POST /api/projects/{id}/targets` |
| Scans | `POST /api/scans/plan`, `GET/POST /api/scans`, `GET /api/scans/{id}`, `POST /api/scans/{id}/cancel`, `GET /api/scans/compare` |
| Findings | `GET /api/findings`, `GET/PATCH /api/findings/{id}`, `POST /api/findings/{id}/verify` |
| External targets | `/api/external-targets` (CRUD, authorization, scope) |
| External scans | `GET /api/external-scans/profiles`, `POST /api/external-scans/{target_id}/start`, `POST /api/external-scans/{run_id}/stop`, `GET /api/external-scans/run/{id}`, `GET /api/external-scans/run/{id}/compare-previous`, `GET /api/external-scans/active` |
| External findings | `GET /api/external-findings`, `GET/PATCH /api/external-findings/{id}`, `POST /api/external-findings/{id}/analyze` |
| Passive recon | `POST /api/recon/{target_id}/start`, `GET /api/recon/{target_id}/results` |
| AI | `POST /api/ai/analyze/{finding_id}`, `GET /api/ai/overview`, `POST /api/analyst/chat` |
| Remediation | `POST /api/remediation/propose`, `POST /api/remediation/proposals/{id}/decide`, `POST /api/remediation/proposals/{id}/rollback` |
| Reports | `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/download/{filename}` |
| Live updates | `WS /ws/scans`, `WS /ws/scans/{scan_id}` |

Example: generate a Markdown report for external scan run 3.

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/reports/generate `
  -ContentType 'application/json' `
  -Body '{"external_scan_id": 3, "format": "markdown"}'
```

---

## Project structure

```text
CyberAgent-LLM-/
├── backend/
│   ├── app/
│   │   ├── agent/        # Ollama client, planner, orchestrator, triage, remediation, verification
│   │   ├── api/          # REST routers (system, projects, scans, findings, external, analyst, reports)
│   │   ├── core/         # Settings, logging, cooperative cancellation
│   │   ├── database/     # SQLite engine, sessions, additive schema upgrades
│   │   ├── models/       # SQLAlchemy models
│   │   ├── reports/      # HTML / JSON / Markdown report generator
│   │   ├── schemas/      # Pydantic request and response models
│   │   ├── security/     # Policy manager, external target validator, redactor
│   │   ├── services/     # External scanner, passive recon, audit, settings, recovery, WebSockets
│   │   ├── tools/        # Tool wrappers and ToolManager
│   │   └── main.py       # FastAPI app and WebSocket endpoints
│   ├── tests/            # pytest suite (runs in an isolated temporary workspace)
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   └── src/
│       ├── app/          # Router, layout, providers, command palette, shortcuts
│       ├── components/   # ui/ primitives and domain/ components
│       ├── features/     # Dashboard, findings, scans, projects, analyst, remediation, reports, history
│       ├── pages/        # External targets, external scans, settings
│       ├── lib/          # Formatting, hooks, helpers
│       ├── services/     # API and WebSocket client
│       ├── styles/       # Design tokens and themes
│       └── types/        # API types
├── agent_workspace/      # Runtime data (git-ignored except the sample project)
│   └── projects/vulnerable_sample_app/
├── config/               # Default config and local Semgrep rules
├── docs/                 # Setup guide
├── local_tools/          # Portable tool binaries (git-ignored)
├── check_environment.bat
├── start_application.bat
├── start_backend.bat
└── start_frontend.bat
```

---

## Development and testing

Backend tests run in a temporary workspace, so they never touch your real database, reports or backups:

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q
```

Frontend type check and production build:

```powershell
cd frontend
npx tsc --noEmit
npm run build
```

Run the backend with auto-reload while developing:

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Database changes are additive: when a model gains a column, it is added to existing databases on startup, so existing scan data is kept.

---

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "Model missing" or AI triage skipped | No model is selected. Pull one with `ollama pull <model-name>` and select it under **Settings**. |
| Ollama shows offline | Start Ollama and check `http://127.0.0.1:11434/api/tags`. |
| A tool is skipped with "not installed" | Install it as described in [Security tools](#security-tools) and refresh the tool list in **Settings**. |
| ZAP is skipped in external scans | The ZAP daemon API is not reachable. Start it on `127.0.0.1:8080`, or set `CYBERAGENT_ZAP_API_URL`. |
| Windows blocks an `.exe` (Smart App Control) | Unsigned binaries can be blocked by policy. Run Python tools as modules (`python.exe -m pytest`, `python.exe -m uvicorn`). |
| External target is rejected | It resolves to a private or reserved address, or the input is outside the approved scope. |
| A scan stays "running" after a crash | On the next backend start, interrupted scans are marked as failed with a clear message. |
| Port 8000 or 5173 is in use | Stop the other process, or change the port in `start_backend.bat` / `frontend/vite.config.ts`. |

Notes:
- The offline dependency analyzer only knows a small catalog of outdated versions; use Trivy for full CVE coverage.
- Lab targets such as OWASP Juice Shop are not started by CyberAgent. See [docs/setup_guide.md](docs/setup_guide.md) for a local-only setup.
