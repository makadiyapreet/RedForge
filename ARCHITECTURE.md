# RedForge — Architecture

> Technical overview of the RedForge scanning engine and platform design.

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     React Frontend (Vite)                    │
│  Dashboard │ New Scan │ Findings │ Reports │ Recon │ Trends  │
└────────────────────────┬────────────────────────────────────┘
                         │ REST API + WebSocket
┌────────────────────────┴────────────────────────────────────┐
│                    FastAPI Backend                            │
│                                                              │
│  ┌──────────┐  ┌──────────────┐  ┌────────────────────┐     │
│  │ API Layer│  │ Job Queue    │  │ WebSocket Manager  │     │
│  │ (routes) │  │ (async jobs) │  │ (real-time updates)│     │
│  └────┬─────┘  └──────┬───────┘  └────────────────────┘     │
│       │               │                                      │
│  ┌────┴───────────────┴──────────────────────────────┐      │
│  │              Core Engine Layer                     │      │
│  │                                                    │      │
│  │  ┌─────────────┐  ┌──────────────┐  ┌──────────┐ │      │
│  │  │Plugin Loader │  │Request Engine│  │Scope Guard│ │      │
│  │  │(auto-discover│  │(rate-limited │  │(authz-   │ │      │
│  │  │ & register)  │  │ HTTP client) │  │ first)   │ │      │
│  │  └──────┬───────┘  └──────────────┘  └──────────┘ │      │
│  │         │                                          │      │
│  │  ┌──────┴──────────────────────────────────────┐  │      │
│  │  │          Module Registry (40 modules)        │  │      │
│  │  │                                              │  │      │
│  │  │  Vulnerability (28)    │  Reconnaissance (12)│  │      │
│  │  │  ─ csrf               │  ─ tech_fingerprint  │  │      │
│  │  │  ─ xss                │  ─ subdomain_enum    │  │      │
│  │  │  ─ sqli               │  ─ wayback_recon     │  │      │
│  │  │  ─ ssrf               │  ─ endpoint_discovery│  │      │
│  │  │  ─ ...28 total        │  ─ ...12 total       │  │      │
│  │  └──────────────────────────────────────────────┘  │      │
│  └────────────────────────────────────────────────────┘      │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐   │
│  │              Data Layer                               │   │
│  │  SQLite (dev) │ CVSS Scorer │ Risk Correlator        │   │
│  │  Report Gen   │ Session Mgr │ Audit Logger            │   │
│  └──────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. Plugin Loader (`backend/core/plugin_loader.py`)

The plugin loader provides automatic module discovery and registration.

- **Auto-discovery**: Scans `backend/modules/` and `backend/recon/` directories at startup
- **BaseModule**: Abstract base class that all scan modules extend
- **Registration**: Each module declares `MODULE_NAME`, `MODULE_CATEGORY`, `MODULE_DESCRIPTION`
- **Lifecycle**: `run()` → `update_progress()` → `add_finding()` → return findings

### 2. Request Engine (`backend/core/request_engine.py`)

Rate-limited, retry-capable HTTP client built on `httpx`.

- **Token Bucket Rate Limiter**: Configurable requests/second (default: 10/s)
- **Automatic Retries**: Configurable retry count with exponential backoff
- **Timeout Management**: Per-request timeout with global defaults
- **Evidence Capture**: Optional request/response capture for findings
- **Advanced Payloads**: Supports `content`, `files`, `json`, `data` parameters

### 3. Scope Guard (`backend/core/scope_guard.py`)

Authorization-first architecture — no requests leave the engine without scope validation.

- Reads from `authorized_targets.json`
- Domain-level matching with wildcard support
- Every request is validated before execution
- Full audit trail of scope checks

### 4. Job Queue (`backend/core/job_queue.py`)

Async job management for scan execution.

- Background task execution via FastAPI's BackgroundTasks
- Progress tracking per module
- WebSocket progress streaming to frontend
- Cancellation support

### 5. CVSS Scorer (`backend/core/cvss_scorer.py`)

CVSS 3.1 vector string parsing and score calculation.

- Parses standard CVSS:3.1 vector strings
- Calculates Base Score
- Maps to severity ratings (Critical/High/Medium/Low/Info)

## Data Flow

```
User triggers scan via UI
  ↓
POST /api/scan → FastAPI route validates request
  ↓
Scope Guard checks target against authorized_targets.json
  ↓
Job Queue creates background task
  ↓
Plugin Loader selects requested modules
  ↓
For each module (concurrent):
  │  Module.run(target_url, config)
  │    ↓
  │  Request Engine sends rate-limited HTTP requests
  │    ↓
  │  Module analyzes responses, adds findings
  │    ↓
  │  Progress updates sent via WebSocket
  ↓
Findings persisted to SQLite database
  ↓
Report generation (PDF/DOCX) via reporting engine
  ↓
Results available in Dashboard, Findings, Attack Surface Map
```

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18, Vite, Recharts, Lucide Icons |
| Backend | Python 3.11+, FastAPI, Uvicorn |
| HTTP Client | httpx (async) |
| Database | SQLite (dev), PostgreSQL (planned) |
| Real-time | WebSocket (native FastAPI) |
| Reports | ReportLab (PDF), python-docx (DOCX) |

## Directory Structure

```
RedForge/
├── backend/
│   ├── api/            # FastAPI route handlers
│   ├── core/           # Engine components
│   │   ├── plugin_loader.py    # Module discovery & BaseModule
│   │   ├── request_engine.py   # Rate-limited HTTP client
│   │   ├── scope_guard.py      # Authorization enforcement
│   │   ├── job_queue.py        # Background task management
│   │   ├── session_manager.py  # Session/state management
│   │   └── __init__.py
│   ├── database/       # SQLite models & queries
│   ├── modules/        # Vulnerability scan modules (28)
│   ├── recon/          # Reconnaissance modules (12)
│   ├── reporting/      # PDF/DOCX report generation
│   └── main.py         # FastAPI application entry
├── frontend/
│   ├── src/
│   │   ├── components/ # Reusable React components
│   │   ├── pages/      # Page-level components
│   │   ├── lib/        # API client, utilities
│   │   └── index.css   # Design system
│   └── index.html
├── authorized_targets.json
├── requirements.txt
└── README.md
```

## Security Considerations

- All scan targets validated against whitelist before any network requests
- Rate limiting prevents accidental DoS of targets
- Audit logging tracks all scan activity
- Scope guard operates at the request engine level (cannot be bypassed by modules)
