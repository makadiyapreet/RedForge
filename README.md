<div align="center">

# 🔴 RedForge

### Automated Web Exploitation & Reporting Framework

[![Python](https://img.shields.io/badge/python-3.11+-red?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-red?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-19-red?style=flat-square&logo=react&logoColor=white)](https://react.dev)
[![License](https://img.shields.io/badge/license-MIT-red?style=flat-square)](LICENSE)

*Self-taught offensive security — built by learning, breaking, and automating.*

**Every detection module is grounded in techniques I applied manually first — validated against PortSwigger Web Security Academy labs and DVWA before being automated.**

<img src="docs/screenshots/dashboard_preview.png" width="800" alt="RedForge Dashboard" />

</div>

---

## 🎯 Overview

RedForge is a unified, modular web-application penetration testing platform that automates **reconnaissance → vulnerability detection → verification → professional report generation**. It operationalizes the manual testing workflow that a red teamer follows daily, wrapped in a polished operations-center dashboard.

### Key Capabilities

| Feature | Details |
|---------|---------| 
| **40 Scan Modules** | 28 vulnerability modules (SQLi, XSS, CSRF, JWT, SSRF, XXE, Command Injection, Path Traversal, Secrets Scanner, Dependency Scanner, and more) + 12 recon modules (Subdomain Enum, Port Scan, DNS, CMS Detection, WAF Detection, etc.) |
| **Live Dashboard** | Real-time scan progress via WebSocket, severity donut charts, scan history, activity feed |
| **7 Report Formats** | PDF, DOCX, HTML, Markdown, CSV, JSON, SARIF — with CVSS scoring, evidence, and remediation |
| **Finding Workflow** | 7-state lifecycle (Open → Confirmed → Resolved → Verified), assignment, notes, CWE mapping |
| **Scan Profiles** | 7 presets: Quick, Standard, Full, Recon Only, Full+Recon, API Security, Passive |
| **CLI Companion** | Full command-line tool: `redforge_cli.py scan --target x --profile quick --wait` |
| **Notifications** | Slack, Telegram, Discord, and generic webhook alerts on scan completion |
| **Scan Comparison** | Diff two scans: shows new findings, fixed findings, and unchanged |
| **Keyboard Shortcuts** | Vim-style navigation (g+d, g+n, g+f), command palette (⌘K), ? for help |
| **Attack Surface Map** | Interactive target → category → finding visualization with severity coloring |
| **Recon Explorer** | Tech stack banner, subdomain/endpoint/tech stats, expandable module sections |
| **Scope Guard** | Authorization-first design — scans only run against approved targets |
| **CI/CD Ready** | pytest suite (15 tests), GitHub Actions CI, SARIF export, CLI tool |
| **3-5x Faster Scans** | Shared connection pool, 8x parallel modules, optimized timeouts |
| **Audit Trail** | Every action logged for compliance and accountability |

---

## 🏗️ Architecture

```
RedForge/
├── backend/                     # FastAPI + SQLAlchemy
│   ├── api/                     # REST routes + Pydantic schemas
│   │   ├── routes.py            # Targets, Scans, Findings, Reports, Dashboard
│   │   └── schemas.py           # Request/response models
│   ├── core/                    # Engine layer
│   │   ├── request_engine.py    # Async HTTP client (rate-limited, evidence-capture)
│   │   ├── session_manager.py   # Auth state management
│   │   ├── scope_guard.py       # Authorized-target allow-list
│   │   ├── plugin_loader.py     # Dynamic module discovery (BaseModule)
│   │   └── job_queue.py         # Async scan orchestration + WebSocket events
│   ├── database/                # SQLAlchemy async models
│   │   ├── database.py          # Engine, session, init
│   │   └── models.py            # Target, Scan, Finding, Evidence, Report, AuditLog
│   ├── modules/                 # Vulnerability detection (28 modules)
│   │   ├── sqli_module.py       # Error-based, boolean-blind, time-based SQLi
│   │   ├── xss_module.py        # Context-aware reflected XSS
│   │   ├── csrf_module.py       # Token presence, uniqueness, validation
│   │   ├── jwt_module.py        # alg:none, weak secrets, algorithm confusion
│   │   ├── idor_module.py       # Sequential ID enumeration
│   │   ├── ssrf_module.py       # Cloud metadata, internal service probing
│   │   ├── otp_bypass_module.py # Rate limiting, response oracle
│   │   ├── auth_bruteforce_module.py  # Lockout verification
│   │   ├── open_redirect_module.py    # Redirect bypass payloads
│   │   ├── cors_misconfig_module.py   # Origin reflection tests
│   │   ├── clickjacking_module.py     # Frame protection audit
│   │   ├── security_headers_module.py # CSP, HSTS, cookies, info leak
│   │   ├── directory_traversal_module.py  # Path traversal / LFI
│   │   ├── crlf_injection_module.py       # HTTP response splitting
│   │   ├── http_method_tampering_module.py # HTTP verb tampering + method override
│   │   ├── cookie_security_module.py      # Cookie attribute audit
│   │   ├── command_injection_module.py    # OS command injection
│   │   ├── xxe_scanner_module.py          # XML External Entity
│   │   ├── file_upload_module.py          # Unrestricted file upload
│   │   └── tls_audit_module.py            # TLS/SSL configuration audit
│   ├── recon/                   # Reconnaissance (12 modules)
│   │   ├── subdomain_enum.py    # crt.sh + DNS brute-force
│   │   ├── tech_fingerprint.py  # CMS/framework/server detection
│   │   ├── endpoint_discovery.py # JS parsing, robots.txt, sitemap
│   │   ├── shodan_integration.py # Exposed services/ports
│   │   ├── wayback_recon.py     # Historical URL discovery
│   │   ├── git_leak_scanner.py  # .git, .env, config exposure
│   │   ├── robots_sitemap.py    # robots.txt + sitemap.xml parser
│   │   ├── dns_recon.py         # DNS record + SPF/DMARC audit
│   │   ├── cms_detector.py      # CMS + plugin detection
│   │   ├── port_scanner.py      # Top 25 port scan + banner grab
│   │   ├── email_harvester.py   # Email/phone/social extraction
│   │   └── waf_detector.py      # WAF fingerprinting (10 vendors)
│   ├── reporting/               # Report pipeline
│   │   ├── report_generator.py  # PDF (ReportLab) + DOCX (python-docx)
│   │   ├── cvss_scorer.py       # CVSS 3.1 base score calculator
│   │   ├── evidence_store.py    # Request/response persistence
│   │   └── risk_correlation.py  # Attack-chain narrative generation
│   ├── config.py                # Pydantic settings (env-driven)
│   └── main.py                  # FastAPI app + WebSocket + job orchestration
├── frontend/                    # React + Vite
│   └── src/
│       ├── components/          # Sidebar, SeverityBadge, Toast, CommandPalette, etc.
│       ├── pages/               # 10 dashboard pages
│       ├── hooks/               # useWebSocket, useKeyboardShortcuts
│       ├── lib/                 # API client
│       └── index.css            # Design system (dark ops-center theme)
├── config/                      # authorized_targets.json, scan_profiles.json
├── tests/                       # pytest test suite
├── .github/workflows/           # CI pipeline
├── redforge_cli.py              # CLI companion tool
├── docker-compose.yml
└── .env.example
```

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11–3.13 (⚠️ Python 3.14 is **not supported** — breaks pydantic/FastAPI)
- Node.js 22 LTS (⚠️ Node 26+ causes Vite/esbuild dependency bundling to hang)
- pip / npm
- [nvm](https://github.com/nvm-sh/nvm) (recommended for managing Node versions)

### 1. Clone & Setup

```bash
git clone https://github.com/yourusername/RedForge.git
cd RedForge

# Backend (use Python 3.13, NOT 3.14)
python3.13 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r backend/requirements.txt

# Frontend (use Node 22 LTS via nvm)
nvm install 22
nvm use 22
cd frontend
npm install
```

> 💡 **Tip:** A `.nvmrc` file is included. Run `nvm use` in the project root to auto-switch to the correct Node version.

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env with your settings (optional: Shodan API key, proxy)
```

### 3. Add Authorized Targets

Edit `authorized_targets.json`:

```json
{
  "authorized_targets": [
    {
      "domain": "testphp.vulnweb.com",
      "authorization": "OWASP Lab - self-authorized for testing"
    }
  ]
}
```

### 4. Run

```bash
# Terminal 1 — Backend (run from project root!)
source .venv/bin/activate
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000

# Terminal 2 — Frontend
nvm use 22        # ensure correct Node version
cd frontend
npm run dev
```

> ⚠️ **Important:** Always run `uvicorn` from the **project root** (`RedForge/`), not from inside `backend/`. The imports use `backend.xxx` package paths.

> ⚠️ **Node version:** If the frontend shows a blank page or Vite hangs on "bundling dependencies...", verify you're on Node 22 (`node --version`). Node 26+ is incompatible with Vite's esbuild optimizer.

Open **http://localhost:5173** → Dashboard ready.

### 5. Docker (Alternative)

```bash
docker-compose up --build
```

---

## 🔬 Module Reference

### Vulnerability Detection (28 modules)

| Module | OWASP | Severity | Technique |
|--------|-------|----------|-----------|
| `sqli` | A03:2021 | Critical | Error-based, boolean-blind, time-based |
| `xss` | A03:2021 | High | Context-aware (HTML/attr/JS/URL) reflection |
| `command_injection` | A03:2021 | Critical | Time-based + output-based OS command injection |
| `crlf_injection` | A03:2021 | Medium | HTTP response splitting, CRLF encoding bypasses |
| `csrf` | A01:2021 | Medium | Token presence, uniqueness, validation |
| `jwt` | A07:2021 | High | alg:none, weak secrets, algorithm confusion |
| `idor` | A01:2021 | High | Sequential ID enumeration |
| `directory_traversal` | A01:2021 | High | Path traversal / LFI (8 payloads, encoding bypasses) |
| `http_method_tampering` | A01:2021 | Medium | HTTP verb tampering + method override bypass |
| `ssrf` | A10:2021 | Critical | Cloud metadata, internal services |
| `xxe_scanner` | A05:2021 | High | XML External Entity (file read, SSRF, DoS) |
| `file_upload` | A04:2021 | High | MIME bypass, double extension, SVG XSS |
| `otp_bypass` | A07:2021 | High | Rate limiting, response oracle |
| `auth_bruteforce` | A07:2021 | Medium | Lockout/rate-limit verification |
| `open_redirect` | A01:2021 | Medium | URL redirect bypass payloads |
| `cors_misconfig` | A05:2021 | Medium | Origin reflection, wildcard |
| `clickjacking` | A05:2021 | Medium | X-Frame-Options + CSP audit |
| `security_headers` | A05:2021 | Medium | CSP, HSTS, cookies, info leak |
| `cookie_security` | A05:2021 | Medium | Secure/HttpOnly/SameSite audit, session fixation |
| `tls_audit` | A02:2021 | Medium | Certificate, protocol, cipher, HSTS audit |
| `verbose_error_scanner` | A05:2021 | Medium | Stack traces, debug info, SQL errors in responses |
| `secrets_pattern_scanner` | A02:2021 | High | 24 secret patterns (AWS, GitHub, Stripe, JWT) in JS |
| `default_credentials_checker` | A07:2021 | Medium | 40+ admin panel, debug tool, API docs detection |
| `graphql_introspection` | A01:2021 | Medium | GraphQL schema introspection exposure |
| `api_versioning_scanner` | A01:2021 | Low | Legacy/unversioned API endpoint discovery |
| `cache_poisoning_indicator` | A05:2021 | Medium | Unkeyed header reflection in cacheable responses |
| `subdomain_takeover_checker` | A05:2021 | High | Dangling CNAME detection (29 cloud services) |
| `dependency_scanner` | A06:2021 | Medium | JS library CVE checking (jQuery, Angular, Lodash, etc.) |

### Reconnaissance (12 modules)

| Module | Purpose |
|--------|---------|
| `subdomain_enum` | Certificate transparency (crt.sh) + DNS brute-force |
| `tech_fingerprint` | CMS/framework/server detection via headers, cookies, paths |
| `endpoint_discovery` | JS bundle parsing, robots.txt, sitemap.xml |
| `shodan` | Exposed services and ports (requires API key) |
| `wayback_recon` | Historical URLs from archive.org |
| `git_leak_scanner` | .git, .env, config files, database backups |
| `robots_sitemap` | robots.txt disallowed paths + sitemap.xml URL extraction |
| `dns_recon` | DNS records (MX, TXT, NS, CNAME) + SPF/DMARC audit |
| `cms_detector` | WordPress, Joomla, Drupal, Magento, Shopify + plugin enumeration |
| `port_scanner` | Top 25 web ports, banner grabbing, risky service alerts |
| `email_harvester` | Email/phone/social media extraction from target pages |
| `waf_detector` | WAF fingerprinting (Cloudflare, AWS WAF, Akamai, Imperva, Sucuri, etc.) |

---

## 📊 Dashboard Pages

1. **Operations Dashboard** — Stat cards, severity donut chart, activity feed
2. **New Scan** — 3-step wizard: target → modules → authorization confirmation
3. **Scan Detail** — Live progress bars, real-time finding stream via WebSocket
4. **Findings** — Target-grouped findings with severity chips, module filter, full-text search
5. **Finding Detail** — Full description, remediation, evidence viewer
6. **Reports** — PDF/DOCX generation and download
7. **Recon Explorer** — Interactive asset visualization
8. **Attack Surface Map** — Force-directed target graph
9. **Trend View** — Findings-over-time charts for regression tracking
10. **Settings** — Targets CRUD, theme toggle, API keys, scan config

---

## 📚 Documentation

| Document | Description |
|----------|-------------|
| [ROADMAP.md](ROADMAP.md) | 22-phase, 350+ item roadmap from v2.0 to v5.0 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design, component diagrams, data flow |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Module development template, code style, PR process |
| [SECURITY.md](SECURITY.md) | Responsible disclosure policy |
| [ETHICS_AND_SCOPE.md](ETHICS_AND_SCOPE.md) | Authorized use policy, legal compliance |
| [CHANGELOG.md](CHANGELOG.md) | Version history with detailed release notes |

---

## 🔒 Ethics & Authorization

> ⚠️ **RedForge is designed exclusively for authorized security testing.**

- **Scope Guard** enforces an allow-list (`authorized_targets.json`) — scans against unauthorized targets are blocked and logged
- **Authorization confirmation** is required before every scan launch
- **Full audit trail** records every action with timestamps
- Modules are validated against PortSwigger Web Security Academy and DVWA labs

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.11, FastAPI, SQLAlchemy (async), aiosqlite, httpx |
| Frontend | React 19, Vite, Recharts, Lucide Icons |
| Database | SQLite (dev) / PostgreSQL (prod) |
| Reporting | ReportLab (PDF), python-docx (DOCX) |
| Real-time | WebSocket (FastAPI native) |
| Security | CVSS 3.1 scoring, OWASP mapping, scope enforcement |

---

## 👤 Author

**Preet Makadiya**
- Self-taught offensive security enthusiast
- Category: Offensive Security / Penetration Testing Automation

---

## 📄 License

MIT License — See [LICENSE](LICENSE) for details.
