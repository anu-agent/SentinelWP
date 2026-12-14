# SentinelWP — WordPress Security Sentinel (v5.1.0 Horizon)

Enterprise-grade, non-destructive WordPress security assessment, posture management, and distributed vulnerability orchestration platform.

**Version 5.1.0 (Horizon)** builds on v5.0 with a **Canonical Portfolio Technology Inventory** (`Assets → Technologies`) for WordPress core, plugins, and themes with drill-down to affected assets, deduplicated per-asset version tracking with stale pruning (`010_technology_inventory_canonical`), an expanded 92-template finding title catalog, and polished dashboard analytics, favicons, and CSP hardening.

SentinelWP is an advanced enterprise security auditing platform designed to evaluate the security posture of WordPress websites and web applications at scale. Production deployments use a **stateless Flask/Gunicorn web tier**, **Celery workers**, **Redis**, and **PostgreSQL**; local development can run against **SQLite** with the same application code. SentinelWP provides deep attack surface reconnaissance, configuration audit, and vulnerability intelligence without performing destructive actions.

---

## SentinelWP v5.1.0 Horizon

| Capability | What you get in v5.1 |
|------------|----------------------|
| **Portfolio Technology Inventory** | `Assets → Technologies` tab with canonical per-asset tracking of WordPress Core, plugins, and themes, search/type filtering, cross-tab badge counts, and drill-down to affected assets (`/asset/<id>?tab=tech`). |
| **Canonical Sync & Stale Pruning** | Unique component identity (`uq_tech_obs_identity`, Alembic `010_technology_inventory_canonical`), version preservation across passive rescans, and retention-based pruning (`TECH_INVENTORY_STALE_DAYS`). |
| **Composable dashboard widgets** | Customize Widgets panel; defaults = KPI strip, severity donut, top-risk assets, horizontal top-risk categories, monitoring health, recent scans. |
| **Optional widgets (ready to enable)** | SLA & KEV spotlight, grade mix, portfolio coverage, authorization posture — extend via `core/dashboard_widgets.py`. |
| **Asset favicons & app icon** | Safe proxy `/asset/<id>/favicon` (CDN + SSRF-gated origin fetch, globe SVG fallback, disk cache) and root `/favicon.ico`. |
| **Finding title catalog** | 92 standardized vulnerability title templates exposed via `GET /api/v1/finding-titles`. |
| **Mobile-first & theme-aware UI** | Responsive grids, Dark/Light analytics parity, and Google Fonts CSP compliance. |
| **Continuity from 4.x** | Enterprise Docker / Postgres / Celery / RBAC / SSRF / detection integrity unchanged; see v4.1.0 notes below. |

---

## Security & Accuracy Audit Remediation (December 2026)

A full audit of architecture, scoring, scanners, vulnerability intelligence, security and persistence was followed by nine remediation steps (0–8). Each step ships regression tests (`tests/test_step0_*` … `tests/test_step8_*`) that fail on the previous code.

| Area | What changed |
|------|--------------|
| **Authentication** | Removed a hard-coded login backdoor for `admin`. OIDC now validates `iss`/`aud`/`azp`/`exp`/`iat`/`nonce` (state and nonce are single-use), keys SSO users on issuer + subject and only maps users to existing, active tenants. Every request reloads the user from the database: disabled or deleted users, and sessions issued before a password change, are logged out. Password hashes are compared in constant time. |
| **Platform vs tenant admin** | Whole-database export/import and tenant offboarding are restricted to admins of the platform tenant (`WSA_PLATFORM_TENANT_ID`). Viewers can no longer write through the API; risk acceptance only goes through its approval workflow; access requests are routed to the right tenant. |
| **Network safety** | Target IPs are validated *at connect time* (no DNS-rebinding window); response bodies are streamed and capped at 10 MiB; trusted third-party calls verify TLS. |
| **Vulnerability intelligence** | Correct version comparison (`1.0` = `1.0.0`, `v` prefixes, non-numeric versions), empty affected ranges reported as unverified, per-record dedup, stable finding fingerprints (no duplicates when the detected version changes), theme CVE matching, and an update finding for WordPress branches older than every tracked branch. |
| **Passive mode & false positives** | The `passive` profile only reads the homepage (plus TLS/DNS/WHOIS/security.txt). Exposure, headers, WAF, enumeration and core checks now need real evidence (login form vs. dashboard, real `debug.log` lines, stock `readme.html` markers, WP 5.5+ login oracle, RSS display names ≠ usernames). WordPress installed in a sub-directory is scanned at its real root. |
| **One scan engine** | `core/scan_engine.py` is shared by the synchronous, in-process async and Celery runners: same finding lifecycle (fingerprints, SLA, priority, reopen), asset posture, technology inventory, differential and notifications. Scans can no longer stay `RUNNING` forever (failures are recorded, stale local scans are recovered), cancellations are honoured between scanners, and `wordpress_*`/`wp_*` metadata always agree. New HIGH/CRITICAL findings are sent to enabled webhook/Slack/Teams integrations (`finding.created`). |
| **Scoring** | INFO findings and scanner errors no longer raise the score; `compromise_indicator` (×1.5) and `rest_api` (×1.1) have category multipliers; the category breakdown adds up to the score; marking a finding `FALSE_POSITIVE` rescores its scan; a critical non-KEV finding can reach **P1** (score ≥ 65). |
| **Persistence** | Re-saving a tenant, asset, schedule, discovery scope, business unit or service no longer deletes its child rows (`INSERT OR REPLACE` → UPSERT). PostgreSQL parity for user management, `get_scan` (with findings) and the asset monitoring columns. The Excel import is tenant-scoped; the operational reset keeps the audit log. |
| **False-positive triage** | Marking a finding `FALSE_POSITIVE` requires a written justification of at least 10 characters (UI, `POST /finding/<id>/status` and `POST /api/v1/findings/<id>/status`; the API answers `400 {"error": "Justification required"}`). The reason, author and time are stored on the finding (`false_positive_reason/by/at`), shown on the finding page and recorded in the history and audit trail; they are cleared when the finding leaves `FALSE_POSITIVE`. Enforced in both the SQLite and PostgreSQL backends. |
| **User interface** | Reworked design system in `templates/base.html`: refined dark and light palettes (severity colours readable in both), consistent form controls with focus rings, pill badges, quieter tables with uppercase headers, flash messages with icon/dismiss for every category, accessible user menu (keyboard, `Escape`, ARIA), skip link, reduced-motion support. Mobile navigation drawer below 1024 px; login and public pages centred with their own layout. Timestamps are shown as `YYYY-MM-DD HH:MM` (`fmt_dt` filter), user names instead of user ids on the finding page, and fixed layout bugs (Settings overflowing to the right, lifecycle bar on the finding page, dashboard legend contrast, redundant chart, broken favicons). |
| **Jira & ServiceNow ticketing** | Real integrations replace the simulated ones (which invented ticket numbers without calling any server). Administrators configure them in **Settings → Integrations**: base URL, Jira project / issue type or ServiceNow table, basic or bearer authentication, optional auto-close. *Test connection* checks credentials and project. From a finding, analysts create a ticket (Jira REST API v2 for Cloud, Server and Data Center; ServiceNow Table API for `incident` or `sn_si_incident`), refresh its status, and, with auto-close, the ticket is closed when the finding is verified, closed or marked false positive. A Celery beat task syncs open tickets every 15 minutes. Tokens are stored encrypted (Fernet, key from `WSA_INTEGRATION_KEY` or derived from `WSA_SECRET_KEY`), bound to their integration and never shown again; changing the URL, username or auth type requires entering the token again. Calls are HTTPS-only, do not follow redirects, cap responses at 1 MiB, use a per-integration circuit breaker and the connect-time SSRF guard; private networks need `WSA_INTEGRATIONS_ALLOW_PRIVATE_NETWORK=true`. Set `SENTINELWP_PUBLIC_URL` to include a link back to the finding in tickets. Tickets left by the earlier simulated adapters are shown as *Legacy* and never synced. In multi-container deployments, give the web app and the Celery workers the same `WSA_INTEGRATION_KEY` (or `WSA_SECRET_KEY`), otherwise workers cannot decrypt the tokens. |
| **Findings workspace** | Filters match the real `FindingStatus` values (the old *Resolved* / *Accepted* options matched nothing) and Severity offers *Info*. The *Critical & High (P1 / KEV)* tab shows exactly that: critical or high severity, P1 band, or CISA KEV. The table shows the asset's name (linked), readable categories and SLA states (*On Track*), the real confidence (`95% · HIGH`), user names instead of ids and finding titles instead of truncated UUIDs in the remediation and exception tabs. Server-side sort by Severity, Priority, SLA due date and Discovered; safe pagination (non-numeric or out-of-range `page`/`page_size` fall back to defaults, `page_size` ≤ 200) with links that keep every filter, also applied to `/api/v1/findings`, `/api/v1/assets`, asset lifecycle and the vulnerability list. Bulk actions move the selected findings to *In Progress* or *Remediated* in one CSRF-protected request (governance states such as false positive or risk acceptance keep their own workflow). Empty states explain what to do next. |
| **Global search** | `Ctrl+K` / `⌘K` (or *Search…* in the sidebar) opens a search palette over assets, findings and business units, backed by `GET /api/v1/search`, which now returns only display fields and a link per result, scoped to the tenant (it previously crashed on findings and returned whole records). |
| **Frontend & CSP** | The design system lives in `static/css/sentinel.css`, the behaviour in `static/js/app.js` (theme, navigation, menus, confirmations, modals, bulk selection, search) and `static/js/dashboard.js`; assets are cache-busted with `?v=<version>`. Templates carry no inline `<script>`, `on*=` handlers, `<style>` blocks or `style=""` attributes (intent is declared with `data-*` attributes, one-off styles are generated classes in `static/css/utilities.css`), dashboard data is passed as a non-executable JSON block, Chart.js 4.4.1 is vendored in `static/vendor/chartjs` (no CDN) and fonts fall back to the system stack (no Google Fonts). The Content-Security-Policy is now `script-src 'self'` and `style-src 'self'` (no `'unsafe-inline'`) with `object-src 'none'`, `base-uri 'self'` and `form-action 'self'`; the widget customizer builds its DOM with `createElement`/`textContent` instead of `innerHTML`. |
| **API & performance** | `/api/v1/*` writes authenticated by the session cookie must send the CSRF token (`X-CSRFToken`); API-key clients are unaffected. Findings counters on the findings page, dashboard and `/metrics` use SQL `GROUP BY` (`repository.count_findings_by`) instead of loading up to 2,000 findings into memory. The scanners of one scan share the homepage response (`scanners/scan_context.py`), so it is downloaded once instead of about six times; `WSA_SCANNER_CONCURRENCY` (default 1, max 4) optionally runs the scanners after WordPress detection on a small thread pool, with results in profile order and cancellation still honoured. PostgreSQL parity fixes: portfolio open-findings and open-critical counts were missing, findings without an asset were left out, verified/remediated findings were counted as open, and *risk accepted* counted a status that does not exist (`ACCEPTED`). |
| **Code structure** | `app.py` (about 360 lines) only builds the Flask app, its middleware and hooks: every route lives in a blueprint under `routes/` (`auth`, `dashboards`, `assets`, `scans`, `findings`, `admin`, `tenancy`, `api_v1`, `ops`, shared helpers in `common.py`). URLs and endpoint names are unchanged (`url_for("findings_list")` still works) thanks to `routes/blueprint.py`. Every route that dispatches a scan is in `routes/scans.py`, the single patch point for `start_async_scan`, `SCAN_EXECUTION_BACKEND` and the SSRF preflight. |
| **Debt** | Removed the dead `core/auth.py` and the disabled brute-force scanner; `full` is an explicit alias of `safe-active`; logout is a CSRF-protected `POST`; `/metrics` is restricted; silent `except Exception: pass` blocks now log at DEBUG; the test suite cannot reach the network or start background scans. |

**Behaviour changes to be aware of:** scores and P1–P4 bands are recomputed with the rules above (scans that were inflated by INFO findings get lower scores); username-enumeration and open-registration findings are MEDIUM instead of HIGH; HSTS missing is MEDIUM; a `GET /logout` no longer logs out; `/metrics` answers only loopback/private addresses unless `WSA_METRICS_TOKEN` or `WSA_METRICS_PUBLIC` is set. Marking a false positive without a justification is rejected (UI flash / API `400`).

---

## SentinelWP v4.1.0 Enterprise

**Version 4.1.0** is the integrated enterprise release on the public GitHub repository ([release notes](docs/release/RELEASE_NOTES_v4.1.0.md), [CHANGELOG](CHANGELOG.md)).

| Capability | What you get in v4.1.0 |
|------------|-------------------------|
| **Enterprise Docker Compose** | Production topology in [`docker-compose.prod.yml`](docker-compose.prod.yml): Nginx TLS gateway, Gunicorn web, Celery scan/intel workers, Beat scheduler, PostgreSQL 16, Redis 7, ephemeral migrate job. |
| **Flask / Gunicorn, PostgreSQL, Redis, Celery & Beat** | HTTP layer enqueues durable work; scanners run in worker processes, not in request threads. Beat drives scheduled scans with slot deduplication. |
| **Multi-tenant auth & RBAC** | Workspace-scoped data, roles (Admin / Analyst / Viewer), optional organization slug at login, centralized object authorization (404 on cross-tenant access). |
| **WordPress scanning & vuln intelligence** | Multi-signal WP detection, passive/safe-active/full modes, local Wordfence/CISA KEV pipeline and Threat Intelligence UI. |
| **Detection integrity** | Soft-404 anti-FP, authoritative local CVE matching, optional advisory OSV, PHP webshell *indicators* (verify manually) — see [ENTERPRISE_DETECTION_INTEGRITY.md](docs/ENTERPRISE_DETECTION_INTEGRITY.md). |
| **Atomic Scan Job claiming** | Workers claim jobs with database-level atomicity to prevent duplicate execution under horizontal scale. |
| **SSRF security controls** | Target validation blocks private ranges and unsafe hosts at submission and again in workers (fail-closed). |
| **Finding lifecycle & reporting** | Normalized findings, remediation workflow, executive PDF/HTML/Excel/SARIF exports. |
| **Backup, restore & Alembic migrations** | Head revision `009_sprint11_schema_parity`; scripted PostgreSQL backup/restore and env validation for production. |

**Documentation (start here for production):**

- [Ubuntu / Docker deployment](docs/DEPLOYMENT_UBUNTU.md)
- [Production configuration](docs/PRODUCTION_CONFIGURATION.md)
- [Security hardening](docs/SECURITY_HARDENING.md)
- [Enterprise detection integrity](docs/ENTERPRISE_DETECTION_INTEGRITY.md)
- [Backup & recovery](docs/BACKUP_RECOVERY.md)
- [Upgrade & rollback](docs/UPGRADE_ROLLBACK.md)
- [Operations runbook](docs/OPERATIONS_RUNBOOK.md)
- [GitHub integration notes (v4.1.0)](docs/release/GITHUB_INTEGRATION_v4.1.0.md)

---

## Key Features

- **Canonical Portfolio Technology Inventory (v5.1)**: `Assets → Technologies` catalog tracking WordPress Core, plugins, and themes across all tenant assets with deduplicated per-asset versions, passive-rescan version preservation, stale pruning (`TECH_INVENTORY_STALE_DAYS`), and drill-down to affected assets.
- **Composable Posture Dashboard (v5)**: Per-browser widget preferences with catalog defaults; optional SLA/KEV, grade mix, coverage, and authorization widgets.
- **WordPress Favicon Resolution**: Tenant-scoped favicon proxy with public CDN lookup and SSRF-safe origin fallback.
- **Mobile-Responsive Operations UI**: Dashboard widgets reflow for small screens without losing drill-downs.
- **Real-Time Visual Analytics & Database Governance**: Chart.js exposure distribution donut, ranked top-risk assets, and category bars with full database export, import, purge, and reset controls in Settings.
- **Automated REST API & Title Catalog**: Scoped REST API (`POST /api/v1/scans`, `GET /api/v1/scans/<id>`) and vulnerability finding title catalog (`GET /api/v1/finding-titles`) for integration with external dashboards and translation workflows.
- **Modern Vulnerabilities & DevOps Exposure Auditing**: Active and passive detection for modern cloud/containerized WordPress threats:
  - **Git Repository Exposure**: Checks `/.git/HEAD` and `/.git/config` with commit hash validation to prevent full source code and commit history dumping.
  - **Environment Configuration Leaks**: Audits exposed dotenv files (`/.env`, `/.env.local`, `/.env.production`) across modern Docker, Bedrock, and Roots deployments with automatic secret redaction.
  - **Database Management & Diagnostic Tool Leaks**: Probes for exposed standalone database managers (`adminer.php`) and diagnostic scripts (`phpinfo.php`).
  - **Live Secrets in Sample Files**: Detects if `wp-config-sample.php` was accidentally populated with live production database credentials.
- **Anti-False-Positive Engine (*Soft-404 Payload Inspection*)**: Shared soft-404 heuristics across plugin probing, exposure checks, and PHP artifact scans — prefers false negatives over alarmist hits on themed 200 OK error pages.
- **PHP Webshell Indicators (safe-active/full)**: Bounded path probes + conservative signatures (`PhpArtifactScanner`). Findings are *Likely* / *Suspicious* with `verification_required` — never labeled confirmed compromise from HTTP alone.
- **Privilege Escalation & WAF Bypass Detection**:
  - **Open User Registration Audit**: Probes `wp-login.php?action=register` to detect if `users_can_register` is enabled, eliminating the primary attack vector for subscriber-to-admin privilege escalation CVEs.
  - **REST API WAF/Rewrite Bypass**: Tests `/?rest_route=/wp/v2/users` to verify if static path-based WAF or Nginx blocks on `/wp-json/` can be bypassed.
- **Modern Security Isolation Headers**: Audits modern browser isolation controls including `Cross-Origin-Opener-Policy` (COOP), `Cross-Origin-Resource-Policy` (CORP), and `Cross-Origin-Embedder-Policy` (COEP) alongside traditional HSTS and CSP.
- **Initial Setup Wizard**: Zero default credentials. A guided setup wizard (`/setup`) forces the creation of a custom primary Administrator account on first launch.
- **User Panel & Preferences (`/settings`)**: Dedicated user hub for account preferences, password changes, theme toggling, changelog access, and admin user management.
- **Dark & Light Theme Switcher**: Instant switching between Dark Mode (default) and Light Mode (White) with automatic persistence.
- **Streamlined Navigation UI**: Cleaned up navigation bar separating scanning tools from admin controls to streamline workflow.
- **Non-WordPress Target Identification**: Automatically identifies domains without WordPress installed and labels them clearly as `"Not WordPress"` in database records, dashboards, and reports.
- **Automated Threat Intel Auto-Sync**: Automatically syncs Wordfence & CISA KEV feeds on application startup and recurs every 30 minutes in the background.
- **Column-by-Column Table Filters**: Real-time column header search and dropdown filters on dashboard and scan history.
- **Admin Full Database Export**: One-click multi-sheet Excel export (`Scan History` & `All Findings Log`) available to Administrator accounts (`/admin/export-db`).
- **Strategic Executive Summary (CISO / Board Ready)**: Executive risk ratings (*CRITICAL ATTENTION REQUIRED*, *MODERATE RISK*, *STRONG POSTURE*) and a 3-tier prioritized Action Plan with SLA windows (0-48h, 7-14d, Continuous) across PDF, HTML, and Excel reports.
- **Enterprise PDF Report Engine**: Zero-overlap layout utilizing ReportLab `Paragraph` flowables inside table cells, dynamic two-pass page footers ("Page X of Y"), Executive Summary cards, and Risk Distribution matrices.
- **Interactive HTML & Multi-Sheet Excel Reports**: Rich responsive HTML reports with live severity tabs and text search, alongside formatted multi-sheet Excel workbooks (`Executive Summary` and `Findings Detail`).
- **SSRF Protection & Target Safety**: Integrated SSRF protection mechanism that automatically blocks requests to private IP subnets (127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16, etc.) and local hostnames.
- **Async Background Scans & Live Progress**: Non-blocking thread-pool scan execution with real-time progress meter (0–100%) and AJAX status polling.
- **3 Scan Modes**:
  - **Passive** (Default): Zero-impact analysis of the homepage and linked public assets.
  - **Safe-Active**: Non-destructive checks against known WordPress endpoints and public files.
  - **Full**: Includes audit of common default credentials (limited to a maximum of 20 attempts).
- **Multi-Signal WordPress Detection**: Fingerprinting algorithm with aggregate confidence scoring (0.0 to 1.0) based on 8 independent signals (meta generator, asset paths, REST API, cookies, RSS feeds, etc.).
- **Scheduled Recurring Audits**: Background scheduler for automated periodic security scans (every 12h, 24h, or 7 days).
- **SMTP Email & Webhook Alerting**: Automated alert dispatching via SMTP email and Webhooks (Slack, Microsoft Teams, or custom endpoints) upon detecting Critical or High severity findings.
- **REST API & Cookie Audit**:
  - Full route discovery and namespace inspection via `/wp-json/` with privacy-first user endpoint auditing (no personal data stored).
  - Security flag analysis for HTTP response cookies (`Secure`, `HttpOnly`, `SameSite`).
- **Passive DNS & WHOIS Audit**: Native domain WHOIS socket parser (expiration and registrar tracking) combined with secure DNS-over-HTTPS (DoH) audits for SPF and DMARC mail protection records.
- **OASIS SARIF v2.1.0 Support**: Fully compliant SARIF exports for GitHub Actions and GitLab CI/CD pipeline integration.
- **Multi-Tenant Workspaces & Tenant Partitioning**: Complete tenant isolation architecture (`Tenant` domain model). Every scan, finding, scheduled audit, asset, and authorization is strictly scoped to the active workspace. Seamless backward-compatible migration automatically seeds legacy records under a protected default workspace (`default-tenant`).
- **Enterprise Asset Inventory & Asset 360**: Centralized enterprise target management (`/assets`) with automated URL canonicalization (HTTPS scheme normalization, default port removal, path preservation), asset tagging, environment tracking (Production, Staging, Development), and a dedicated Asset 360 profile (`/asset/<id>`) detailing historical scans and active security findings.
- **Scan Authorization Guardrails**: Pre-flight authorization enforcement (`ScanAuthorization` model) ensuring scans against targets in `safe-active` mode are strictly gated by valid, unexpired owner authorization. Attempts to execute safe-active scans without authorization fail closed (HTTP 403) and generate security audit alerts.
- **Centralized Tenant-Aware Object Authorization**: Enforces strict authorization policies across all routes and API endpoints (`core/authorization.py`). Unauthorized cross-tenant resource requests return `HTTP 404 Not Found` rather than `403 Forbidden` to prevent object enumeration and information disclosure (OWASP API1:2023 / BOLA prevention).
- **Immutable Security Audit Logging**: Tamper-evident, append-only security audit trail (`/audit`) capturing security-critical actions (login, asset management, scan authorization grant/revocation, scan execution, role modifications). Automatically redacts passwords, tokens, API keys, and session cookies from metadata before persistence.
- **Role-Based Access Control (RBAC)**: Multi-user management (Admin, Analyst, Viewer) with secure sessions.
- **Stateless Web Cluster Architecture**: The web tier validates, authorizes, creates durable `ScanJob` records, and enqueues tasks to Celery via Redis. Scanners NEVER execute within the HTTP request cycle.
- **PostgreSQL 16+ & Dual SQLite Support**: SQLAlchemy 2.x persistence layer with connection pooling, declarative models, and Alembic migrations. Full dual-compatibility with SQLite WAL mode for development.
- **Distributed Celery Worker Queues**: Segregated task queues (`scan`, `intel`, `maintenance`) for independent horizontal scaling. Threat intelligence synchronization runs isolated from scan workloads.
- **Centralized Celery Beat High-Availability Scheduler**: Atomic schedule claims backed by `ScheduledRun` unique constraints mathematically guarantee **0 duplicate scheduled scans** across distributed deployments.
- **Pre-Flight Worker Authorization Guardrail**: Celery workers re-validate asset scan authorization immediately prior to target analysis, failing closed (HTTP 403 / denied) if permissions expired while queued.
- **Automatic Stale Worker Recovery & Retries**: Active heartbeats flag worker crashes or timeouts, automatically retrying transient errors and recovering hung jobs.
- **Enterprise Observability**: Distributed trace correlation (`X-Request-ID`), Kubernetes liveness/readiness probes (`/health`, `/ready`), and Prometheus telemetry (`/metrics`).

---

## Enterprise Production Deployment (Docker Compose on Ubuntu Server LTS)

For enterprise-grade, high-availability deployments on Ubuntu Server LTS (22.04 / 24.04), SentinelWP provides a fully isolated, production-hardened Docker Compose topology:

- **Isolated Stack**: Nginx Gateway (TLS 1.3 termination, HSTS, rate-limiting), Gunicorn WSGI (`sentinelwp-web`), segregated Celery workers (`worker-scan`, `worker-intel`), autonomous scheduler (`beat`), PostgreSQL 16 (`db`), and Redis 7 (`redis`).
- **Container Hardening**: Python 3.12-slim, unprivileged non-root execution (`appuser` UID 1000), `read_only` filesystems, zero host exposure for PostgreSQL and Redis ports.
- **Automated Migrations**: Ephemeral `migrate` container with PostgreSQL advisory locking (`85504753`).

```bash
# 1. Clone repository (v5.0.0 on main)
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# 2. Configure environment & generate strong secrets
cp .env.production.example .env.production
chmod 600 .env.production
bash scripts/validate_prod_env.sh .env.production

# 3. Provision TLS certificate (or generate staging cert)
bash scripts/generate_self_signed_cert.sh

# 4. Build and start datastores
docker compose -f docker-compose.prod.yml build
docker compose -f docker-compose.prod.yml up -d db redis

# 5. Run database migrations and start application stack
docker compose -f docker-compose.prod.yml run --rm migrate
docker compose -f docker-compose.prod.yml up -d

# 6. Verify deployment
bash scripts/verify_deployment.sh --host 127.0.0.1
```

See the **v4.1.0 Enterprise** section above for links to the full deployment and operations library.

---

## Local Development & Standalone Installation Guide (Cross-Platform)

For **production**, use **Python 3.12** and [`requirements-prod.txt`](requirements-prod.txt) inside the Docker images (see CI and [`docs/release/CI_SECURITY_GATES.md`](docs/release/CI_SECURITY_GATES.md)). For **local development**, **Python 3.10+** is supported with [`requirements.txt`](requirements.txt) on **macOS**, **Linux**, and **Windows**.

---

### 1. macOS Installation

#### Prerequisites
- macOS 12+ (Intel or Apple Silicon)
- Homebrew & Python 3.10+

```bash
# Install Python 3 & Git via Homebrew
brew install python3 git

# Clone repository
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# Create virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Launch SentinelWP
python3 app.py
```

---

### 2. Linux Installation

#### Ubuntu / Debian

```bash
# Update repositories and install prerequisites
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git build-essential

# Clone repository
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# Create virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Launch SentinelWP
python3 app.py
```

#### RHEL / Fedora / AlmaLinux / Rocky Linux

```bash
# Install Python 3, Git, and build tools
sudo dnf install -y python3 python3-pip git gcc

# Clone repository
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# Create virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Launch SentinelWP
python3 app.py
```

#### Arch Linux / Manjaro

```bash
# Update repositories and install prerequisites
sudo pacman -Syu
sudo pacman -S --needed git python python-pip base-devel

# Clone repository
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# Create virtual environment and install dependencies
python -m venv .venv-sentinelwp
source .venv-sentinelwp/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Launch SentinelWP
python app.py
```

---

### 3. Windows Installation

#### Prerequisites
- Windows 10 / 11 / Windows Server 2019+
- [Python 3.10+](https://www.python.org/downloads/) (Make sure to check **"Add python.exe to PATH"** during installation)
- [Git for Windows](https://git-scm.com/download/win)

#### PowerShell / Command Prompt (CMD)

```powershell
# Clone repository
git clone https://github.com/melillopietro/SentinelWP.git
cd SentinelWP

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# PowerShell:
.\.venv\Scripts\Activate.ps1
# OR Command Prompt (CMD):
# .\.venv\Scripts\activate.bat

# Upgrade pip and install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# Launch SentinelWP
python app.py
```

---

### Accessing the Platform

1. Open your Web Browser and navigate to:
   `http://localhost:8080` (or `http://<SERVER_IP>:8080`)
2. Complete the initial setup wizard (`/setup`) to configure your primary Administrator account.

---

## Architecture & Technology Stack

**Production (v5.0.0 enterprise):**

- **Web**: Python 3.12, Flask, Gunicorn, Jinja2
- **Data**: PostgreSQL 16+ (SQLAlchemy 2.x, Alembic migrations), Redis 7
- **Workers**: Celery (queues: `scan`, `intel`, `maintenance`), Celery Beat for schedules
- **Edge**: Nginx TLS termination, health probes, Prometheus metrics where enabled
- **Reporting**: ReportLab (PDF), OpenPyXL (Excel), SARIF 2.1.0, CSV
- **Security**: SSRF guards, RBAC, audit log, rate limiting, optional strict DNS in production

**Local development (optional):**

- **Database**: SQLite (WAL) when `DATABASE_URL` is unset or points at a local file
- **Scan execution**: Can use local backend or Celery depending on `SCAN_EXECUTION_BACKEND` and stack configuration
- **Scan engine**: every backend runs scans through `core/scan_engine.py` (scanners → intelligence and score → finding lifecycle, asset posture, inventory, differential, notifications)

**Code layout:**

- `app.py`: Flask app, middleware, request hooks, template filters, CSP
- `routes/`: blueprints for authentication (`auth.py`), dashboards and reports (`dashboards.py`), assets (`assets.py`), scans and scan dispatch (`scans.py`), findings (`findings.py`), administration (`admin.py`), users and tenants (`tenancy.py`), the REST API (`api_v1.py`) and health/readiness/metrics (`ops.py`); endpoint names are the historical ones
- `templates/`: Jinja pages; `static/css`, `static/js`, `static/vendor`: stylesheets (`utilities.css` holds the generated classes that replaced inline styles), behaviour and vendored libraries (no inline scripts or styles, no CDN)
- `core/`: domain, persistence (SQLite in `core/repository.py`, PostgreSQL in `core/db/`), shared query vocabulary in `core/finding_query.py`
- `scanners/`: scanners, connect-time SSRF guard, per-scan shared context

**Running the tests:**

```bash
.venv/bin/python -m pytest -q
```

The suite blocks outbound network connections (loopback test servers are allowed) and does not start background scan threads; mark a test `allow_network` or `allow_background_scans` to opt out.

---

- **WordPress Vulnerability Intelligence Pipeline (v3.3)**: Integrated offline local database pipeline driven by Wordfence Intelligence v3, CISA Known Exploited Vulnerabilities (KEV), and WordPress.org Plugin Popularity enrichment. Features deterministic version matching (`1.9` < `1.10`), CISA KEV active exploitation badges, CVSS 3.1 scoring, formula injection-safe export, and a dedicated Threat Intelligence Dashboard.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `WORDFENCE_API_KEY` | *(empty)* | Optional API key for Wordfence Intelligence v3 Production Feed |
| `NVD_API_KEY` | *(empty)* | Optional API key for NVD CVE enrichment |
| `VULN_INTEL_ENABLED` | `true` | Enable/disable vulnerability intelligence subsystem |
| `VULN_INTEL_SYNC_HOURS` | `24` | Refresh interval in hours for background feed sync |
| `VULN_INTEL_RETENTION_MONTHS` | `24` | Retain vulnerability records published within N months |
| `VULN_INTEL_STALE_AFTER_HOURS` | `48` | Display stale dataset warning if sync > N hours old |
| `POPULAR_PLUGIN_MIN_ACTIVE_INSTALLS` | `100000` | Minimum active installs threshold for popularity view |
| `WSA_PLATFORM_TENANT_ID` | `default-tenant` | Tenant whose admins are platform admins (whole-database export/import, tenant offboarding) |
| `WSA_SECRET_KEY_FILE` | `data/.secret_key` | Where a generated per-install secret key is stored when `WSA_SECRET_KEY` is unset outside production |
| `OIDC_EXPECTED_ISSUER` | *(OIDC issuer URL)* | Expected `iss` claim of ID tokens |
| `OIDC_DEFAULT_TENANT_ID` | *(empty)* | Tenant for SSO users whose token carries no tenant claim; without it they are denied |
| `WSA_SCANNER_TLS_VERIFY` | `false` | Verify the target's TLS certificate during scans (off so broken certificates can be reported) |
| `WSA_SCANNER_USE_ENV_PROXY` | `false` | Let scanners honour `HTTP(S)_PROXY` environment variables |
| `WSA_TEST_TARGET_ALLOWLIST` | *(empty)* | Non-production only: comma-separated private hosts/IPs that may be scanned (lab targets) |
| `WSA_METRICS_TOKEN` | *(empty)* | When set, `/metrics` requires `Authorization: Bearer <token>` |
| `WSA_METRICS_PUBLIC` | `false` | Serve `/metrics` to any address when no token is set (default: loopback and private networks only) |
| `WSA_SCANNER_CONCURRENCY` | `1` | Scanners run in parallel after WordPress detection (1 = sequential, max 4) |

---

## Recent Updates & Changelog (v5.0.0)

See [CHANGELOG.md](CHANGELOG.md) for the authoritative release notes.

### Unreleased — Security & accuracy audit remediation
- See [Security & Accuracy Audit Remediation](#security--accuracy-audit-remediation-december-2026) above and the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).

### v5.0.0 — Horizon Release (Composable Dashboard & Posture UX)
- **Composable Posture Overview**: Customizable widget grid (`core/dashboard_widgets.py`) with user toggle preferences and optional executive widgets (SLA/KEV, grade distribution, portfolio coverage, authorization posture).
- **Asset Favicons**: Safe asset favicon resolution proxy (`/asset/<id>/favicon`) with public CDN and SSRF-hardened origin fallback.
- **Mobile-Responsive UI**: Operations dashboard collapses seamlessly onto tablets and mobile devices.
- **Theme Parity**: Native Dark and Light theme styling for analytics and dashboard elements.

### v4.2.0 — Real-Time Visual Analytics & False Positive Hardening
- **Real-Time Visual Analytics**: Interactive Chart.js widgets for active exposure distribution, top-risk assets, and category breakdown.
- **Database & Maintenance Governance**: Settings panel controls for database export, import/restore, data retention purge, and confirmation-gated reset.
- **REST API Scans v1**: Endpoints `POST /api/v1/scans` and `GET /api/v1/scans/<id>` for remote scan automation and integrations.
- **Vulnerability Title Catalog**: Canonical titles exposed via `GET /api/v1/finding-titles` for translation and downstream tools.
- **False-Positive Mitigation Suite**: Comprehensive hardening across 11 detection vectors.

### v4.1.0 — Enterprise Production Release (Sprint 11)
- **Containerized production stack** with Nginx TLS gateway, Gunicorn, Celery workers, Redis, and PostgreSQL 16.
- **Security remediation:** session RBAC, atomic scan job claims, SSRF preflight + worker enforcement, strict DNS in production.
- **Operations:** Alembic migrations through `009_sprint11_schema_parity`, backup/restore scripts, production env validation.
- **Multi-tenant login** with optional organization slug for duplicate usernames.

### v3.7.0 — Enterprise Phase 2: Workspaces, Asset Inventory & Scan Authorization
- **Multi-Tenant Partitioning & Workspace Context**:
  - Introduced `Tenant` domain model and multi-tenant partitioning across all application data.
  - Automatic zero-downtime migration backfills legacy records into `default-tenant`.
  - Global Jinja2 workspace context injection (`current_tenant`, `current_tenant_id`) with header workspace badges.
- **Enterprise Asset Inventory & Asset 360**:
  - Full CRUD inventory management (`/assets`, `/asset/new`, `/asset/<id>`, `/asset/<id>/edit`, `/asset/<id>/delete`).
  - Automated URL canonicalization utility (`core/canonical.py`) guaranteeing consistent scheme, port, and path handling.
  - Dedicated Asset 360 profile view aggregating scan history, active risk statistics, and authorization status.
- **Scan Authorization Guardrails**:
  - Added `ScanAuthorization` domain model for verified site ownership and scanning permissions.
  - Pre-flight authorization validation on active scans (`/scan/new`, `/scan/batch`, `/api/scan`) failing closed (`403 Forbidden`) when targets lack active authorizations.
  - Granular authorization lifecycle management with creation and instant revocation.
- **Centralized Object-Level Authorization (BOLA/IDOR Prevention)**:
  - Centralized policy engine (`core/authorization.py`) enforcing role hierarchy and tenant boundaries.
  - Cross-tenant access attempts return strict `404 Not Found` (rather than 403) to eliminate object enumeration.
- **Immutable Security Audit Logging**:
  - Append-only `audit_events` ledger recording all authentication, authorization, scan, and administrative actions.
  - Automatic pre-persistence sanitization redacting credentials, tokens, cookies, and secret keys.
  - Dedicated Administrator-only Audit Log dashboard (`/audit`).
- **PostgreSQL & Alembic Enterprise Migration Path**:
  - Complete blueprint (`docs/POSTGRESQL_MIGRATION_PLAN.md`) detailing schema migration, PostgreSQL Row-Level Security (RLS) policies, and dual-run cutover procedures.

### v3.6.0 — Modern Vulnerability Engine, User Panel & Enhanced Narrative Reports
- **Modern Vulnerability & DevOps Exposure Engine**:
  - Detection of exposed Git repositories (`/.git/HEAD`) with SHA commit hash verification.
  - Detection of environment configuration files (`/.env`, `/.env.local`, `/.env.production`) across Docker and containerized setups.
  - Detection of standalone database management tools (`adminer.php`) and diagnostic scripts (`phpinfo.php`).
  - Detection of live database credentials accidentally stored in `wp-config-sample.php`.
- **Anti-False-Positive Engine (*Soft-404 Payload Inspection*)**: Multi-layer inspection ensuring that HTTP 200 responses returning custom HTML 404 pages are not falsely reported as sensitive file leaks.
- **Privilege Escalation & Route Bypass Audits**:
  - Open user registration auditing (`users_can_register`) on `wp-login.php?action=register`.
  - WAF/rewrite bypass testing on REST API user enumeration using `/?rest_route=/wp/v2/users`.
- **Modern Security Isolation Headers**: Automated auditing for `Cross-Origin-Opener-Policy` (COOP) and `Cross-Origin-Resource-Policy` (CORP).
- **Python 3.12+ Engine Modernization**: Full deprecation cleanup migrating legacy `datetime.utcnow()` to timezone-aware `datetime.now(timezone.utc)`.
- **Synchronized CVE Pipeline**: Full parity between asynchronous UI scans and synchronous CLI/batch scans with live OSV.dev and local intelligence correlation.
- **User Panel & Preferences (`/settings`)**: Unified settings page for theme selection, password changes, admin user management, and database backup/restore.
- **Narrative Executive Summaries & SLA Action Plans**: Speaking narrative reports in PDF, HTML, and Excel with 3-tier prioritized SLA remediation plans (0-48h, 7-14d, Continuous).
- **GitHub Update Checker**: Automatic update verification comparing local git commit against official GitHub repository releases/commits.
- **Admin Database Backup & Restore**: Full database export and lossless Excel import capability for cross-instance migration.
- **Dark & Light Themes**: Modern Dark/Light theme customizer with instant zero-flash switching.

### v3.5.0 — Non-WP Domain Identification & 30-min Auto-Sync
- **Wordfence Intelligence v3 Integration**: Automated background feed ingestion for WordPress Core and plugin vulnerabilities with CVSS 3.1 scoring, CWE classification, and affected version ranges.
- **CISA KEV Correlation**: Automatically flags vulnerabilities actively exploited in the wild with CISA Known Exploited Vulnerabilities badges and metadata.
- **WordPress.org Popularity Enrichment**: Syncs active install counts for plugins to prioritize high-impact vulnerabilities on widely deployed software.
- **Deterministic Version Matcher**: Custom version comparator supporting exact, open/closed intervals, unbounded ranges, and prerelease tags (`1.9` < `1.10`).
- **Threat Intelligence Dashboard & Search**: Dedicated UI dashboard (`/vuln-intel`) with critical vulnerability statistics, stale dataset alerts, manual sync triggers (Admin only), and a paginated, filterable database table (`/vuln-intel/list`).
- **Zero Network Impact During Scans**: All target scans execute version matching purely against the local SQLite database; zero external HTTP requests are performed during scan execution.
- **Enhanced Export Security**: Added formula injection protection (`=`, `+`, `-`, `@`) across CSV and Excel exports, HTML content escaping for external vulnerability descriptions, and SARIF 2.1.0 rule tags.

### v3.2.0 — Interactive Views & WHOIS Integration
- **Interactive Findings Detail View**: Expandable finding rows showing descriptions, remediations, references, and raw JSON metadata.
- **Native WHOIS Integration**: Registry server queries on port 43 for `.com`, `.it`, and `.eu` domains.
- **DNS & EOL Audits**: SPF/DMARC DoH queries, PHP/Apache EOL version detection, and RFC 9116 `/security.txt` checks.

---

## Security & Ethical Guidelines

SentinelWP is developed following safe security assessment practices:
- No default credentials; mandatory initial administrator account creation.
- No credential-guessing scanner of any kind; the `passive` profile issues no request beyond the homepage, TLS/DNS/WHOIS and `security.txt`.
- No destructive exploitation techniques or target database modifications.
- Automatic redaction of credentials and secrets detected in exposed configuration files (`content_redacted: True`).
- Alignment with OWASP web application security testing guidelines.

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
