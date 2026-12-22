# SINKMESH

**SINKMESH** is a single-host, identity-aware **RFC 8484 DNS-over-HTTPS (DoH) sinkhole**, policy time-machine, and behavioural DNS anomaly monitor designed for private **Tailscale** tailnets.

---

## Architecture

SINKMESH runs as a single self-contained process bound strictly to loopback (`127.0.0.1:8000`) behind **Tailscale Serve**:

```text
Enrolled Browser / DoH Client
        │  HTTPS POST/GET /doh/<client-token>/dns-query (Tailscale Serve TLS)
        ▼
Tailscale Serve (private tailnet only — NEVER Funnel)
        │  HTTP loopback (127.0.0.1:8000) + Tailscale-User-Login identity header
        ▼
FastAPI + Uvicorn (backend.main:app)
  ├─ Client Auth & Token-Bucket Rate Limiter (SHA-256 hashed per-client tokens)
  ├─ Policy Engine & Time Machine (immutable versions, scoped exceptions, shadow mode, historical replay)
  ├─ Positive-Only LRU TTL DNS Cache (dnspython wire codec, AD flag cleared)
  ├─ Upstream DoH Forwarder (httpx AsyncClient -> configured upstream DoH resolver)
  ├─ Post-Upstream CNAME Uncloaking Inspector (blocks CNAME chains resolving to blocked domains)
  ├─ Sliding-Window Behavioural Anomaly Engine (entropy, label length, NXDOMAIN ratio, QPS)
  ├─ SQLite WAL Persistence (SQLAlchemy 2.x + aiosqlite)
  └─ Compiled React + Tailwind Admin SPA (frontend/dist served from /)
```

---

## Quick Start

### 1. Python Environment & Dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
```

### 2. Configuration (`.env`)

Copy `.env.example` to `.env` and configure operator access:

```powershell
Copy-Item .env.example .env
.\.venv\Scripts\python -m scripts.create_admin
```

Edit `.env` (never commit `.env` to version control):
- `HOST=127.0.0.1` and `PORT=8000` (keep loopback-only).
- `ADMIN_TAILSCALE_USERS=you@example.com` (comma-separated Tailscale logins allowed into the admin UI/API).
- `LOCAL_ADMIN_TOKEN=<token-from-create_admin>` (for local loopback / fallback admin login).
- `PUBLIC_BASE_URL=https://<your-node>.<your-tailnet>.ts.net` (optional; ensures enrolled client DoH URLs use your tailnet FQDN).

### 3. Initialize Database & Seed Default Policy

```powershell
.\.venv\Scripts\python -m backend.database.init_db
.\.venv\Scripts\python -m scripts.seed_demo_data
```

`seed_demo_data` is idempotent and ensures initial active **Policy Version 1** exists with suffix block rules for `ads.lab.test.` (`0.0.0.0` / `::`) and `tracker.lab.test.`.

### 4. Build Frontend Dashboard (if `frontend/dist/index.html` is absent or modified)

```powershell
Push-Location frontend
npm install
npm run build
Pop-Location
```

### 5. Start SINKMESH on Loopback

```powershell
.\.venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` locally and sign in with your `LOCAL_ADMIN_TOKEN` (or access via your tailnet URL below for automatic Tailscale identity sign-in).

---

## Tailscale Serve Private Cutover & Browser DoH Setup

We use **Tailscale** (with **MagicDNS**, **HTTPS Certificates**, and **Tailscale Serve**) to connect devices privately over an encrypted mesh network. All participating devices must be signed into the **same Tailscale account (or joined to the same single tailnet)** so they can discover and reach each other by their `*.ts.net` names.

### Expose Privately on Your Tailnet

Publish loopback port `8000` over automatic tailnet HTTPS using **Tailscale Serve**:

```powershell
tailscale serve 8000
tailscale serve status
```

> **CRITICAL SECURITY RULE:** Always use `tailscale serve` (private to authenticated devices on your tailnet). **NEVER run `tailscale funnel`**—SINKMESH is not an open public resolver, and Funnel would expose DoH and admin endpoints to the public Internet.

### Configure Chrome / Chromium / Edge Custom DoH

1. Open the SINKMESH dashboard (`https://<node>.<tailnet>.ts.net/`), navigate to **Clients**, and enroll a client (e.g., `Laptop-Chrome`).
2. Copy the **one-time POST default DoH URI**:
   ```text
   https://<node>.<tailnet>.ts.net/doh/<secret-client-token>/dns-query
   ```
   *(Use the plain `/dns-query` POST URI in Chromium browsers; RFC 8484 `GET` with `{?dns}` is also supported for template-based clients).*
3. In Chrome / Chromium:
   - Go to **Settings -> Privacy and security -> Security -> Advanced -> Use secure DNS**.
   - Select **With: Custom** and paste the enrolled DoH URI.
   - Disable fallback / clear browser host cache (`chrome://net-internals/#dns` -> **Clear host cache**) when testing immediate policy switches.

> **OPSEC / SCREENSHOT WARNING:** Per-client DoH URLs embed bearer credentials (`/doh/<token>/dns-query`). Never expose raw client DoH URLs, tokens, or `.env` secrets in screenshots, screen recordings, or shared logs. SINKMESH automatically redacts `/doh/<redacted>/` in Uvicorn access logs and benchmark outputs.

---

## Verification, Simulation, Benchmarking & Testing

Enroll a test client via the dashboard (or `POST /api/v1/clients`) to obtain `<client-token>`, then run:

### Ad-Hoc DoH Wire Query (`scripts.doh_client`)
```powershell
.\.venv\Scripts\python -m scripts.doh_client `
  --endpoint http://127.0.0.1:8000/doh/<client-token>/dns-query `
  --name ads.lab.test `
  --type A
```

### End-to-End Smoke Check (`scripts.smoke_test`)
Verifies `/api/v1/health`, allowed resolution, `A` (`0.0.0.0`) + `AAAA` (`::`) sinkholing, and cached repeat resolution:
```powershell
.\.venv\Scripts\python -m scripts.smoke_test `
  --base-url http://127.0.0.1:8000 `
  --token <client-token>
```

### Synthetic Traffic & Anomaly Simulation (`backend.simulation.traffic_generator`)
Emits real RFC 8484 DNS wire queries across deterministic profiles (`normal`, `tracker`, `dns-anomaly`, `burst`, `mixed`):
```powershell
.\.venv\Scripts\python -m backend.simulation.traffic_generator `
  --endpoint http://127.0.0.1:8000/doh/<client-token>/dns-query `
  --profile dns-anomaly `
  --qps 25
```

### Performance Benchmark (`scripts.benchmark`)
Measures sequential latency (`median_ms`, `p95_ms`, `max_ms`) across **Blocked synthetic (`A`)**, **Cached (`A`)**, and **Upstream fresh (`A`)** classes, plus before/after `/api/v1/health` cache hit ratio (with automatic token redaction):
```powershell
.\.venv\Scripts\python -m scripts.benchmark `
  --endpoint http://127.0.0.1:8000/doh/<client-token>/dns-query `
  --base-url http://127.0.0.1:8000 `
  --count 100 `
  --json-out data/benchmark.json
```

### Offline Test Suite (`pytest`)
All tests run completely offline (`httpx.ASGITransport` + `httpx.MockTransport` + in-memory SQLite) with `filterwarnings = error`:
```powershell
.\.venv\Scripts\python -m pytest -q
```

---

## Fallback Hotspot / Private LAN Mode

If Tailscale coordination or tailnet connectivity is unavailable during an isolated demo:
1. Keep `uvicorn` bound to `127.0.0.1:8000` for same-host browser/CLI demonstrations (Chromium permits custom `http://127.0.0.1:8000/doh/<token>/dns-query` or local HTTPS reverse proxy endpoints on loopback).
2. If demonstrating across two devices on an isolated private hotspot/LAN without Tailscale, front `127.0.0.1:8000` with a local TLS reverse proxy bound only to the private hotspot interface IP (browsers require `https://` for non-loopback DoH endpoints) and authenticate to the dashboard using `LOCAL_ADMIN_TOKEN`. Never bind unauthenticated admin headers on non-loopback interfaces (SINKMESH ignores `Tailscale-User-Login` unless the socket peer is loopback).

---

## Known Limitations

- **Browser / DoH-Client Scope Only:** SINKMESH enforces policy for applications configured to use its RFC 8484 DoH endpoint (e.g., Chrome/Chromium/Edge/Firefox or CLI DoH clients). It does not intercept OS-wide UDP/TCP port 53 DNS traffic or hardcoded non-DoH resolvers.
- **No Local DNSSEC Validation (`AD` Cleared):** SINKMESH relies on its HTTPS upstream DoH resolver (`UPSTREAM_DOH_URL`) for transport integrity and upstream validation, unconditionally clears the `AD` (Authenticated Data) bit on downstream responses because it does not perform local cryptographic DNSSEC chain validation, and partitions cache entries by `(qname, qtype, qclass, DO, CD)`.
- **Single-Host Architecture:** Policy snapshots, the positive-only LRU DNS cache, sliding anomaly windows, and the SQLite WAL database live on a single host; multi-node state replication is out of scope.
- **Heuristic Behavioural Anomaly Scoring:** The anomaly detector uses deterministic sliding-window heuristics (Shannon label entropy, max label length, unique-name ratio, NXDOMAIN ratio, and query rate). Alerts are strictly **advisory** (`MEDIUM` / `HIGH`) and never automatically quarantine or revoke a client without explicit operator action.
