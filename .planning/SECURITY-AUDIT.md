# AttackLens — Initial Source-First Security Audit

> **Scope**: Focused source-first review of `backend/attacklens/`, `backend/attacklens_main.py`, `frontend/src/`, `config/pipeline.yaml`, `Dockerfile`, and `docker-compose.yml`. No target code was executed or modified; no live endpoints were probed.
> **Coverage note**: This is a partial/targeted first pass. Connectors beyond `splunk.py` and `webhook.py`, `sigma_compile.py`, `ingest_sql.py` (lines 121–341), and `tools/` were not exhaustively audited and should be covered in a follow-up pass.

## What Already Looks Strong

- **Command execution**: `api_runs.py` and `api_integrations.py` invoke `subprocess.Popen` with argument lists (no `shell=True`).
- **Path confinement on runs**: `api_runs.py:confined()` and `confined_raw()` strictly enforce depth, `[A-Za-z0-9._-]` name parts, and forbid dot-directories.
- **SQL quoting**: `db.py:sql_str()` / `sql_list()` / `sql_path()` consistently quote string literals and paths with doubled single quotes.
- **Secrets at rest**: `secrets_store.py` uses Windows DPAPI (`CryptProtectData`, current-user scope) and refuses plaintext storage on Linux/Docker (HTTP 501).
- **Frontend XSS hygiene**: React text rendering is used throughout; no `dangerouslySetInnerHTML`, `innerHTML`, `eval()`, or `new Function()` found in `frontend/src/`. `SiemPivots.tsx` filters pivot URLs through `safeHttpUrl()`.
- **Docker port binding**: `docker-compose.yml` binds `127.0.0.1:${ATTACKLENS_PORT:-8000}:8000`.

---

## Confirmed Findings

### F-01 — Overly Permissive `local_roots` Default in `POST /api/uploads/local` (High)
- **Files**: `backend/attacklens/api_upload.py` (L65–L72, L281–L314), `config/pipeline.yaml` (L102)
- **Trust boundary**: Unauthenticated localhost caller (or network caller if bound to `0.0.0.0`) → filesystem read/link via API process.
- **Evidence**: When `upload.local_roots` is `null` (the default in `config/pipeline.yaml`), `UploadConfig.from_pipeline()` sets `default_roots = [rel("data"), rel(".")]` — the entire repository root. Because `.json` is in `DEFAULT_EXT`, callers can hard-link or copy `data/secrets/integrations.json`, `data/integrations/settings.json`, or any repo `.json`/`.log`/`.txt`/`.csv` into an upload directory. Also, the comment in `config/pipeline.yaml:102` falsely states `null = any local path`.
- **Smallest effective fix**: Change `default_roots` to `[rel("data/raw")]` (excluding `data/secrets`, `data/integrations`, and repo root `.`). Explicitly reject paths inside `data/secrets` or `data/integrations`. Fix the comment in `config/pipeline.yaml`.

### F-02 — `api_integrations.py` Origin/Client Guard Drift & Unauthenticated Mutating Routes (High)
- **Files**: `backend/attacklens/api_integrations.py` (L43, L319–L337), `backend/attacklens/api_guard.py` (L23–L25, L56–L62), `backend/attacklens_main.py` (L5, L181–L183)
- **Trust boundary**: Cross-origin browser / non-loopback network client → state-changing `/api/*` and `/api/integrations/*`.
- **Evidence**:
  1. `api_integrations.py:43` hardcodes `ALLOWED_ORIGINS` to ports `5173` and `8000` only — ignoring `pipeline.yaml` `api.allowed_origins` and standalone port `8087`.
  2. `api_integrations.py:322` accepts `host in ("testclient", "localhost")` in production code.
  3. All mutating routes (`/api/runs`, `/api/uploads`, `/api/uploads/local`, `/api/reload`) lack authentication; `OriginGuard` allows requests without an `Origin` header (needed for CLI/curl). Combined with `AttackLens.exe serve --host 0.0.0.0`, anyone on the network can launch runs or link local files.
- **Smallest effective fix**: Share `guard_config(pipe)` from `api_guard.py` (including `:8087` when served there), remove `"testclient"` from production `_client_ok()`, and refuse or require an explicit env flag/token when `--host` is non-loopback.

### F-03 — Missing `import sys` in `api.py` (Medium, Availability/Reliability)
- **Files**: `backend/attacklens/api.py` (L1–L32, L295–L304)
- **Evidence**: `_mount_frontend()` references `sys` (`getattr(sys, "frozen", False)`, `sys._MEIPASS`, `sys.executable`), but `sys` is never imported. If `dist/index.html` is absent in a frozen build, startup raises `NameError`.
- **Smallest effective fix**: Add `import sys` to `backend/attacklens/api.py`.

### F-04 — SSRF Surface & Permissive Redirects in Integration URLs (Medium)
- **Files**: `backend/attacklens/integrations_status.py` (L245–L256, L352–L368), `backend/attacklens/httpc.py` (L99–L143), `backend/attacklens/sinks/webhook.py` (L36–L53)
- **Trust boundary**: Integrations UI / config URL → outbound HTTP/TCP connections from host.
- **Evidence**: `_clean()` allows any `http://` or `https://` URL with a hostname (no userinfo), including link-local / cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`), and `httpc.open_url()` follows redirects by default via `urllib.request.urlopen()`. `verify_tls=False` disables both certificate and hostname verification.
- **Smallest effective fix**: Block link-local/metadata IP ranges unless explicitly allowlisted, disable automatic cross-host redirects on credentialed requests (or re-validate redirect target), and keep `verify_tls=True` strongly defaulted.

### F-05 — Unbounded Response Read in `httpc.request_json()` (Medium)
- **Files**: `backend/attacklens/httpc.py` (L183–L185)
- **Evidence**: `data = resp.read()` reads the entire HTTP response body into memory with no cap.
- **Smallest effective fix**: Add a `max_bytes: int = 32 * 1024 * 1024` parameter and read `max_bytes + 1`, raising `HttpError` if exceeded.

### F-06 — Unvalidated `inc_id` Path Join in `api_store.load_snapshot()` (Low)
- **Files**: `backend/attacklens/api_store.py` (L97–L102)
- **Evidence**: `inc_id = str(row["id"])` from `incidents_index.json` is joined directly into `out_dir / "incidents" / f"{inc_id}.json"` without validating `ID_RE` or `is_relative_to()`.
- **Smallest effective fix**: Reject any `inc_id` not matching `^inc-[0-9a-f]{8}$` (and confirm resolved path stays under `out_dir / "incidents"`).

### F-07 — Regex-Only XML DTD/Entity Check in `cloud_unpack_xml.py` (Low)
- **Files**: `backend/attacklens/cloud_unpack_xml.py` (L28, L129–L133)
- **Evidence**: `_DTD = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.I)` runs before `xml.etree.ElementTree.fromstring()`. While it blocks typical DTD/ENTITY payloads, parser-level enforcement is stronger.
- **Smallest effective fix**: Use an `xml.parsers.expat` parser with `StartDoctypeDeclHandler`, `EntityDeclHandler`, and `ExternalEntityRefHandler` raising an error (or `defusedxml`).

### F-08 — Container & CLI Hygiene (Low)
- **Files**: `Dockerfile` (L12, L39–L45), `backend/attacklens_main.py` (L183, L199, L219–L221)
- **Evidence**:
  - `Dockerfile` runs as `root` with no `USER` directive and falls back from `npm ci` to `npm install`.
  - `attacklens_main.py` sets `--port` default to `8087` (L183) but invokes `--port 8000` when run with no args (L221).
  - `attacklens_main.py:199` accepts `--token` on the CLI, which can leak in process listings / shell history.
- **Smallest effective fix**: Create and switch to a non-root user in `Dockerfile`, reconcile the default port, and warn when `--token` is passed via CLI rather than `SPLUNK_TOKEN`.
