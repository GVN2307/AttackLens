# Requirements — Security Hardening Milestone

Requirements derived from the initial source-first security audit (`.planning/SECURITY-AUDIT.md`).

## Phase 1: API, Upload & Guard Hardening (High / Medium)

- [x] **REQ-SEC-01** (`HIGH`): Restrict `POST /api/uploads/local` default `local_roots` in `backend/attacklens/api_upload.py` from `[data, .]` to `[data/raw]` (or explicit allowlisted dirs excluding `data/secrets` and `data/integrations`), and update the misleading comment in `config/pipeline.yaml:102`.
- [x] **REQ-SEC-02** (`HIGH`): Enforce defense-in-depth auth or explicit loopback-only binding check on mutating API routes (`/api/runs`, `/api/uploads`, `/api/uploads/local`, `/api/reload`) and prevent accidental `0.0.0.0` unauthenticated exposure in `backend/attacklens_main.py`.
- [x] **REQ-SEC-03** (`HIGH`): Unify `ALLOWED_ORIGINS` between `backend/attacklens/api_guard.py` and `backend/attacklens/api_integrations.py` (include port `8087` and `pipeline.yaml` `api.allowed_origins`), and remove production acceptance of synthetic `host == "testclient"` in `api_integrations.py:_client_ok()`.
- [x] **REQ-SEC-04** (`MEDIUM`): Add missing `import sys` in `backend/attacklens/api.py` so frozen Windows builds without `dist/index.html` do not crash with `NameError`.

## Phase 2: SSRF, HTTP Client, XML & Resource Hardening (Medium / Low)

- [x] **REQ-SEC-05** (`MEDIUM`): Add SSRF protections (block link-local / cloud metadata IPs like `169.254.169.254`, restrict redirect handling in `httpc.open_url()`, and require explicit opt-in or warning when `verify_tls=False`) for `integrations_status.py` and `httpc.py`.
- [x] **REQ-SEC-06** (`MEDIUM`): Cap response body size in `httpc.request_json()` (`resp.read(max_bytes)`) to prevent unbounded memory consumption from hostile/broken upstream endpoints.
- [x] **REQ-SEC-07** (`LOW`): Validate `inc_id` in `backend/attacklens/api_store.py:load_snapshot()` against `ID_RE` (and verify `is_relative_to(incidents_dir)`) before reading `incidents/{inc_id}.json`.
- [x] **REQ-SEC-08** (`LOW`): Replace regex-only DTD pre-filtering in `backend/attacklens/cloud_unpack_xml.py` with parser-level DTD/entity prohibition (e.g., `xml.parsers.expat` handlers or `defusedxml`).

## Phase 3: Container, CLI & Verification Hygiene (Low / Info)

- [x] **REQ-SEC-09** (`LOW`): Run the runtime container in `Dockerfile` as a non-root user and drop the unpinned `|| npm install` fallback in favor of strict lockfile handling.
- [x] **REQ-SEC-10** (`LOW`): Reconcile standalone default port (`8087` vs `8000`) in `backend/attacklens_main.py` and deprecate/warn against passing `--token` directly via CLI args (prefer `SPLUNK_TOKEN` env var).
- [x] **REQ-SEC-11** (`TEST`): Add unit/regression tests covering `local_roots` confinement, `api_integrations` origin/client checks, `api_store` `inc_id` validation, `httpc` response size cap, and frozen `api.py` import check.
