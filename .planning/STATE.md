# Project State

## Current Position

- **Milestone**: Security Hardening & GSD Baseline
- **Active Phase**: All 3 phases complete — re-audit complete
- **Status**: All 8 findings (`F-01`–`F-08`) remediated + bonus `db.py` decimal `memory_limit` bug fixed (`1.5GB`)
- **Last Audit**: 2026-12-22 (second pass: verified all fixes + scanned `sigma_compile.py`, `ingest_sql.py`, `connectors/*.py`, `sinks/*.py` — zero high-risk sinks)

## Summary of Findings

| ID | Severity | Area | Status |
|---|---|---|---|
| F-01 | High | `api_upload.py` / `config/pipeline.yaml`: `local_roots` defaults to `[data/raw]`, `data/secrets` & `data/integrations` explicitly denied | Fixed & Verified |
| F-02 | High | `api_integrations.py` / `api.py` / `attacklens_main.py`: unified `allowed_origins` (incl. `:8087`), removed `"testclient"` trust, `--allow-remote` guard on non-loopback bind | Fixed & Verified |
| F-03 | Medium | `api.py`: added missing `import sys` for frozen fallback | Fixed & Verified |
| F-04 | Medium | `httpc.py` / `integrations_status.py`: blocked metadata/link-local URLs, safe redirect handler stripping `Authorization` cross-origin | Fixed & Verified |
| F-05 | Medium | `httpc.py`: capped `request_json()` body read at `max_bytes` (32 MiB default) | Fixed & Verified |
| F-06 | Low | `api_store.py`: validated `inc_id` against `ID_RE` and `is_relative_to(inc_root)` | Fixed & Verified |
| F-07 | Low | `cloud_unpack_xml.py`: expat parser-level DTD/entity/external-entity handlers | Fixed & Verified |
| F-08 | Low | `Dockerfile` / `attacklens_main.py`: non-root `USER attacklens`, removed `|| npm install`, unified port `8087`, `--token` CLI warning | Fixed & Verified |
| B-01 | Bonus | `db.py`: `_MEM_LIMIT_RE` now accepts decimal limits such as `'1.5GB'` (used by `pipeline.yaml` / `live.py`) | Fixed & Verified |
| P4-01 | Upgrade | `api_guard.py` / `api.py`: `SecurityHeadersMiddleware` (`nosniff`, `DENY`, `no-referrer`, tight SPA CSP) | Fixed & Verified |
| P4-02 | Upgrade | `api_guard.py` / `api.py`: optional `BearerAuthGuard` (`ATTACKLENS_API_TOKEN`, constant-time `hmac.compare_digest`) | Fixed & Verified |
| P5-01 | Upgrade | `docker-compose.yml`: `read_only`, `tmpfs /tmp`, `cap_drop ALL`, `no-new-privileges`, `mem_limit`/`cpus` | Fixed & Verified |
| P5-02 | Upgrade | `httpc.py`: `resolve_and_check()` DNS check + `_PinnedHTTPHandler`/`_PinnedHTTPSHandler` IP pinning | Fixed & Verified |
| P5-03 | Upgrade | `secrets_store.py`: opt-in `fernet-env` backend via `ATTACKLENS_SECRETS_KEY` (DPAPI unchanged on Windows) | Implemented (skipped in venv w/o `cryptography`) |
| P5-04 | Upgrade | `api_upload.py` / `api_guard.py` / `api.py`: `max_concurrent` (2) upload cap + `RateLimitMiddleware` (60/min) | Fixed & Verified |
| P6-01 | Site | `site/index.html` + `site/preview.png` + `.github/workflows/pages.yml` + `README.md` link | Complete & Pushed |

## Next Action

All planned hardening requirements are complete and verified.
