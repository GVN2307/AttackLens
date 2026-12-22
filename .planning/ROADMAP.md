# Roadmap — AttackLens Security Hardening

## Overview

| Phase | Goal | Requirements | Status |
|---|---|---|---|
| **Phase 1** | API, Upload & Guard Hardening | REQ-SEC-01, REQ-SEC-02, REQ-SEC-03, REQ-SEC-04 | Complete |
| **Phase 2** | SSRF, HTTP Client, XML & Store Hardening | REQ-SEC-05, REQ-SEC-06, REQ-SEC-07, REQ-SEC-08 | Complete |
| **Phase 3** | Container, CLI & Verification Hygiene | REQ-SEC-09, REQ-SEC-10, REQ-SEC-11 | Complete |
| **Phase 4** | Security Headers & Optional Bearer Auth | REQ-SEC-12, REQ-SEC-13 | Complete |
| **Phase 5** | Container, DNS Pinning, Secrets & Rate Limits | REQ-SEC-14, REQ-SEC-15, REQ-SEC-16, REQ-SEC-17 | Complete |
| **Phase 6** | GitHub Pages Landing & Download Page | Public site, download cards, Pages workflow | Complete |

## Phase 1: API, Upload & Guard Hardening
- **Plan**: `.planning/phases/01-api-upload-hardening/01-PLAN.md`
- Tighten `api_upload.py` `local_roots` defaults so `data/secrets` and repo root files cannot be hard-linked/copied via `/api/uploads/local`.
- Unify origin allowlists between `api_guard.py` and `api_integrations.py` (including `:8087` and `pipeline.yaml` config).
- Remove hardcoded `"testclient"` trust from production `_client_ok()`.
- Fix missing `import sys` in `api.py`.
- Guard `AttackLens.exe serve --host 0.0.0.0` against silent unauthenticated exposure.

## Phase 2: SSRF, HTTP Client, XML & Store Hardening
- Bound `httpc.request_json()` body reads.
- Add metadata/link-local IP block and safer redirect handling in `httpc.py` / `integrations_status.py`.
- Validate `inc_id` in `api_store.py:load_snapshot()`.
- Harden `cloud_unpack_xml.py` at the expat parser layer instead of regex-only pre-filtering.

## Phase 3: Container, CLI & Verification Hygiene
- Add non-root `USER` in `Dockerfile` and tighten `npm ci`.
- Align default port (`8087` vs `8000`) and warn on `--token` CLI usage in `attacklens_main.py`.
- Run full relevant pytest + frontend build verification.
