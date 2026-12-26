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
| **Phase 7** | Trust, Messaging & Docker First-Start Quick Wins | `U-03`, `U-04`, `U-07`, `U-09`, `U-10`, `U-12` | Complete |
| **Phase 8** | Core Detection, EVTX & Messy-Log Robustness | `U-01`, `U-02`, `U-08` | Planned |
| **Phase 9** | Differentiating Workbench Features | `U-05`, `U-06`, `U-11` | Planned |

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

## Phase 7: Trust, Messaging & Docker First-Start Quick Wins (Client Critic Round 1)
- **Source**: `.planning/iterations/next-iteration-feedback.md`
- Unify repo URLs (`kandiharish/AttackLens` -> `GVN2307/AttackLens`), publish `SHA256SUMS.txt` / SBOM, and document Windows binary signing status (`U-09`).
- Align `site/index.html` and `README.md` §1/§14 wording around loopback-only offline triage; rename "Enterprise MSI" (`U-12`).
- Clarify positioning vs. Wazuh / Velociraptor / Security Onion (`U-04`), credit Graylog Open / Wazuh fairly (`U-10`), and badge SIEM/cloud connectors as `Beta (mock-tested)` with `ATTACKLENS_SECRETS_KEY` setup docs (`U-07`).
- Move `docker-compose.yml` hot pipeline dirs to a named volume (or precomputed demo) to eliminate the ~11 min Windows bind-mount first-start penalty (`U-03`).

## Phase 8: Core Detection, EVTX & Messy-Log Robustness (Client Critic Round 1)
- **Source**: `.planning/iterations/next-iteration-feedback.md`
- Add native binary `.evtx` ingestion in Stage 0 and add `.evtx` to `config/pipeline.yaml` `upload.allowed_extensions` (`U-01`).
- Tighten default Sigma profile (`min_level: medium`, `status: [stable, test]`), add profile selector + FortiGate rules, and benchmark against a real public attack dataset (`U-02`).
- Add `latin-1` / replacement-decode + NUL-safe handling to `db.py` `line_reader()` callers so messy real logs stop dropping rows as `decode_error` (`U-08`).

## Phase 9: Differentiating Workbench Features (Client Critic Round 1)
- **Source**: `.planning/iterations/next-iteration-feedback.md`
- Add read-only DuckDB SQL Hunt console over ingested Parquet `events` (`U-11`).
- Add lightweight local incident status/notes persistence and job queueing instead of hard `HTTP 409` (`U-06`).
- Add optional BloodHound/SharpHound JSON privilege-graph overlay onto `reach.py` (`U-05`).
