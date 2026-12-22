# Phase 1 Plan: API, Upload & Guard Hardening

**Requirements**: REQ-SEC-01, REQ-SEC-02, REQ-SEC-03, REQ-SEC-04
**Goal**: Eliminate the highest-impact local file exposure and guard drift issues with minimal, surgical edits.

## Tasks

### Task 1 — Restrict `POST /api/uploads/local` default roots (REQ-SEC-01)
- **Files**: `backend/attacklens/api_upload.py`, `config/pipeline.yaml`
- **Action**:
  1. Change `default_roots` in `UploadConfig.from_pipeline()` from `[rel("data"), rel(".")]` to `[rel("data/raw")]`.
  2. In `register_local()`, explicitly refuse paths inside `data/secrets` or `data/integrations` even if a parent directory is configured in `local_roots`.
  3. Fix the misleading comment on `config/pipeline.yaml:102` (`null = data/raw/ only`).
- **Verify**: Add/run pytest checking that `/api/uploads/local` rejects `data/secrets/integrations.json` and `config/pipeline.yaml` with `403`, and still accepts a file under `data/raw/`.

### Task 2 — Unify `ALLOWED_ORIGINS` and tighten `_client_ok()` (REQ-SEC-03)
- **Files**: `backend/attacklens/api_integrations.py`, `backend/attacklens/api_guard.py`
- **Action**:
  1. Pass `allowed_origins` from `guard_config(pipe)` into `api_integrations.create_router(...)` instead of relying on hardcoded ports `(5173, 8000)`.
  2. Include port `8087` (standalone default) or allow the request's own origin when matching `Host` in `TrustedHostMiddleware`.
  3. Remove `"testclient"` from production `_client_ok()` (let tests mock or use loopback).
- **Verify**: Run existing `api_integrations` / `api_guard` pytest tests (updating any test that relied on raw `"testclient"` string without mocking).

### Task 3 — Guard unauthenticated non-loopback `serve` (REQ-SEC-02)
- **Files**: `backend/attacklens_main.py`
- **Action**:
  1. Log a clear security warning (or require `--allow-remote`) when `--host` is not a loopback address (`127.0.0.1`, `localhost`, `::1`).
  2. Reconcile default port message (L183 vs L221) in the same file only if trivial, or defer to Phase 3.
- **Verify**: Unit test or CLI check confirming non-loopback bind emits warning / fails closed without opt-in.

### Task 4 — Fix missing `import sys` in `api.py` (REQ-SEC-04)
- **Files**: `backend/attacklens/api.py`
- **Action**: Add `import sys` alongside the other stdlib imports.
- **Verify**: Import `attacklens.api` cleanly and call `_mount_frontend()` with a missing `dist` path under mocked `sys.frozen = True` without `NameError`.

## Completion Criteria
- All 4 tasks implemented with surgical diffs.
- `pytest` passes for affected backend tests (`api_upload`, `api_guard`, `api_integrations`, `api`).
- Update `.planning/STATE.md` and `.planning/REQUIREMENTS.md` checkboxes.
