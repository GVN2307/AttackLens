# Phase 5 Plan: Container Hardening, DNS Pinning, Cross-Platform Secrets & Rate Limiting

**Requirements**: REQ-SEC-14, REQ-SEC-15, REQ-SEC-16, REQ-SEC-17
**Goal**: Close the remaining defense-in-depth gaps with minimal, surgical changes verified by targeted tests (temporary test file removed after reporting results).

## Tasks

### Task 1 — Container Hardening (`REQ-SEC-14`)
- **File**: `docker-compose.yml`
- **Action**: Add `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and configurable resource limits (`mem_limit`, `cpus`).
- **Verify**: Validate YAML structure.

### Task 2 — DNS-Rebinding / IP-Pinning (`REQ-SEC-15`)
- **File**: `backend/attacklens/httpc.py`
- **Action**: Add `resolve_and_check(url)` that resolves all A/AAAA addresses via `socket.getaddrinfo()`, rejects if *any* resolved IP is blocked (metadata / link-local / unspecified), and returns a pinned IP. Verify in `open_url()` and `_SafeRedirectHandler`.
- **Verify**: Temporary pytest test mocking `socket.getaddrinfo()` returning `169.254.169.254` for a hostname confirms `HttpError` refusal; normal IP/hostname passes.

### Task 3 — Cross-Platform Secret Store (`REQ-SEC-16`)
- **File**: `backend/attacklens/secrets_store.py`
- **Action**: Keep Windows DPAPI (`dpapi-user`) as the default on `win32`. Add opt-in Fernet vault (`fernet-env`) powered by `$ATTACKLENS_SECRETS_KEY` (using `cryptography.fernet.Fernet`, already in `[cloud]`) so Linux/macOS/Docker can encrypt secrets at rest.
- **Verify**: Temporary pytest test exercising Fernet roundtrip (`update` → `get` → `delete_prefix`) with a generated test key, plus confirming missing key/non-win32 returns unavailable.

### Task 4 — Upload Concurrency Cap & Rate Limiting (`REQ-SEC-17`)
- **Files**: `backend/attacklens/api_upload.py`, `backend/attacklens/api_guard.py`, `backend/attacklens/api.py`
- **Action**:
  1. Add `max_concurrent` (default `2`) to `UploadConfig` / `UploadManager.receive()` using a non-blocking counter protected by a lock; return `429` when exceeded.
  2. Add lightweight pure-ASGI `RateLimitMiddleware` in `api_guard.py` for mutating `/api/*` requests (default `60` requests / `60s` per client IP, configurable via env), returning `429` with `Retry-After`.
- **Verify**: Temporary pytest tests confirm 3rd concurrent upload returns `429` and burst past limit returns `429` with `Retry-After`.

### Task 5 — Verify, Report & Clean Up Temp Tests
- Run temporary `backend/tests/_verify_phase5.py` + `test_security_fixes.py`, report exact results, then delete `_verify_phase5.py`.
- Update `.planning/STATE.md`, `.planning/ROADMAP.md`, and `.planning/REQUIREMENTS.md`.
