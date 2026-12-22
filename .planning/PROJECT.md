# AttackLens

## What This Is

AttackLens is a local-first kill-chain analysis and SIEM companion platform: a 9-stage Python + DuckDB analytics pipeline (`backend/attacklens`), a FastAPI API server, a React + TypeScript + Vite web dashboard (`frontend/`), a standalone Windows CLI/service (`backend/attacklens_main.py`), and a single-container Docker deployment (`Dockerfile`, `docker-compose.yml`).

## Core Architecture

- **Ingestion & Unpacking**: Multi-format log ingest (`ingest*.py`, `cloud_unpack*.py`) normalizing JSON, CSV, syslog, CEF, and Windows XML events into partitioned Parquet via DuckDB (`db.py`).
- **Detection & Graph Linking**: Rule engine (`detect*.py`, `sigma_*.py` with SigmaHQ rules under `config/sigma/`), episode builder (`episodes.py`), kill-chain linker (`link.py`), reachability analysis (`reach.py`), and log-integrity / tamper checking (`integrity*.py`).
- **API & UI**: FastAPI (`api.py`) with browser guards (`api_guard.py`), subprocess run manager (`api_runs.py`), streamed upload manager (`api_upload.py`), integrations overlay + Windows DPAPI secret store (`api_integrations.py`, `secrets_store.py`), and built SPA served from `frontend/dist`.
- **Integrations**: Outbound SIEM/cloud connectors (`connectors/*.py`), incident sinks (`sinks/*.py`), and pivot-back query generation (`pivots.py`).

## Security Posture & Constraints

- **Primary deployment model**: Localhost / single-operator (`127.0.0.1`). `docker-compose.yml` publishes `127.0.0.1:${ATTACKLENS_PORT:-8000}:8000`.
- **Existing strong controls**:
  - `TrustedHostMiddleware` + `OriginGuard` in `api_guard.py`
  - Path confinement (`confined`, `confined_raw`) in `api_runs.py`
  - `subprocess.Popen` invoked with argument lists (no `shell=True`)
  - DPAPI encryption (`secrets_store.py`) on Windows; refuse plaintext storage on Linux/Docker (HTTP 501)
  - Credential scrubbing in `httpc.py` and `sanitize_error()` in `api_runs.py`
  - Safe React text rendering and `safeHttpUrl()` check in `SiemPivots.tsx`
- **Key constraint**: Preserve backward compatibility for localhost dev (Vite `:5173`), Docker (`:8000`), and standalone CLI (`:8087`), and keep fixes minimal and surgical.

## Current Milestone

**Milestone: Security Hardening & GSD Baseline** — Remediate source-evidenced findings from the initial security audit and verify with targeted tests.
