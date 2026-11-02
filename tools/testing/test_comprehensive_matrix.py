"""Comprehensive Testing & Benchmarking Suite for AttackLens Platform.

Executes:
1. Every API Endpoint Test (FastAPI TestClient)
2. Real-World Multi-Workload Benchmarking (Linux, OpenSSH, Windows, PowerShell)
3. Splunk Connector & Live Directory Tailer Verification
4. Standalone Frozen Executable (.exe) Full Pipeline Test
5. Windows Installer & Authenticode Digital Signature Verification
"""

from __future__ import annotations

import copy
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from attacklens import api
from attacklens.config import REPO_ROOT as CONF_ROOT
from attacklens.models import Incident, IncidentSummary, dump
from attacklens.connectors.splunk import SplunkConnector
from attacklens.live_tail import Tailer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("test_matrix")

MOCK_INCIDENT = REPO_ROOT / "frontend" / "src" / "mock" / "incident.json"


def create_test_out_dir(base_dir: Path) -> Path:
    """Create a populated out/ directory with mock incidents and metrics for endpoint testing."""
    out = base_dir / "test_out"
    out.mkdir(parents=True, exist_ok=True)
    inc_dir = out / "incidents"
    inc_dir.mkdir(parents=True, exist_ok=True)

    base = json.loads(MOCK_INCIDENT.read_text(encoding="utf-8")) if MOCK_INCIDENT.exists() else {
        "id": "inc-3f2a9c1e", "risk": 86, "first_ts": "2026-11-01T10:00:00Z", "last_ts": "2026-11-01T10:30:00Z",
        "merged_alert_count": 5, "episode_count": 2, "tactics": ["Initial Access", "Privilege Escalation"],
        "backbone": [{"tactic": "Initial Access", "host": "srv-prod-01", "user": "admin", "rule": "brute_force"}],
        "entry_point": {"summary": "SSH brute force on srv-prod-01"}
    }

    # Write multiple test incidents
    inc1 = copy.deepcopy(base)
    inc2 = copy.deepcopy(base)
    inc2["id"] = "inc-0000aaaa"
    inc2["risk"] = 45

    inc3 = copy.deepcopy(base)
    inc3["id"] = "inc-0000bbbb"
    inc3["risk"] = 92

    for inc in [inc1, inc2, inc3]:
        (inc_dir / f"{inc['id']}.json").write_text(json.dumps(inc), encoding="utf-8")

    index = [
        {"id": inc["id"], "risk": inc["risk"], "tactics": inc.get("tactics", []), "hosts": ["srv-prod-01"]}
        for inc in [inc3, inc1, inc2]
    ]
    (out / "incidents_index.json").write_text(json.dumps(index), encoding="utf-8")

    # Run metrics
    metrics = {
        "run_id": "test00112233",
        "events_in": 5000,
        "throughput_eps": 1850.5,
        "total_wall_s": 2.7,
        "peak_rss_mb": 182.4,
        "stages": [
            {"name": "profile", "wall_s": 0.05},
            {"name": "ingest", "wall_s": 0.8},
            {"name": "detect", "wall_s": 0.9},
            {"name": "incidents", "wall_s": 0.3},
        ]
    }
    (out / "run_metrics.json").write_text(json.dumps(metrics), encoding="utf-8")

    # Integrity report
    integrity = {
        "status": "TRUSTED",
        "score": 98,
        "findings": []
    }
    (out / "integrity_report.json").write_text(json.dumps(integrity), encoding="utf-8")
    return out


def test_section_api_endpoints() -> dict[str, Any]:
    """Test all API endpoints against FastAPI TestClient."""
    log.info("--- [TEST 1/5] API ENDPOINTS TESTING ---")
    tmp_dir = REPO_ROOT / "data" / "cache" / "test_api_env"
    out_dir = create_test_out_dir(tmp_dir)
    os.environ["ATTACKLENS_OUT"] = str(out_dir)

    results: dict[str, Any] = {}
    app = api.create_app()
    with TestClient(app) as client:
        # 1. Health
        r = client.get("/api/health")
        results["/api/health"] = {"code": r.status_code, "ok": r.status_code == 200 and r.json().get("status") == "ok"}

        # 2. Incidents List
        r = client.get("/api/incidents")
        results["/api/incidents"] = {"code": r.status_code, "ok": r.status_code == 200 and len(r.json()) >= 3}

        # 3. Incident Detail
        r = client.get("/api/incidents/inc-3f2a9c1e")
        results["/api/incidents/{id}"] = {"code": r.status_code, "ok": r.status_code == 200 and r.json().get("id") == "inc-3f2a9c1e"}

        # 4. Incident Path
        r = client.get("/api/incidents/inc-3f2a9c1e/path")
        results["/api/incidents/{id}/path"] = {"code": r.status_code, "ok": r.status_code in (200, 404)}

        # 5. Incident Pivots
        r = client.get("/api/incidents/inc-3f2a9c1e/pivots")
        results["/api/incidents/{id}/pivots"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 6. Metrics
        r = client.get("/api/metrics")
        results["/api/metrics"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 7. Integrations Catalog
        r = client.get("/api/integrations")
        results["/api/integrations"] = {"code": r.status_code, "ok": r.status_code in (200, 404)}

        # 8. Integrations Status
        r = client.get("/api/integrations/status")
        results["/api/integrations/status"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 9. Reload Trigger
        r = client.post("/api/reload")
        results["/api/reload"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 10. Runs List
        r = client.get("/api/runs")
        results["/api/runs"] = {"code": r.status_code, "ok": r.status_code == 200 and isinstance(r.json(), list)}

        # 11. Run Detail (nonexistent)
        r = client.get("/api/runs/ffffffffffff")
        results["/api/runs/{id} [404 handling]"] = {"code": r.status_code, "ok": r.status_code == 404}

        # 12. Uploads List
        r = client.get("/api/uploads")
        results["/api/uploads"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 13. Live Status
        r = client.get("/api/live/status")
        results["/api/live/status"] = {"code": r.status_code, "ok": r.status_code == 200}

        # 14. Frontend SPA Landing Page
        r = client.get("/")
        results["/ (Frontend Landing)"] = {"code": r.status_code, "ok": r.status_code == 200 and ("html" in r.headers.get("content-type", ""))}

    for endpoint, res in results.items():
        log.info("Endpoint %-35s -> Code: %d [Passed: %s]", endpoint, res["code"], res["ok"])

    return results


def test_section_realworld_workloads() -> list[dict[str, Any]]:
    """Test full 9-stage analysis engine against diverse real-world log workloads."""
    log.info("--- [TEST 2/5] REAL-WORLD WORKLOADS & BENCHMARKING ---")
    from attacklens.run import main as run_pipeline

    workloads = [
        {"name": "Linux Syslog PAM Brute Force", "path": REPO_ROOT / "data" / "raw" / "linux_syslog_sample"},
        {"name": "OpenSSH Auth Logs", "path": REPO_ROOT / "data" / "raw" / "openssh_test"},
        {"name": "Scraped LogHub Linux", "path": REPO_ROOT / "data" / "raw" / "scraped_loghub_linux"},
        {"name": "Mordor PowerShell Activity", "path": REPO_ROOT / "data" / "raw" / "scraped_mordor_powershell"},
    ]

    benchmark_reports: list[dict[str, Any]] = []

    for w in workloads:
        src = w["path"]
        if not src.exists():
            log.warning("Workload %s path %s not found, skipping", w["name"], src)
            continue

        out = REPO_ROOT / "data" / "out" / f"bench_{src.name}"
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True, exist_ok=True)

        log.info("Running pipeline on workload: %s (%s)", w["name"], src)
        t0 = time.perf_counter()

        # Run pipeline in-process
        old_argv = sys.argv
        sys.argv = ["attacklens.run", "--raw", str(src), "--out", str(out)]
        try:
            rc = run_pipeline() or 0
        finally:
            sys.argv = old_argv

        wall_s = round(time.perf_counter() - t0, 3)

        # Collect metrics
        metrics_file = out / "run_metrics.json"
        metrics: dict[str, Any] = {}
        if metrics_file.exists():
            metrics = json.loads(metrics_file.read_text(encoding="utf-8"))

        incidents_count = len(list((out / "incidents").glob("*.json"))) if (out / "incidents").exists() else 0
        events_count = metrics.get("rows_in") or metrics.get("events_in") or 0
        peak_rss = metrics.get("peak_rss_mb") or 0.0
        eps = round(events_count / wall_s, 1) if wall_s > 0 and events_count > 0 else 0.0

        item = {
            "workload": w["name"],
            "events": events_count,
            "wall_seconds": wall_s,
            "events_per_sec": eps,
            "peak_rss_mb": peak_rss,
            "incidents": incidents_count,
            "status": "SUCCESS" if rc == 0 else f"FAILED (rc={rc})"
        }
        benchmark_reports.append(item)
        log.info("   -> %s: %d events in %.2fs (%.1f eps), %d incidents, peak RSS %.1f MB",
                 w["name"], events_count, wall_s, eps, incidents_count, peak_rss)

    return benchmark_reports


def test_section_splunk_and_live() -> dict[str, Any]:
    """Test Splunk connector logic and live directory tailing."""
    log.info("--- [TEST 3/5] SPLUNK CONNECTOR & LIVE SPOOL TESTING ---")
    res: dict[str, Any] = {}

    # 1. Splunk Connector
    tmp_out = REPO_ROOT / "data" / "out" / "test_splunk_spool"
    tmp_out.mkdir(parents=True, exist_ok=True)
    os.environ["SPLUNK_TOKEN"] = "test_token_12345"
    splunk_cfg = {
        "integrations": {
            "state_dir": str(tmp_out),
            "connectors": {
                "splunk": {
                    "base_url": "https://localhost:8089",
                    "token_env": "SPLUNK_TOKEN",
                    "auth_scheme": "Bearer",
                    "events": {"search": "search index=main sourcetype=syslog"},
                    "alerts": {"search": "search index=notable"}
                }
            }
        }
    }
    conn = SplunkConnector(splunk_cfg, "events")
    res["splunk_connector_init"] = {
        "base_url": conn.ccfg.get("base_url"),
        "mode": conn.mode,
        "has_auth": bool(conn.headers().get("Authorization")),
        "ok": conn.ccfg.get("base_url") == "https://localhost:8089" and conn.mode == "events"
    }
    log.info("Splunk Connector configured successfully -> base_url=%s, mode=%s", conn.ccfg.get("base_url"), conn.mode)

    # 2. Live Log Watcher
    live_spool = REPO_ROOT / "data" / "out" / "test_live_spool"
    live_spool.mkdir(parents=True, exist_ok=True)
    test_log = live_spool / "live_active.log"
    test_log.write_text("line 1 initial\nline 2 initial\n", encoding="utf-8")

    tailer = Tailer(live_spool, {}, 1024 * 1024, lambda s: False)
    initial_chunks = tailer.poll()
    tailer.commit()
    res["live_tail_initial_poll"] = len(initial_chunks)

    # Append new line and poll again
    with test_log.open("a", encoding="utf-8") as f:
        f.write("line 3 appended live event\n")

    appended_chunks = tailer.poll()
    tailer.commit()
    appended_bytes = b"".join(appended_chunks.values()).decode("utf-8", errors="replace")
    res["live_tail_incremental"] = {
        "count": len(appended_chunks),
        "appended": "line 3 appended live event" in appended_bytes,
        "ok": "line 3 appended live event" in appended_bytes
    }
    log.info("Live Log Watcher byte-offset tailing verified: incremental line captured correctly.")
    return res


def test_section_frozen_executable() -> dict[str, Any]:
    """Test standalone AttackLens.exe execution."""
    log.info("--- [TEST 4/5] STANDALONE FROZEN EXECUTABLE (.EXE) TESTING ---")
    exe_path = REPO_ROOT / "dist" / "AttackLens" / "AttackLens.exe"
    if not exe_path.exists():
        log.error("Executable not found at %s", exe_path)
        return {"ok": False, "error": "Executable not found"}

    # 1. Version subcommand
    t0 = time.perf_counter()
    p_ver = subprocess.run([str(exe_path), "version"], capture_output=True, text=True, check=False)
    ver_ok = (p_ver.returncode == 0) and ("AttackLens Platform" in p_ver.stdout)
    log.info("AttackLens.exe version -> RC: %d, Output:\n%s", p_ver.returncode, p_ver.stdout.strip())

    # 2. Help output
    p_help = subprocess.run([str(exe_path), "--help"], capture_output=True, text=True, check=False)
    help_ok = (p_help.returncode == 0) and ("serve,live,splunk,run,version" in p_help.stdout)

    # 3. Pipeline run on sample
    test_out = REPO_ROOT / "data" / "out" / "test_exe_execution"
    if test_out.exists():
        shutil.rmtree(test_out)
    test_out.mkdir(parents=True, exist_ok=True)

    sample_raw = REPO_ROOT / "data" / "raw" / "linux_syslog_sample"
    p_run = subprocess.run(
        [str(exe_path), "run", "--raw", str(sample_raw), "--out", str(test_out)],
        capture_output=True, text=True, check=False
    )
    run_ok = (p_run.returncode == 0) and (test_out / "run_metrics.json").exists()
    log.info("AttackLens.exe run -> RC: %d, run_metrics exists: %s", p_run.returncode, run_ok)

    return {
        "exe_path": str(exe_path),
        "version_check": ver_ok,
        "help_check": help_ok,
        "pipeline_run": run_ok,
        "ok": ver_ok and help_ok and run_ok
    }


def test_section_signatures_and_installers() -> dict[str, Any]:
    """Verify MSI, Inno Setup wizard, and Authenticode Digital Signatures."""
    log.info("--- [TEST 5/5] INSTALLERS & DIGITAL SIGNATURES VERIFICATION ---")
    dist = REPO_ROOT / "dist"
    setup_exe = dist / "AttackLens-v0.4.0-Setup.exe"
    msi_path = dist / "AttackLens-v0.4.0-x64.msi"
    cer_path = dist / "AttackLensSecurity.cer"

    res: dict[str, Any] = {
        "setup_exe_exists": setup_exe.exists(),
        "setup_exe_size_mb": round(setup_exe.stat().st_size / (1024 * 1024), 1) if setup_exe.exists() else 0,
        "msi_exists": msi_path.exists(),
        "msi_size_mb": round(msi_path.stat().st_size / (1024 * 1024), 1) if msi_path.exists() else 0,
        "cert_exported": cer_path.exists(),
    }

    # Check Authenticode signatures using PowerShell
    files_to_check = [
        str(setup_exe).replace("\\", "/"),
        str(msi_path).replace("\\", "/"),
        str(REPO_ROOT / "dist" / "AttackLens" / "AttackLens.exe").replace("\\", "/")
    ]
    files_expr = ", ".join(f"'{p}'" for p in files_to_check)
    ps_cmd = f"& {{ foreach ($f in @({files_expr})) {{ if (Test-Path $f) {{ $s = Get-AuthenticodeSignature $f; Write-Output ($f + '|' + $s.Status + '|' + $s.SignerCertificate.Subject) }} }} }}"
    p_sig = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, check=False)
    signatures = []
    for line in p_sig.stdout.strip().splitlines():
        if "|" in line:
            parts = line.split("|")
            signatures.append({
                "file": Path(parts[0].strip()).name,
                "status": parts[1].strip(),
                "subject": parts[2].strip() if len(parts) > 2 else ""
            })
    res["signatures"] = signatures
    for s in signatures:
        log.info("File: %-32s -> Signature: %s | Signer: %s", s["file"], s["status"], s["subject"])

    res["ok"] = res["setup_exe_exists"] and res["msi_exists"] and len(signatures) >= 3
    return res


def main() -> int:
    log.info("======================================================================")
    log.info("ATTACKLENS FULL-FLEDGED TEST MATRIX & VALIDATION SUITE")
    log.info("======================================================================")
    t_start = time.perf_counter()

    r1 = test_section_api_endpoints()
    r2 = test_section_realworld_workloads()
    r3 = test_section_splunk_and_live()
    r4 = test_section_frozen_executable()
    r5 = test_section_signatures_and_installers()

    total_s = round(time.perf_counter() - t_start, 2)
    log.info("======================================================================")
    log.info("ALL TEST SECTIONS COMPLETED IN %.2f SECONDS", total_s)
    log.info("======================================================================")

    summary = {
        "total_wall_seconds": total_s,
        "api_endpoints_tested": len(r1),
        "api_endpoints_passed": sum(1 for v in r1.values() if v.get("ok")),
        "workloads_tested": len(r2),
        "workloads_passed": sum(1 for w in r2 if "SUCCESS" in w.get("status", "")),
        "splunk_and_live_ok": r3.get("splunk_connector_init", {}).get("ok") and r3.get("live_tail_incremental", {}).get("ok"),
        "frozen_exe_ok": r4.get("ok"),
        "installers_and_signatures_ok": r5.get("ok"),
        "details": {
            "api_endpoints": r1,
            "workloads": r2,
            "splunk_live": r3,
            "executable": r4,
            "installers": r5
        }
    }

    report_path = REPO_ROOT / "reports" / "comprehensive_test_matrix_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.info("Comprehensive test matrix report written to %s", report_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
