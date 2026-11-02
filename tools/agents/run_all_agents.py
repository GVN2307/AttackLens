"""AttackLens Multi-Agent Orchestrator:
Runs the Log Scraper Agent, Benchmark Agent, and Code Auditor Agent in an integrated,
multi-dataset workflow.

Usage:
    python tools/agents/run_all_agents.py
    python tools/agents/run_all_agents.py --all
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

from tools.agents.benchmark_agent import BenchmarkAgent, BenchmarkReport
from tools.agents.code_auditor_agent import CodeAuditorAgent
from tools.agents.log_scraper_agent import DATASET_CATALOG, LogScraperAgent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("MultiAgentOrchestrator")


def run_full_suite(
    sources: list[str] | None = None,
    synthetic_size: str = "5M",
) -> dict:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    target_sources = sources or ["loghub_openssh", "loghub_linux", "loghub_mac"]

    master_summary = {
        "orchestrated_at": datetime.now(timezone.utc).isoformat(),
        "scraped_datasets": [],
        "benchmarks": [],
        "code_audit": {},
    }

    scraper = LogScraperAgent()
    bench = BenchmarkAgent()
    benchmark_reports: list[BenchmarkReport] = []

    # -------------------------------------------------------------
    # 1. Scraping and Staging Datasets from the Open Internet
    # -------------------------------------------------------------
    log.info("==================================================")
    log.info("STEP 1: Log Scraper Agent — Discovering & Staging Logs")
    log.info("==================================================")

    for src_id in target_sources:
        entry = DATASET_CATALOG.get(src_id)
        if not entry:
            log.warning("Skipping unknown source catalog id: %s", src_id)
            continue
        try:
            raw_dir = REPO_ROOT / "data" / "raw" / f"scraped_{src_id}"
            log.info("Scraping dataset: %s -> %s", entry.name, raw_dir)
            manifest = scraper.scrape_catalog_entry(entry, raw_dir)
            master_summary["scraped_datasets"].append({
                "dataset_id": src_id,
                "name": entry.name,
                "category": entry.category,
                "bytes": manifest["total_bytes"],
                "raw_dir": str(raw_dir),
            })
        except Exception as e:
            log.error("Failed to scrape %s: %s", src_id, e)

    # -------------------------------------------------------------
    # 2. Benchmarking Pipeline Across Datasets
    # -------------------------------------------------------------
    log.info("==================================================")
    log.info("STEP 2: Benchmark Agent — Running Pipeline Telemetry")
    log.info("==================================================")

    # 2a. Benchmark Real Scraped Datasets
    for ds in master_summary["scraped_datasets"]:
        raw_p = Path(ds["raw_dir"])
        out_p = REPO_ROOT / "data" / "out" / f"bench_{raw_p.name}_{timestamp}"
        try:
            log.info("Benchmarking dataset: %s", ds["name"])
            rep = bench.benchmark_pipeline(raw_dir=raw_p, out_dir=out_p)
            benchmark_reports.append(rep)
            master_summary["benchmarks"].append({
                "dataset": rep.dataset_name,
                "size_mb": rep.raw_size_mb,
                "total_wall_s": rep.total_wall_s,
                "eps": rep.events_per_second,
                "peak_rss_mb": rep.peak_rss_mb,
                "compression": rep.compression_ratio,
                "incidents": rep.incidents_count,
            })
        except Exception as e:
            log.error("Benchmarking failed for %s: %s", ds["name"], e)

    # 2b. Benchmark Synthetic Corpus with Ground Truth Evaluation
    log.info("Generating and benchmarking synthetic corpus (%s) with ground-truth verification...", synthetic_size)
    synth_raw = REPO_ROOT / "data" / "raw" / f"synth_corpus_{synthetic_size.lower()}"
    synth_out = REPO_ROOT / "data" / "out" / f"bench_synth_{synthetic_size.lower()}_{timestamp}"
    try:
        bench.generate_synthetic_corpus(synthetic_size, synth_raw)
        gt_file = synth_raw / "ground_truth" / "attacks.json"
        rep_synth = bench.benchmark_pipeline(raw_dir=synth_raw, out_dir=synth_out, ground_truth=gt_file)
        benchmark_reports.append(rep_synth)

        # Read scorecard
        scorecard_file = synth_out / "eval_scorecard.json"
        scorecard = json.loads(scorecard_file.read_text(encoding="utf-8")) if scorecard_file.exists() else {}

        master_summary["benchmarks"].append({
            "dataset": rep_synth.dataset_name,
            "size_mb": rep_synth.raw_size_mb,
            "total_wall_s": rep_synth.total_wall_s,
            "eps": rep_synth.events_per_second,
            "peak_rss_mb": rep_synth.peak_rss_mb,
            "compression": rep_synth.compression_ratio,
            "incidents": rep_synth.incidents_count,
            "eval_scorecard": {
                "detection_pct": scorecard.get("detection_pct"),
                "labels_pct": scorecard.get("labels_pct"),
                "rebuilt_pct": scorecard.get("rebuilt_pct"),
                "false_alarms_strict_pct": scorecard.get("false_alarms_strict_pct"),
            } if scorecard else None,
        })
    except Exception as e:
        log.error("Synthetic benchmark failed: %s", e)

    # -------------------------------------------------------------
    # 3. Code Auditor Agent — Deep Code & Vulnerability Scan
    # -------------------------------------------------------------
    log.info("==================================================")
    log.info("STEP 3: Code Auditor Agent — Auditing Codebase & Tests")
    log.info("==================================================")

    auditor = CodeAuditorAgent()
    auditor.audit_python_files()
    auditor.audit_api_security()
    auditor.audit_configs()
    auditor.audit_frontend()
    test_result = auditor.run_automated_tests("backend/tests/test_smoke.py")
    audit_summary = auditor.generate_report()["summary"]

    master_summary["code_audit"] = {
        "status": "completed",
        "total_findings": audit_summary["total_findings"],
        "severity_counts": audit_summary["severity_counts"],
        "health_status": audit_summary["health_status"],
        "smoke_tests_passed": test_result["passed"],
    }

    # Render summary table
    print("\n" + bench.render_markdown_summary(benchmark_reports))

    # Save master report
    master_report_path = REPO_ROOT / "reports" / f"master_multiagent_report_{timestamp}.json"
    master_report_path.parent.mkdir(parents=True, exist_ok=True)
    master_report_path.write_text(json.dumps(master_summary, indent=2), encoding="utf-8")
    log.info("Master orchestration report saved -> %s", master_report_path)

    return master_summary


def main() -> int:
    parser = argparse.ArgumentParser(description="AttackLens Multi-Agent Orchestrator")
    parser.add_argument("--all", action="store_true", help="Run across all available open internet datasets")
    parser.add_argument("--size", default="5M", help="Synthetic size for benchmark")
    args = parser.parse_args()

    run_full_suite(synthetic_size=args.size)
    return 0


if __name__ == "__main__":
    sys.exit(main())
