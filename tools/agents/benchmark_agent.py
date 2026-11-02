"""AttackLens Benchmarking Agent: Autonomous performance, throughput, latency,
and resource telemetry recording agent for the AttackLens kill chain analysis pipeline.

Usage:
    python tools/agents/benchmark_agent.py --raw data/raw/openssh_test --out data/out/bench_openssh
    python tools/agents/benchmark_agent.py --synthetic --size 20M --out data/out/bench_synthetic_20m
    python tools/agents/benchmark_agent.py --compare
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure repo root, backend and tools are on sys.path
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import psutil
from attacklens.config import load_config
from attacklens.context import RunContext
from attacklens.db import connect
from attacklens.telemetry import Telemetry
from tools.perf.perf_common import Monitor, dir_bytes

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("BenchmarkAgent")


@dataclass
class StageMetric:
    stage_name: str
    wall_seconds: float
    cpu_seconds: float = 0.0
    status: str = "ok"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class BenchmarkReport:
    run_id: str
    timestamp: str
    dataset_name: str
    raw_size_bytes: int
    raw_size_mb: float
    total_events_in: int
    total_events_ok: int
    dropped_events: int
    total_wall_s: float
    ingest_throughput_mb_s: float
    events_per_second: float
    peak_rss_mb: float
    avg_cpu_percent: float
    parquet_size_bytes: int
    compression_ratio: float
    alerts_count: int
    incidents_count: int
    stages: dict[str, float]
    system_info: dict[str, Any]
    output_directory: str


class BenchmarkAgent:
    """Agent that runs full end-to-end AttackLens pipeline benchmarks and records metrics."""

    def __init__(self, config_dir: Path | None = None) -> None:
        self.config_dir = config_dir or (REPO_ROOT / "config")
        self.reports_dir = REPO_ROOT / "reports" / "benchmarks"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def get_system_specs(self) -> dict[str, Any]:
        """Collect host machine specs."""
        mem = psutil.virtual_memory()
        return {
            "cpu_count_logical": psutil.cpu_count(logical=True),
            "cpu_count_physical": psutil.cpu_count(logical=False),
            "total_ram_gb": round(mem.total / (1024 ** 3), 2),
            "python_version": sys.version.split()[0],
            "platform": sys.platform,
        }

    def generate_synthetic_corpus(self, size_str: str, out_raw: Path) -> Path:
        """Helper to generate synthetic log corpus using tools/gen_dataset.py."""
        log.info("Generating %s synthetic benchmark dataset at %s", size_str, out_raw)
        out_raw.mkdir(parents=True, exist_ok=True)
        gen_script = REPO_ROOT / "tools" / "gen_dataset.py"
        cmd = [
            sys.executable,
            str(gen_script),
            "--size", size_str,
            "--out", str(out_raw),
            "--workers", "2",
            "--force",
        ]
        env = os.environ.copy()
        env["PYTHONPATH"] = f"{REPO_ROOT / 'backend'};{REPO_ROOT / 'tools'}"
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Synthetic generation failed: {res.stderr}\n{res.stdout}")
        log.info("Synthetic dataset generated successfully.")
        return out_raw

    def benchmark_pipeline(
        self,
        raw_dir: Path,
        out_dir: Path,
        parquet_dir: Path | None = None,
        ground_truth: Path | None = None,
    ) -> BenchmarkReport:
        """Run the AttackLens pipeline while recording fine-grained performance and resource telemetry."""
        raw_dir = Path(raw_dir).resolve()
        out_dir = Path(out_dir).resolve()
        parquet_dir = (parquet_dir or out_dir / "parquet").resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        parquet_dir.mkdir(parents=True, exist_ok=True)

        raw_size = dir_bytes(raw_dir)
        raw_mb = raw_size / (1024 * 1024)
        run_id = f"bench_{raw_dir.name}_{int(time.time())}"
        log.info("Starting benchmark run %s on raw dir %s (%.2f MB)", run_id, raw_dir, raw_mb)

        # Start background resource monitor
        spill_dir = out_dir / "spill"
        spill_dir.mkdir(parents=True, exist_ok=True)
        monitor = Monitor(spill_dir=spill_dir, interval_s=0.25).start()

        start_wall = time.perf_counter()
        
        # Invoke attacklens.run as subprocess to keep memory isolation clean and record full cycle
        run_script = REPO_ROOT / "backend" / "attacklens" / "run.py"
        cmd = [
            sys.executable,
            "-m", "attacklens.run",
            "--raw", str(raw_dir),
            "--out", str(out_dir),
            "--parquet", str(parquet_dir),
        ]
        if ground_truth and ground_truth.exists():
            cmd.extend(["--ground-truth", str(ground_truth)])

        env = os.environ.copy()
        env["PYTHONPATH"] = f"{REPO_ROOT / 'backend'};{REPO_ROOT / 'tools'}"
        
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        end_wall = time.perf_counter()
        monitor.stop()

        total_wall_s = max(0.001, end_wall - start_wall)

        if proc.returncode != 0:
            log.error("Pipeline run failed with code %d:\n%s\n%s", proc.returncode, proc.stderr, proc.stdout)
            raise RuntimeError(f"Pipeline benchmark execution failed: {proc.stderr}")

        # Parse metrics generated by the pipeline
        run_metrics_path = out_dir / "run_metrics.json"
        accounting_path = out_dir / "ingest_accounting.json"
        incidents_path = out_dir / "incidents.json"
        incidents_index_path = out_dir / "incidents_index.json"
        
        run_metrics = json.loads(run_metrics_path.read_text(encoding="utf-8")) if run_metrics_path.exists() else {}
        accounting = json.loads(accounting_path.read_text(encoding="utf-8")) if accounting_path.exists() else []
        if incidents_path.exists():
            incidents_data = json.loads(incidents_path.read_text(encoding="utf-8"))
        elif incidents_index_path.exists():
            incidents_data = json.loads(incidents_index_path.read_text(encoding="utf-8"))
        else:
            incidents_data = []

        stage_timings: dict[str, float] = {}
        if "stages" in run_metrics and isinstance(run_metrics["stages"], list):
            for st in run_metrics["stages"]:
                if isinstance(st, dict) and "name" in st and "wall_s" in st:
                    stage_timings[st["name"]] = round(float(st["wall_s"]), 4)
        for stage, stats in run_metrics.get("stage_stats", {}).items():
            if isinstance(stats, dict) and "wall_s" in stats:
                stage_timings[stage] = round(stats["wall_s"], 4)

        rows_in = run_metrics.get("rows_in", 0)
        rows_ok = run_metrics.get("rows_ok", 0)
        dropped = run_metrics.get("rows_dropped", 0)

        if isinstance(accounting, list):
            for item in accounting:
                if isinstance(item, dict):
                    rows_in = max(rows_in, item.get("rows_in", 0))
                    rows_ok = max(rows_ok, item.get("rows_ok", 0))
                    dropped = max(dropped, item.get("dropped", 0))
        elif isinstance(accounting, dict):
            totals = accounting.get("totals", {})
            rows_in = totals.get("rows_in", rows_in)
            rows_ok = totals.get("rows_ok", rows_ok)
            dropped = totals.get("dropped", dropped)

        # Resource samples from monitor
        samples = monitor.samples
        peak_rss = max((s[3] for s in samples), default=psutil.Process().memory_info().rss / (1024 * 1024))
        avg_cpu = sum(s[2] for s in samples) / len(samples) if samples else 0.0

        parquet_size = dir_bytes(parquet_dir)
        compression_ratio = round(raw_size / max(1, parquet_size), 2)
        eps = round(rows_ok / total_wall_s, 1)
        throughput_mb_s = round(raw_mb / total_wall_s, 2)
        alerts_count = run_metrics.get("stage_stats", {}).get("detect", {}).get("alerts", 0) or run_metrics.get("raw_alerts", 0)
        incidents_count = len(incidents_data)

        report = BenchmarkReport(
            run_id=run_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            dataset_name=raw_dir.name,
            raw_size_bytes=raw_size,
            raw_size_mb=round(raw_mb, 2),
            total_events_in=rows_in,
            total_events_ok=rows_ok,
            dropped_events=dropped,
            total_wall_s=round(total_wall_s, 2),
            ingest_throughput_mb_s=throughput_mb_s,
            events_per_second=eps,
            peak_rss_mb=round(peak_rss, 1),
            avg_cpu_percent=round(avg_cpu, 1),
            parquet_size_bytes=parquet_size,
            compression_ratio=compression_ratio,
            alerts_count=alerts_count,
            incidents_count=incidents_count,
            stages=stage_timings,
            system_info=self.get_system_specs(),
            output_directory=str(out_dir),
        )

        # Save benchmark report
        report_file = self.reports_dir / f"{run_id}.json"
        report_file.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
        log.info("Benchmark recorded -> %s", report_file)
        return report

    def render_markdown_summary(self, reports: list[BenchmarkReport]) -> str:
        """Render a comparative markdown table for reports."""
        lines = [
            "### AttackLens Benchmark Performance Summary",
            "",
            "| Dataset | Size | Total Time | Ingest Rate | EPS | Peak RAM | Compression | Alerts | Incidents |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for r in reports:
            lines.append(
                f"| `{r.dataset_name}` | {r.raw_size_mb:.1f} MB | {r.total_wall_s:.2f} s | "
                f"{r.ingest_throughput_mb_s:.1f} MB/s | {r.events_per_second:.0f} eps | "
                f"{r.peak_rss_mb:.1f} MB | {r.compression_ratio:.1f}x | {r.alerts_count} | {r.incidents_count} |"
            )
        lines.append("")
        lines.append("#### Stage Latency Breakdown (seconds):")
        lines.append("")
        stages = ["profile", "ingest", "lookups", "detect", "episodes", "link", "incidents", "publish", "integrity"]
        header = "| Dataset | " + " | ".join(stages) + " |"
        sep = "|---|" + "---|" * len(stages)
        lines.append(header)
        lines.append(sep)
        for r in reports:
            vals = [f"{r.stages.get(s, 0.0):.2f}" for s in stages]
            lines.append(f"| `{r.dataset_name}` | " + " | ".join(vals) + " |")
        lines.append("")
        return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="AttackLens Benchmark Agent")
    parser.add_argument("--raw", type=str, help="Raw dataset directory to benchmark")
    parser.add_argument("--out", type=str, default="data/out/benchmark_run", help="Output directory")
    parser.add_argument("--synthetic", action="store_true", help="Generate synthetic logs for benchmark")
    parser.add_argument("--size", type=str, default="10M", help="Synthetic size (e.g. 10M, 50M)")
    args = parser.parse_args()

    agent = BenchmarkAgent()

    if args.synthetic:
        raw_dir = REPO_ROOT / "data" / "raw" / f"bench_synth_{args.size.lower()}"
        agent.generate_synthetic_corpus(args.size, raw_dir)
    elif args.raw:
        raw_dir = Path(args.raw)
    else:
        print("Error: Specify either --raw <dir> or --synthetic --size <size>")
        return 1

    out_dir = Path(args.out)
    report = agent.benchmark_pipeline(raw_dir=raw_dir, out_dir=out_dir)
    print("\n" + agent.render_markdown_summary([report]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
