"""AttackLens Standalone CLI & Companion Service for Splunk.
Unified entry point for AttackLens.exe.

Usage:
    AttackLens.exe serve [--host 0.0.0.0] [--port 8000] [--live] [--watch DIR]
    AttackLens.exe live [--watch DIR] [--out DIR] [--poll SEC]
    AttackLens.exe splunk [--url URL] [--token TOK] [--search QUERY] [--out DIR]
    AttackLens.exe run --raw DIR --out DIR [--strict]
    AttackLens.exe status
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Any

# Ensure correct path when running frozen or standalone
if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
    sys.path.insert(0, str(APP_DIR))
    if not os.environ.get("ATTACKLENS_HOME"):
        os.environ["ATTACKLENS_HOME"] = str(APP_DIR)
else:
    APP_DIR = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(APP_DIR))
    sys.path.insert(0, str(APP_DIR / "backend"))

from attacklens.config import CONFIG_DIR, REPO_ROOT, load_config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("AttackLens")


def _is_loopback_host(host: str) -> bool:
    import ipaddress

    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def cmd_serve(args: argparse.Namespace) -> int:
    """Launch the Web Dashboard API server and optionally live monitoring."""
    import uvicorn
    from attacklens.api import create_app

    host = args.host or "127.0.0.1"
    port = int(args.port or 8087)
    if not _is_loopback_host(host) and not getattr(args, "allow_remote", False):
        log.error("Refusing to bind unauthenticated API to non-loopback host %r; pass --allow-remote to override.", host)
        return 2

    log.info("Starting AttackLens Dashboard Server at http://%s:%d", host, port)
    log.info("Repository / App Root: %s", REPO_ROOT)
    log.info("Configuration Directory: %s", CONFIG_DIR)

    # Optional live monitoring background thread
    if args.live:
        watch_dir = Path(args.watch or (REPO_ROOT / "data" / "raw" / "live")).resolve()
        out_dir = Path(args.out or (REPO_ROOT / "data" / "out" / "live")).resolve()
        log.info("Starting background live tailing on: %s -> %s", watch_dir, out_dir)

        def _run_live() -> None:
            try:
                from attacklens.live import main as live_main
                sys.argv = ["attacklens.live", "--watch", str(watch_dir), "--out", str(out_dir)]
                live_main()
            except Exception as e:
                log.error("Live monitoring thread error: %s", e)

        live_th = threading.Thread(target=_run_live, daemon=True, name="AttackLensLiveWorker")
        live_th.start()

    app = create_app()
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def cmd_live(args: argparse.Namespace) -> int:
    """Run continuous live folder tailing (e.g. Splunk log/spool directories)."""
    from attacklens.live import main as live_main

    watch = args.watch or str(REPO_ROOT / "data" / "raw" / "live")
    out = args.out or str(REPO_ROOT / "data" / "out" / "live")

    argv = ["attacklens.live", "--watch", str(watch), "--out", str(out)]
    if args.poll:
        argv.extend(["--poll", str(args.poll)])
    if args.once:
        argv.append("--once")
    if args.reset:
        argv.append("--reset")

    log.info("Starting AttackLens Live Tail on %s -> %s", watch, out)
    sys.argv = argv
    return live_main() or 0


def cmd_splunk(args: argparse.Namespace) -> int:
    """Connect to Splunk REST API export and stream live events/alerts."""
    from attacklens.connectors.splunk import SplunkConnector
    from attacklens import integrations as ig

    base_url = args.url or os.environ.get("SPLUNK_BASE_URL", "https://localhost:8089")
    if args.token:
        log.warning("Passing --token on the CLI exposes credentials in process lists; prefer SPLUNK_TOKEN env var.")
    token = args.token or os.environ.get("SPLUNK_TOKEN", "")
    out_dir = Path(args.out or (REPO_ROOT / "data" / "raw" / "splunk_stream")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not token:
        log.error("Splunk Auth Token required (--token or SPLUNK_TOKEN env var)")
        return 1

    os.environ["SPLUNK_TOKEN"] = token

    cfg: dict[str, Any] = {
        "base_url": base_url,
        "token_env": "SPLUNK_TOKEN",
        "auth_scheme": args.scheme or "Bearer",
        "events": {
            "search": args.search or "search index=main",
            "ts_field": "_time",
            "id_field": "_cd",
        },
        "timeout_s": 300,
        "verify_tls": not args.insecure,
    }

    log.info("Initializing Splunk Connector -> %s", base_url)
    conn = SplunkConnector("splunk", cfg, "events", out_dir)
    log.info("Pulling events from Splunk search: %s", cfg["events"]["search"])

    count = 0
    stream_file = out_dir / "splunk_live_events.jsonl"
    with stream_file.open("a", encoding="utf-8") as f_out:
        for rec in conn.pull(since_ms=ig.now_ms() - (3600 * 1000)):
            if isinstance(rec, dict):
                f_out.write(rec.get("raw", "") + "\n")
                count += 1
                if count % 100 == 0:
                    log.info("Streamed %d events from Splunk...", count)

    log.info("Completed Splunk pull cycle. Total events: %d -> %s", count, stream_file)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    """Run one-shot 9-stage analysis on a raw log directory."""
    from attacklens.run import main as run_main

    argv = ["attacklens.run", "--raw", str(args.raw), "--out", str(args.out)]
    if args.parquet:
        argv.extend(["--parquet", str(args.parquet)])
    if args.ground_truth:
        argv.extend(["--ground-truth", str(args.ground_truth)])
    if args.strict:
        argv.append("--strict")

    sys.argv = argv
    return run_main() or 0


def cmd_version(_args: argparse.Namespace) -> int:
    print("AttackLens Platform v0.4.0 (Splunk Companion Edition)")
    print(f"Python Runtime: {sys.version.split()[0]} ({'Frozen Binary' if getattr(sys, 'frozen', False) else 'Source'})")
    print(f"App Directory: {REPO_ROOT}")
    print(f"Config Directory: {CONFIG_DIR} (exists: {CONFIG_DIR.exists()})")
    dist = REPO_ROOT / "frontend" / "dist"
    if not (dist / "index.html").exists() and getattr(sys, "frozen", False):
        alt = REPO_ROOT / "_internal" / "frontend" / "dist"
        if (alt / "index.html").exists():
            dist = alt
    print(f"Frontend SPA: {dist} (built: {(dist / 'index.html').exists()})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="AttackLens",
        description="AttackLens: High-Performance Kill Chain Analysis & Splunk Companion Engine"
    )
    sub = parser.add_subparsers(dest="command", help="Available subcommands")

    # serve
    p_serve = sub.add_parser("serve", help="Launch Web Dashboard + API Server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8087, help="Port (default: 8087)")
    p_serve.add_argument("--allow-remote", action="store_true",
                         help="Allow binding to a non-loopback host (API has no built-in auth)")
    p_serve.add_argument("--live", action="store_true", help="Also start live folder tailing worker")
    p_serve.add_argument("--watch", help="Directory to watch for live logs")
    p_serve.add_argument("--out", help="Output directory for live run results")

    # live
    p_live = sub.add_parser("live", help="Start continuous live monitoring")
    p_live.add_argument("--watch", required=True, help="Path to raw logs directory to tail")
    p_live.add_argument("--out", required=True, help="Path to write output Parquet and incidents")
    p_live.add_argument("--poll", type=int, default=5, help="Poll interval seconds (default: 5)")
    p_live.add_argument("--once", action="store_true", help="Run one cycle and exit")
    p_live.add_argument("--reset", action="store_true", help="Reset live state")

    # splunk
    p_splunk = sub.add_parser("splunk", help="Pull live telemetry directly from Splunk REST API")
    p_splunk.add_argument("--url", default="https://localhost:8089", help="Splunk management URL")
    p_splunk.add_argument("--token", help="Splunk Bearer auth token")
    p_splunk.add_argument("--scheme", default="Bearer", choices=["Bearer", "Splunk"], help="Auth scheme")
    p_splunk.add_argument("--search", default="search index=main", help="Splunk search query")
    p_splunk.add_argument("--insecure", action="store_true", help="Disable SSL certificate verification")
    p_splunk.add_argument("--out", help="Directory to write spooled Splunk logs")

    # run
    p_run = sub.add_parser("run", help="Run full 9-stage analysis on raw log dataset")
    p_run.add_argument("--raw", required=True, help="Input directory of raw log files")
    p_run.add_argument("--out", required=True, help="Output directory for analysis results")
    p_run.add_argument("--parquet", help="Parquet directory")
    p_run.add_argument("--ground_truth", help="Ground truth JSON file for accuracy evaluation")
    p_run.add_argument("--strict", action="store_true", help="Strict mode")

    # version
    sub.add_parser("version", help="Print version and environment diagnostic information")

    if len(sys.argv) <= 1:
        # Default behavior when launched as an application: start dashboard server with live monitoring
        print("AttackLens Standalone Service starting in default Server mode...")
        print("Access dashboard at http://127.0.0.1:8087")
        print("Use 'AttackLens.exe --help' to see all CLI subcommands.")
        args = parser.parse_args(["serve", "--host", "127.0.0.1", "--port", "8087"])
        return cmd_serve(args)

    args = parser.parse_args()
    if args.command == "serve":
        return cmd_serve(args)
    elif args.command == "live":
        return cmd_live(args)
    elif args.command == "splunk":
        return cmd_splunk(args)
    elif args.command == "run":
        return cmd_run(args)
    elif args.command == "version":
        return cmd_version(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
