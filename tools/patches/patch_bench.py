from pathlib import Path

p = Path("tools/agents/benchmark_agent.py")
text = p.read_text(encoding="utf-8")

old = """        run_metrics_path = out_dir / "run_metrics.json"
        accounting_path = out_dir / "ingest_accounting.json"
        incidents_path = out_dir / "incidents.json"
        
        run_metrics = json.loads(run_metrics_path.read_text(encoding="utf-8")) if run_metrics_path.exists() else {}
        accounting = json.loads(accounting_path.read_text(encoding="utf-8")) if accounting_path.exists() else []
        incidents_data = json.loads(incidents_path.read_text(encoding="utf-8")) if incidents_path.exists() else []"""

new = """        run_metrics_path = out_dir / "run_metrics.json"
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
            incidents_data = []"""

assert old in text, "old block not found in benchmark_agent.py"
text = text.replace(old, new, 1)

old_alerts = """alerts_count = run_metrics.get("stage_stats", {}).get("detect", {}).get("alerts", 0)"""
new_alerts = """alerts_count = run_metrics.get("stage_stats", {}).get("detect", {}).get("alerts", 0) or run_metrics.get("raw_alerts", 0)"""
text = text.replace(old_alerts, new_alerts, 1)

p.write_text(text, encoding="utf-8")
print("Updated benchmark_agent.py successfully")
