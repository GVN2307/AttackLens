"""AttackLens Log Scraper Agent: Scrapes, downloads, and formats security log datasets
from the open internet (Loghub, Security-Datasets, GitHub attack repositories, etc.)
for ingestion into the AttackLens pipeline.

Usage:
    python tools/agents/log_scraper_agent.py --list
    python tools/agents/log_scraper_agent.py --source loghub_openssh --out data/raw/openssh_sample
    python tools/agents/log_scraper_agent.py --source loghub_linux --out data/raw/linux_sample
    python tools/agents/log_scraper_agent.py --url https://example.com/logs.jsonl --out data/raw/custom
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import logging
import os
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# Ensure backend is on sys.path
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("LogScraperAgent")


@dataclass
class DatasetCatalogEntry:
    id: str
    name: str
    category: str
    format: str
    description: str
    urls: list[str]
    sample_size_bytes: int = 0
    mitre_tactics: list[str] = field(default_factory=list)


# Curated catalog of publicly available security datasets on the open internet
DATASET_CATALOG: dict[str, DatasetCatalogEntry] = {
    "loghub_openssh": DatasetCatalogEntry(
        id="loghub_openssh",
        name="Loghub OpenSSH Authentication Logs",
        category="auth",
        format="syslog",
        description="Real OpenSSH authentication and brute-force attempt logs (2,000 lines) from Loghub (logpai).",
        urls=[
            "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
        ],
        mitre_tactics=["Initial Access", "Credential Access"],
    ),
    "loghub_linux": DatasetCatalogEntry(
        id="loghub_linux",
        name="Loghub Linux System & Auth Syslog",
        category="system",
        format="syslog",
        description="Authentic Linux system daemon and authentication syslog (2,000 lines) from Loghub (logpai).",
        urls=[
            "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log"
        ],
        mitre_tactics=["Privilege Escalation", "Execution", "Credential Access"],
    ),
    "loghub_mac": DatasetCatalogEntry(
        id="loghub_mac",
        name="Loghub Apple macOS Syslog",
        category="endpoint",
        format="syslog",
        description="Authentic macOS system and kernel syslog traces (2,000 lines) from Loghub (logpai).",
        urls=[
            "https://raw.githubusercontent.com/logpai/loghub/master/Mac/Mac_2k.log"
        ],
        mitre_tactics=["Discovery", "Defense Evasion"],
    ),
}


class LogScraperAgent:
    """Agent responsible for autonomous scraping, verification, and staging of security logs."""

    def __init__(self, user_agent: str = "AttackLens-Scraper-Agent/1.0") -> None:
        self.user_agent = user_agent
        self.session_headers = {"User-Agent": self.user_agent}

    def list_catalog(self) -> list[DatasetCatalogEntry]:
        """Return all catalog entries."""
        return list(DATASET_CATALOG.values())

    def download_url(self, url: str, target_file: Path, timeout: int = 20) -> int:
        """Download a file with streaming SHA-256 calculation."""
        log.info("Downloading %s -> %s", url, target_file)
        target_file.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers=self.session_headers)
        
        hasher = hashlib.sha256()
        total_bytes = 0
        tmp_file = target_file.with_suffix(target_file.suffix + ".downloading")

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp_file, "wb") as f_out:
                while True:
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    f_out.write(chunk)
                    total_bytes += len(chunk)
            
            shutil.move(str(tmp_file), str(target_file))
            log.info("Completed download (%d bytes, SHA256: %s)", total_bytes, hasher.hexdigest()[:12])
            return total_bytes
        except Exception as e:
            if tmp_file.exists():
                tmp_file.unlink()
            raise RuntimeError(f"Failed downloading {url}: {e}") from e

    def auto_decompress(self, file_path: Path, dest_dir: Path) -> list[Path]:
        """Extract compressed archives if applicable, else return original file."""
        extracted: list[Path] = []
        lower = file_path.name.lower()

        if lower.endswith(".gz") and not lower.endswith(".tar.gz"):
            out_target = dest_dir / file_path.stem
            log.info("Decompressing gzip %s -> %s", file_path, out_target)
            with gzip.open(file_path, "rb") as f_in, open(out_target, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)
            file_path.unlink()
            extracted.append(out_target)
        elif lower.endswith(".zip"):
            log.info("Extracting zip archive %s", file_path)
            with zipfile.ZipFile(file_path, "r") as z:
                z.extractall(dest_dir)
                for name in z.namelist():
                    extracted.append(dest_dir / name)
            file_path.unlink()
        elif lower.endswith(".tar.gz") or lower.endswith(".tgz"):
            log.info("Extracting tar.gz archive %s", file_path)
            with tarfile.open(file_path, "r:gz") as t:
                t.extractall(dest_dir)
                for member in t.getmembers():
                    extracted.append(dest_dir / member.name)
            file_path.unlink()
        else:
            extracted.append(file_path)

        return extracted

    def profile_and_verify(self, out_dir: Path) -> dict[str, Any]:
        """Run AttackLens stage 0 profiling check on scraped files."""
        from attacklens.config import load_config
        from attacklens.profile import first_lines, sniff_lines

        sources_cfg = load_config(REPO_ROOT / "config")["sources"]
        profile_summary: dict[str, Any] = {"files": [], "total_bytes": 0, "verified": True}

        for path in out_dir.rglob("*"):
            if not path.is_file() or path.name == "manifest.json":
                continue
            
            lines = first_lines(path, nbytes=32768, n=10)
            sniff = sniff_lines(lines, sources_cfg) if lines else {"format": "binary_or_empty", "score": 0}
            file_size = path.stat().st_size
            profile_summary["total_bytes"] += file_size

            detected_fmt = sniff.get("format")
            detected_src = sniff.get("source_type") or sniff.get("source") or detected_fmt
            entry = {
                "file": str(path.relative_to(out_dir)),
                "size_bytes": file_size,
                "detected_format": detected_fmt,
                "detected_source": detected_src,
                "sample_lines": len(lines) if lines else 0,
            }
            profile_summary["files"].append(entry)
            log.info("Verified file: %s (Format: %s, Source: %s, Size: %d bytes)", entry["file"], detected_fmt, detected_src, file_size)

        return profile_summary

    def scrape_catalog_entry(self, entry: DatasetCatalogEntry, out_dir: Path) -> dict[str, Any]:
        """Scrapes an entry from the catalog into out_dir."""
        out_dir.mkdir(parents=True, exist_ok=True)
        downloaded_files: list[Path] = []
        total_bytes = 0

        for url in entry.urls:
            filename = url.split("/")[-1].split("?")[0]
            if not filename or filename == entry.id:
                filename = f"{entry.id}.log"
            target_path = out_dir / filename
            b = self.download_url(url, target_path)
            total_bytes += b
            files = self.auto_decompress(target_path, out_dir)
            downloaded_files.extend(files)

        # Profile and verify
        verification = self.profile_and_verify(out_dir)

        # Generate dataset manifest
        manifest = {
            "dataset_id": entry.id,
            "name": entry.name,
            "category": entry.category,
            "target_format": entry.format,
            "description": entry.description,
            "mitre_tactics": entry.mitre_tactics,
            "scraped_at": datetime.now(timezone.utc).isoformat(),
            "source_urls": entry.urls,
            "total_bytes": total_bytes,
            "verification": verification,
        }

        manifest_path = out_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        log.info("Dataset staged at %s (manifest: %s)", out_dir, manifest_path)
        return manifest

    def scrape_url(self, url: str, out_dir: Path, custom_name: str | None = None) -> dict[str, Any]:
        """Scrape an arbitrary direct log URL."""
        out_dir.mkdir(parents=True, exist_ok=True)
        filename = custom_name or url.split("/")[-1].split("?")[0] or "custom_log.jsonl"
        target_path = out_dir / filename
        total_bytes = self.download_url(url, target_path)
        extracted = self.auto_decompress(target_path, out_dir)
        verification = self.profile_and_verify(out_dir)

        manifest = {
            "dataset_id": custom_name or "custom_scraped",
            "name": custom_name or "Custom Open Internet Log",
            "category": "custom",
            "scraped_at": datetime.now(timezone.utc).isoformat(),
            "source_urls": [url],
            "total_bytes": total_bytes,
            "extracted_files": [str(p.name) for p in extracted],
            "verification": verification,
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="AttackLens Log Scraper Agent")
    parser.add_argument("--list", action="store_true", help="List available catalog datasets")
    parser.add_argument("--source", type=str, help="Catalog dataset ID to download")
    parser.add_argument("--url", type=str, help="Direct URL to scrape")
    parser.add_argument("--out", type=str, default="data/raw/scraped_dataset", help="Output directory")
    args = parser.parse_args()

    agent = LogScraperAgent()

    if args.list:
        print("\n=== AttackLens Open Internet Log Catalog ===")
        for entry in agent.list_catalog():
            print(f"- ID: {entry.id:28} | Format: {entry.format:12} | {entry.name}")
            print(f"  Tactics: {', '.join(entry.mitre_tactics) or 'General'}")
            print(f"  Description: {entry.description}\n")
        return 0

    out_dir = Path(args.out)
    if args.source:
        if args.source not in DATASET_CATALOG:
            print(f"Error: Unknown catalog ID '{args.source}'. Use --list to see options.")
            return 1
        entry = DATASET_CATALOG[args.source]
        print(f"[*] Scraping catalog dataset: {entry.name}...")
        res = agent.scrape_catalog_entry(entry, out_dir)
        print(f"[+] Successfully scraped {res['total_bytes']} bytes into {out_dir}")
        return 0

    if args.url:
        print(f"[*] Scraping custom URL: {args.url}...")
        res = agent.scrape_url(args.url, out_dir)
        print(f"[+] Successfully scraped {res['total_bytes']} bytes into {out_dir}")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
