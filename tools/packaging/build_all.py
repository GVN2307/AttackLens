"""Master Release Packaging Script for AttackLens Platform (Splunk Companion Edition).

Builds:
1. Standalone Executable Bundle: dist/AttackLens/AttackLens.exe
2. Splunk Companion Setup Wizard: dist/AttackLens-v0.4.0-Setup.exe
3. Enterprise Windows MSI Package: dist/AttackLens-v0.4.0-x64.msi
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DIST_DIR = REPO_ROOT / "dist"
APP_DIR = DIST_DIR / "AttackLens"
TOOLS_DIR = REPO_ROOT / "tools" / "packaging"

ISCC_PATH = Path(r"C:\Users\veera\AppData\Local\Programs\Inno Setup 6\ISCC.exe")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def step_sync_assets() -> None:
    print("[1/4] Synchronizing editable configuration, SPA assets, and warm cache...")
    shutil.copytree(REPO_ROOT / "config", APP_DIR / "config", dirs_exist_ok=True)
    if (REPO_ROOT / "frontend" / "dist").exists():
        shutil.copytree(REPO_ROOT / "frontend" / "dist", APP_DIR / "frontend" / "dist", dirs_exist_ok=True)
    if (REPO_ROOT / "data" / "cache").exists():
        shutil.copytree(REPO_ROOT / "data" / "cache", APP_DIR / "data" / "cache", dirs_exist_ok=True)
    print("      Synced config/, frontend/dist/, and data/cache/ successfully.")


def step_build_inno_setup() -> Path:
    print("[2/4] Building Interactive Setup Wizard (Inno Setup)...")
    iss_path = TOOLS_DIR / "AttackLensSetup.iss"
    if not ISCC_PATH.exists():
        raise FileNotFoundError(f"Inno Setup compiler not found at {ISCC_PATH}")

    t0 = time.perf_counter()
    subprocess.run([str(ISCC_PATH), str(iss_path)], check=True)
    exe_setup = DIST_DIR / "AttackLens-v0.4.0-Setup.exe"
    print(f"      Compiled {exe_setup.name} ({exe_setup.stat().st_size / (1024*1024):.1f} MB) in {time.perf_counter()-t0:.1f}s")
    return exe_setup


def step_build_wix_msi() -> Path:
    print("[3/4] Building Enterprise MSI Installer (WiX Toolset v3.11)...")
    msi_script = TOOLS_DIR / "build_msi.py"
    t0 = time.perf_counter()
    subprocess.run([sys.executable, str(msi_script)], check=True)
    msi_path = DIST_DIR / "AttackLens-v0.4.0-x64.msi"
    print(f"      Compiled {msi_path.name} ({msi_path.stat().st_size / (1024*1024):.1f} MB) in {time.perf_counter()-t0:.1f}s")
    return msi_path


def main() -> int:
    print("=" * 70)
    print("AttackLens Platform: Enterprise Release Packaging Pipeline")
    print("=" * 70)

    if not (APP_DIR / "AttackLens.exe").exists():
        print(f"Error: {APP_DIR / 'AttackLens.exe'} not found. Run PyInstaller first.", file=sys.stderr)
        return 1

    step_sync_assets()
    msi_path = step_build_wix_msi()
    setup_exe = step_build_inno_setup()

    print("\n" + "=" * 70)
    print("Build Complete! Production Deliverables:")
    print("=" * 70)
    for p in [APP_DIR / "AttackLens.exe", setup_exe, msi_path]:
        if p.exists():
            mb = p.stat().st_size / (1024 * 1024)
            sha = sha256_file(p)[:16]
            print(f"- {p.name:<32} {mb:>6.1f} MB  (SHA256: {sha}...)")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
