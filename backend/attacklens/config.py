"""Load config/*.yaml into one dict: {"sources": ..., "rules": ..., "pipeline": ..., "ioc": ..., "allowlist": ...}."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

# ATTACKLENS_HOME replaces the repo root for frozen installs:
# <home>/config, <home>/data, <home>/frontend/dist. Unset -> the repo checkout (editable install), unchanged.
_HOME = os.environ.get("ATTACKLENS_HOME", "").strip()
if _HOME:
    REPO_ROOT = Path(_HOME).resolve()
elif getattr(sys, "frozen", False):
    exe_dir = Path(sys.executable).resolve().parent
    if (exe_dir / "config").exists():
        REPO_ROOT = exe_dir
    elif hasattr(sys, "_MEIPASS") and (Path(sys._MEIPASS) / "config").exists():
        REPO_ROOT = Path(sys._MEIPASS).resolve()
    elif (exe_dir / "_internal" / "config").exists():
        REPO_ROOT = exe_dir / "_internal"
    else:
        REPO_ROOT = exe_dir
else:
    REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "config"


def load_config(config_dir: Path | None = None) -> dict[str, Any]:
    d = Path(config_dir or CONFIG_DIR)
    cfg: dict[str, Any] = {}
    for p in sorted(d.glob("*.yaml")):
        cfg[p.stem] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    attack = d / "attack_v20.json"
    cfg["attack"] = json.loads(attack.read_text(encoding="utf-8")) if attack.exists() else {}
    return cfg
