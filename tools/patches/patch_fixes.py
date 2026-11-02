"""Script to apply verified security, reliability, and accuracy patches to AttackLens."""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def patch_api_frontend_fallback():
    p = REPO_ROOT / "backend" / "attacklens" / "api.py"
    content = p.read_text(encoding="utf-8")

    target = """def _mount_frontend(app: FastAPI, dist: Path = DIST_DIR) -> None:
    \"\"\"Serve the built SPA (after /api routes): static assets + index.html fallback for client routes.\"\"\"
    index = dist / "index.html"
    if not index.is_file():
        log.info("api: %s not built; serving API only", dist)
        return"""

    replacement = """def _mount_frontend(app: FastAPI, dist: Path = DIST_DIR) -> None:
    \"\"\"Serve the built SPA (after /api routes): static assets + index.html fallback for client routes.\"\"\"
    index = dist / "index.html"
    if not index.is_file():
        log.info("api: %s not built; serving API and dev landing", dist)
        from fastapi.responses import HTMLResponse

        @app.get("/", include_in_schema=False, response_class=HTMLResponse)
        def dev_landing() -> str:
            return \"\"\"<!DOCTYPE html>
<html>
<head><title>AttackLens API</title>
<style>
body { font-family: system-ui, sans-serif; background: #0b0f19; color: #f3f4f6; margin: 3rem; }
.card { background: #111827; border: 1px solid #374151; padding: 2rem; border-radius: 8px; max-width: 600px; }
h1 { color: #60a5fa; margin-top: 0; }
a { color: #38bdf8; }
pre, code { background: #1f2937; padding: 3px 6px; border-radius: 4px; font-size: 0.9em; }
</style>
</head>
<body>
<div class=\"card\">
  <h1>AttackLens API is Running</h1>
  <p>The backend is active. Check API health at <a href=\"/api/health\"><code>/api/health</code></a>.</p>
  <p><b>Web UI Not Built Yet:</b></p>
  <p>To view the full React web application:
  <pre><code>cd frontend && npm install && npm run build</code></pre>
  Or launch the Vite dev server on port 5173:
  <pre><code>cd frontend && npm run dev</code></pre>
  </p>
</div>
</body>
</html>\"\"\"
        return"""

    assert target in content, "api.py target not found"
    content = content.replace(target, replacement, 1)
    p.write_text(content, encoding="utf-8")
    print("Patched backend/attacklens/api.py successfully.")


def patch_swallowed_exceptions():
    # 1. api_integrations.py
    p1 = REPO_ROOT / "backend" / "attacklens" / "api_integrations.py"
    c1 = p1.read_text(encoding="utf-8")
    c1 = c1.replace(
        "except Exception:  # noqa: BLE001 - best effort at exit\n                pass",
        "except Exception as exc:  # best effort at exit\n                log.debug('Connector exit error: %s', exc)",
        1
    )
    p1.write_text(c1, encoding="utf-8")

    # 2. cloud_unpack.py
    p2 = REPO_ROOT / "backend" / "attacklens" / "cloud_unpack.py"
    c2 = p2.read_text(encoding="utf-8")
    c2 = c2.replace(
        "except Exception:\n                pass",
        "except Exception as exc:\n                log.debug('Unpack clean-up error: %s', exc)",
        1
    )
    p2.write_text(c2, encoding="utf-8")

    # 3. connect.py
    p3 = REPO_ROOT / "backend" / "attacklens" / "connect.py"
    c3 = p3.read_text(encoding="utf-8")
    c3 = c3.replace(
        "except Exception:\n                pass",
        "except Exception as exc:\n                log.debug('Sink worker close error: %s', exc)",
        1
    )
    p3.write_text(c3, encoding="utf-8")
    print("Patched swallowed exceptions successfully.")


def patch_linking_critical_allowlist():
    """Enhance incident gating so genuine single-tactic real-world attacks (brute force, sprays, scans)
    are recognized as incidents instead of being suppressed."""
    p = REPO_ROOT / "config" / "linking.yaml"
    content = p.read_text(encoding="utf-8")

    target = """      # OS Credential Dumping (LSASS, SAM, NTDS, DCSync, shadow): never routine; one dump = every cached credential.
      - T1003"""

    replacement = """      # Password Guessing / Brute Force / Password Spray: high-frequency attacks on external services
      - {id: T1110, min_confidence: 70}
      - {id: T1110.001, min_confidence: 70}
      - {id: T1110.003, min_confidence: 70}
      # Network Service Scanning / Recon Probes
      - {id: T1046, min_confidence: 70}
      # OS Credential Dumping (LSASS, SAM, NTDS, DCSync, shadow): never routine; one dump = every cached credential.
      - T1003"""

    assert target in content, "linking.yaml target not found"
    content = content.replace(target, replacement, 1)
    p.write_text(content, encoding="utf-8")
    print("Patched config/linking.yaml critical allowlist successfully.")


if __name__ == "__main__":
    patch_api_frontend_fallback()
    patch_swallowed_exceptions()
    patch_linking_critical_allowlist()
