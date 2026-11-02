"""AttackLens Code Auditor Agent: Comprehensive static code analysis, vulnerability scanning,
AST inspection, frontend audit, configuration checking, and test verification agent.

Usage:
    python tools/agents/code_auditor_agent.py --scan
    python tools/agents/code_auditor_agent.py --run-tests
    python tools/agents/code_auditor_agent.py --full
"""

from __future__ import annotations

import argparse
import ast
import json
import logging
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("CodeAuditorAgent")


@dataclass
class Finding:
    id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str  # SECURITY, BUG, RELIABILITY, CODE_SMELL, CONFIG
    file_path: str
    line_number: int
    title: str
    description: str
    code_snippet: str = ""
    recommendation: str = ""


class ASTScanner(ast.NodeVisitor):
    """Inspects Python AST for anti-patterns, security issues, and bug patterns."""

    def __init__(self, filename: str, lines: list[str]) -> None:
        self.filename = filename
        self.lines = lines
        self.findings: list[Finding] = []

    def _get_line_snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def visit_Call(self, node: ast.Call) -> None:
        # Check con.execute() with f-strings (potential SQL injection or unsanitized identifier interpolation)
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "sql"):
            if node.args and isinstance(node.args[0], ast.JoinedStr):
                snippet = self._get_line_snippet(node.lineno)
                self.findings.append(Finding(
                    id=f"SQL_FSTRING_{node.lineno}",
                    severity="HIGH",
                    category="SECURITY",
                    file_path=self.filename,
                    line_number=node.lineno,
                    title="Dynamic f-string in SQL query execution",
                    description=f"Query execution uses an f-string instead of parameterized bindings or sql_str escaping.",
                    code_snippet=snippet,
                    recommendation="Ensure all variable inputs in DuckDB queries use parameter markers '?' or sanitized identifiers (sql_str/sql_ident)."
                ))

        # Check subprocess.Popen or run with shell=True
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("run", "Popen", "call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    snippet = self._get_line_snippet(node.lineno)
                    self.findings.append(Finding(
                        id=f"SUBPROCESS_SHELL_{node.lineno}",
                        severity="HIGH",
                        category="SECURITY",
                        file_path=self.filename,
                        line_number=node.lineno,
                        title="Subprocess called with shell=True",
                        description="Executing shell commands with shell=True opens risks of command injection.",
                        code_snippet=snippet,
                        recommendation="Pass command arguments as a list with shell=False."
                    ))

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        # Bare except: or except Exception: pass (swallowed exceptions)
        if node.type is None:
            snippet = self._get_line_snippet(node.lineno)
            self.findings.append(Finding(
                id=f"BARE_EXCEPT_{node.lineno}",
                severity="MEDIUM",
                category="RELIABILITY",
                file_path=self.filename,
                line_number=node.lineno,
                title="Bare except clause catches all system exits",
                description="A bare 'except:' catches KeyboardInterrupt and SystemExit, masking fatal aborts.",
                code_snippet=snippet,
                recommendation="Catch specific exception types, e.g., 'except Exception:'."
            ))
        elif isinstance(node.body, list) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            snippet = self._get_line_snippet(node.lineno)
            self.findings.append(Finding(
                id=f"SWALLOWED_EXCEPTION_{node.lineno}",
                severity="LOW",
                category="RELIABILITY",
                file_path=self.filename,
                line_number=node.lineno,
                title="Silent exception suppression with pass",
                description="Exception block suppresses error completely with 'pass' without logging.",
                code_snippet=snippet,
                recommendation="Log suppressed exceptions at debug or warning level."
            ))
        self.generic_visit(node)


class CodeAuditorAgent:
    """Agent that performs multi-dimensional code auditing across backend, frontend, and configs."""

    def __init__(self) -> None:
        self.reports_dir = REPO_ROOT / "reports" / "audit"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.findings: list[Finding] = []

    def audit_python_files(self) -> list[Finding]:
        """Scan Python files in backend and tools."""
        log.info("Auditing Python codebase with AST scanner...")
        targets = [
            REPO_ROOT / "backend" / "attacklens",
            REPO_ROOT / "backend" / "eval",
            REPO_ROOT / "tools",
        ]
        count = 0
        for target in targets:
            for py_file in target.rglob("*.py"):
                if "__pycache__" in py_file.parts or "node_modules" in py_file.parts:
                    continue
                count += 1
                try:
                    content = py_file.read_text(encoding="utf-8", errors="replace")
                    lines = content.splitlines()
                    tree = ast.parse(content, filename=str(py_file))
                    scanner = ASTScanner(str(py_file.relative_to(REPO_ROOT)), lines)
                    scanner.visit(tree)
                    self.findings.extend(scanner.findings)
                except SyntaxError as e:
                    self.findings.append(Finding(
                        id=f"SYNTAX_ERR_{py_file.name}",
                        severity="CRITICAL",
                        category="BUG",
                        file_path=str(py_file.relative_to(REPO_ROOT)),
                        line_number=e.lineno or 1,
                        title="Python Syntax Error",
                        description=str(e),
                        recommendation="Fix syntax error so file can be compiled."
                    ))
                except Exception as e:
                    log.warning("Could not parse %s: %s", py_file, e)
        log.info("Scanned %d Python files.", count)
        return self.findings

    def audit_api_security(self) -> list[Finding]:
        """Audit FastAPI endpoint handlers for authentication and traversal."""
        log.info("Auditing API routing and security safeguards...")
        api_files = [
            REPO_ROOT / "backend" / "attacklens" / "api.py",
            REPO_ROOT / "backend" / "attacklens" / "api_upload.py",
            REPO_ROOT / "backend" / "attacklens" / "api_guard.py",
            REPO_ROOT / "backend" / "attacklens" / "api_runs.py",
        ]
        for api_file in api_files:
            if not api_file.exists():
                continue
            text = api_file.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            rel = str(api_file.relative_to(REPO_ROOT))

            for idx, line in enumerate(lines, start=1):
                # Check for path traversal vulnerabilities in file writing
                if "open(" in line and ("filename" in line or "file" in line) and "resolve()" not in line and "is_relative_to" not in line:
                    if ".." in line or "+" in line or "f\"" in line:
                        self.findings.append(Finding(
                            id=f"PATH_TRAVERSAL_CHECK_{idx}",
                            severity="MEDIUM",
                            category="SECURITY",
                            file_path=rel,
                            line_number=idx,
                            title="File write without explicit Path.is_relative_to boundary check",
                            description="File I/O uses path concatenation with user-supplied filename.",
                            code_snippet=line.strip(),
                            recommendation="Ensure target path is checked with `target.resolve().is_relative_to(root)`."
                        ))

                # Check CORS settings in api.py
                if "allow_origins" in line and '["*"]' in line:
                    self.findings.append(Finding(
                        id=f"CORS_WILDCARD_{idx}",
                        severity="MEDIUM",
                        category="SECURITY",
                        file_path=rel,
                        line_number=idx,
                        title="Wildcard CORS policy detected",
                        description="CORS allows '*' which allows any external web origin to issue requests to local endpoints.",
                        code_snippet=line.strip(),
                        recommendation="Restrict allowed origins to localhost / 127.0.0.1 or explicit UI ports."
                    ))
        return self.findings

    def audit_configs(self) -> list[Finding]:
        """Validate all YAML configuration files."""
        log.info("Auditing YAML configurations in config/...")
        config_dir = REPO_ROOT / "config"
        for yml_file in config_dir.rglob("*.yaml"):
            rel = str(yml_file.relative_to(REPO_ROOT))
            try:
                content = yml_file.read_text(encoding="utf-8")
                yaml.safe_load(content)
            except yaml.YAMLError as e:
                self.findings.append(Finding(
                    id=f"YAML_PARSE_ERR_{yml_file.name}",
                    severity="HIGH",
                    category="CONFIG",
                    file_path=rel,
                    line_number=getattr(e, "problem_mark", None).line + 1 if hasattr(e, "problem_mark") and e.problem_mark else 1,
                    title="Invalid YAML Configuration",
                    description=str(e),
                    recommendation="Correct YAML indentation and token syntax."
                ))
        return self.findings

    def audit_frontend(self) -> list[Finding]:
        """Audit TypeScript / React frontend files."""
        log.info("Auditing Frontend TypeScript / React source files...")
        src_dir = REPO_ROOT / "frontend" / "src"
        if not src_dir.exists():
            return self.findings

        for ts_file in src_dir.rglob("*.tsx"):
            rel = str(ts_file.relative_to(REPO_ROOT))
            content = ts_file.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()

            for idx, line in enumerate(lines, start=1):
                if "dangerouslySetInnerHTML" in line:
                    self.findings.append(Finding(
                        id=f"XSS_DANGEROUS_HTML_{idx}",
                        severity="HIGH",
                        category="SECURITY",
                        file_path=rel,
                        line_number=idx,
                        title="dangerouslySetInnerHTML usage",
                        description="Direct HTML injection in React component may introduce Cross-Site Scripting (XSS).",
                        code_snippet=line.strip(),
                        recommendation="Sanitize content using DOMPurify before rendering raw HTML."
                    ))
                if "console.log" in line:
                    self.findings.append(Finding(
                        id=f"FRONTEND_CONSOLE_LOG_{idx}",
                        severity="LOW",
                        category="CODE_SMELL",
                        file_path=rel,
                        line_number=idx,
                        title="Production console.log present",
                        description="Diagnostic console.log statement should be removed in production.",
                        code_snippet=line.strip(),
                        recommendation="Remove console.log or use a debug logger."
                    ))
        return self.findings

    def run_automated_tests(self, test_subset: str = "backend/tests/test_smoke.py") -> dict[str, Any]:
        """Execute test suites and record test health."""
        log.info("Running automated test suite: %s...", test_subset)
        cmd = [sys.executable, "-m", "pytest", test_subset, "-v"]
        env = os.environ.copy()
        env["PYTHONPATH"] = f"{REPO_ROOT / 'backend'};{REPO_ROOT / 'tools'}"
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        return {
            "test_target": test_subset,
            "returncode": res.returncode,
            "passed": res.returncode == 0,
            "stdout": res.stdout,
            "stderr": res.stderr,
        }

    def generate_report(self) -> dict[str, Any]:
        """Synthesize all findings and save audit report."""
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        report_data = {
            "audited_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": severity_counts,
                "health_status": "NEEDS_ATTENTION" if (severity_counts["CRITICAL"] + severity_counts["HIGH"]) > 0 else "HEALTHY",
            },
            "findings": [asdict(f) for f in self.findings],
        }

        report_file = self.reports_dir / "code_audit_report.json"
        report_file.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
        log.info("Code audit report generated: %s (Total Findings: %d)", report_file, len(self.findings))
        return report_data


def main() -> int:
    parser = argparse.ArgumentParser(description="AttackLens Code Auditor Agent")
    parser.add_argument("--scan", action="store_true", help="Perform static code analysis")
    parser.add_argument("--run-tests", action="store_true", help="Run smoke test validation")
    parser.add_argument("--full", action="store_true", help="Perform complete audit including test execution")
    args = parser.parse_args()

    agent = CodeAuditorAgent()

    if args.scan or args.full or not any([args.scan, args.run_tests, args.full]):
        agent.audit_python_files()
        agent.audit_api_security()
        agent.audit_configs()
        agent.audit_frontend()

    if args.run_tests or args.full:
        test_res = agent.run_automated_tests("backend/tests/test_smoke.py")
        print("\nTest Result:", "PASSED" if test_res["passed"] else "FAILED")

    report = agent.generate_report()
    summary = report["summary"]
    print(f"\n=== Code Audit Summary ===")
    print(f"Total Findings: {summary['total_findings']}")
    for sev, count in summary["severity_counts"].items():
        print(f"  {sev:10}: {count}")
    print(f"Health Status : {summary['health_status']}")
    print(f"Report File   : reports/audit/code_audit_report.json\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
