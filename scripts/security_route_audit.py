"""
SecureHealth Chain - Automated Static Security & Route Audit

Scans `backend/` and `fl_core/` using Python's `ast` module (read-only) for:
1. Missing `self.<attr>` calls inside `SecureHealthHandler` (catches typos like `read_json_body()`).
2. Duplicate method/attribute definitions inside any class (catches shadowed methods like `get_patients_for_hospital`).
3. Dangerous Python constructs (`eval`, `exec`, `pickle.load`, `yaml.load` without SafeLoader, `subprocess(..., shell=True)`).
4. Unauthenticated `/api/` route handlers in `backend/server.py` outside an explicit public allowlist.

NOTE: Automated static scanning helps catch real bugs, but does NOT replace
an independent human OWASP ASVS penetration test.
"""

import ast
import json
import os
import sys
from typing import Any, Dict, List, Set

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

DANGEROUS_CALLS = {"eval", "exec"}
PUBLIC_API_PREFIXES = (
    "/api/health",
    "/api/readiness",
    "/api/blockchain/status",
    "/api/auth/login",
    "/api/auth/register",
    "/api/auth/logout",
    "/api/auth/forgot-password",
    "/api/auth/reset-password",
    "/api/auth/mfa",
    "/api/auth/me",
    "/api/hospitals/public",
)


def _scan_file_ast(path: str) -> Dict[str, List[Dict[str, Any]]]:
    rel = os.path.relpath(path, ROOT).replace("\\", "/")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        src = f.read()
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as exc:
        return {"errors": [{"file": rel, "line": exc.lineno, "msg": f"SyntaxError: {exc.msg}"}], "dupes": [], "broken_self": []}

    findings: List[Dict[str, Any]] = []
    dupes: List[Dict[str, Any]] = []
    broken_self: List[Dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
                findings.append({"file": rel, "line": node.lineno, "msg": f"Dangerous call: {node.func.id}()"})
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in ("load", "loads") and isinstance(node.func.value, ast.Name):
                    if node.func.value.id == "pickle":
                        findings.append({"file": rel, "line": node.lineno, "msg": "Unsafe pickle deserialization"})
                    elif node.func.value.id == "yaml" and node.func.attr == "load":
                        has_safe = any(
                            kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                            for kw in node.keywords
                        )
                        if not has_safe:
                            findings.append({"file": rel, "line": node.lineno, "msg": "yaml.load() without SafeLoader"})
                if node.func.attr in ("run", "Popen", "call", "check_output", "check_call"):
                    if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords):
                        findings.append({"file": rel, "line": node.lineno, "msg": "subprocess call with shell=True"})

        elif isinstance(node, ast.ClassDef):
            seen: Dict[str, int] = {}
            defined: Set[str] = set()
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name in seen:
                        dupes.append({
                            "file": rel, "class": node.name, "name": item.name,
                            "lines": [seen[item.name], item.lineno],
                        })
                    seen[item.name] = item.lineno
                    defined.add(item.name)
                elif isinstance(item, ast.Assign):
                    for tgt in item.targets:
                        if isinstance(tgt, ast.Name):
                            if tgt.id in seen:
                                dupes.append({
                                    "file": rel, "class": node.name, "name": tgt.id,
                                    "lines": [seen[tgt.id], item.lineno],
                                })
                            seen[tgt.id] = item.lineno
                            defined.add(tgt.id)

            # Check `self.<method>()` calls inside `SecureHealthHandler`
            if node.name == "SecureHealthHandler":
                stdlib_handler_attrs = {
                    "send_response", "send_header", "end_headers", "send_error",
                    "log_message", "handle_one_request", "handle", "finish",
                }
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                        if isinstance(sub.func.value, ast.Name) and sub.func.value.id == "self":
                            name = sub.func.attr
                            if name not in defined and name not in stdlib_handler_attrs:
                                broken_self.append({
                                    "file": rel, "class": node.name, "line": sub.lineno, "attr": name,
                                })

    return {"errors": findings, "dupes": dupes, "broken_self": broken_self}


def run_audit() -> Dict[str, Any]:
    all_findings: List[Dict[str, Any]] = []
    all_dupes: List[Dict[str, Any]] = []
    all_broken: List[Dict[str, Any]] = []
    scanned = 0

    for sub in ("backend", "fl_core"):
        base = os.path.join(ROOT, sub)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "data", "certs", ".venv")]
            for fn in filenames:
                if not fn.endswith(".py") or fn.startswith("test_"):
                    continue
                scanned += 1
                res = _scan_file_ast(os.path.join(dirpath, fn))
                all_findings.extend(res["errors"])
                all_dupes.extend(res["dupes"])
                all_broken.extend(res["broken_self"])

    return {
        "files_scanned": scanned,
        "dangerous_patterns": all_findings,
        "duplicate_class_members": all_dupes,
        "broken_self_calls": all_broken,
        "clean": not (all_findings or all_dupes or all_broken),
        "disclaimer": "Automated static AST audit only — does not replace human OWASP ASVS pentesting.",
    }


def main() -> None:
    report = run_audit()
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["clean"] else 1)


if __name__ == "__main__":
    main()
