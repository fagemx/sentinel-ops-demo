#!/usr/bin/env python3
"""
Mechanical Architecture & Security Linter for SentinelOps (Harness Engineering).

Runs in < 0.2s with zero external dependencies. Every failure prints an
actionable [RULE_ID], WHY it matters, and exact FIX instructions for humans/agents.
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENTS_MD = ROOT / "AGENTS.md"
BACKEND_PKG = ROOT / "backend" / "sentinel_ops"

# Strict unidirectional layer order (lower index MUST NOT import higher index)
LAYER_RANK = {
    "domain": 0,
    "ports": 1,
    "adapters": 2,
    "services": 3,
    "api": 4,
}

FORBIDDEN_CALLS = {
    "os.system": (
        "NO_OS_SYSTEM",
        "os.system invokes a shell and enables OS Command Injection.",
        "Use validated structured arguments with subprocess.run([...], shell=False) or pure Python stdlib.",
    ),
    "eval": (
        "NO_EVAL",
        "eval() executes arbitrary code and is catastrophic with LLM/user inputs.",
        "Parse structured data with json.loads() or Pydantic models.",
    ),
    "exec": (
        "NO_EXEC",
        "exec() executes arbitrary dynamic code.",
        "Dispatch through an explicit allowlisted dictionary of functions.",
    ),
    "pickle.loads": (
        "NO_UNSAFE_PICKLE",
        "pickle.loads() executes arbitrary bytecode on untrusted bytes.",
        "Serialize with JSON, MessagePack, or safetensors.",
    ),
}


def check_agents_md_budget(errors: list[str]) -> None:
    if not AGENTS_MD.exists():
        errors.append("ARCH VIOLATION [MISSING_AGENTS_MD]: Root AGENTS.md is missing.")
        return
    text = AGENTS_MD.read_text(encoding="utf-8")
    if len(text) > 8000:
        errors.append(
            f"ARCH VIOLATION [AGENTS_CONTEXT_BUDGET] AGENTS.md ({len(text)} chars > 8000 limit)\n"
            "  WHY: Bloated root AGENTS.md causes Context Rot and drops instruction adherence.\n"
            "  FIX: Move detailed schemas to docs/CONTRACTS_*.md or notes to signals/papercuts.jsonl."
        )


def _layer_of(path: Path) -> str | None:
    try:
        rel = path.relative_to(BACKEND_PKG)
    except ValueError:
        return None
    parts = rel.parts
    if parts and parts[0] in LAYER_RANK:
        return parts[0]
    return None


def check_python_file(path: Path, errors: list[str]) -> None:
    source = path.read_text(encoding="utf-8")
    rel_str = path.relative_to(ROOT).as_posix()
    src_layer = _layer_of(path)

    try:
        tree = ast.parse(source, filename=rel_str)
    except SyntaxError as exc:
        errors.append(f"SYNTAX ERROR in {rel_str}:{exc.lineno}: {exc.msg}")
        return

    for node in ast.walk(tree):
        # 1. Layer direction check
        if src_layer is not None and isinstance(node, (ast.Import, ast.ImportFrom)):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif node.module:
                modules = [node.module]
            for mod in modules:
                if mod.startswith("sentinel_ops."):
                    segs = mod.split(".")
                    if len(segs) >= 2 and segs[1] in LAYER_RANK:
                        dst_layer = segs[1]
                        if LAYER_RANK[dst_layer] > LAYER_RANK[src_layer]:
                            errors.append(
                                f"ARCH VIOLATION [LAYER_DIRECTION] {rel_str}:{node.lineno}\n"
                                f"  Found upward import `{mod}` from `{src_layer}` -> `{dst_layer}`.\n"
                                "  WHY: Violates unidirectional architecture (domain -> ports -> adapters -> services -> api).\n"
                                "  FIX: Define an abstract Protocol in `ports/` and inject the adapter from `api/` or `services/`."
                            )

        # 2. Forbidden dangerous calls & subprocess shell=True
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"

            if func_name in FORBIDDEN_CALLS:
                rule_id, why, fix = FORBIDDEN_CALLS[func_name]
                errors.append(
                    f"ARCH VIOLATION [{rule_id}] {rel_str}:{node.lineno}\n"
                    f"  WHY: {why}\n  FIX: {fix}"
                )

            if func_name.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        errors.append(
                            f"ARCH VIOLATION [NO_SHELL_TRUE] {rel_str}:{node.lineno}\n"
                            "  WHY: subprocess with shell=True enables shell metacharacter injection.\n"
                            "  FIX: Pass an argument list `[cmd, arg1, ...]` with `shell=False`."
                        )

    # 3. Tool Schema Purity: forbid exposing tenant_id in LLM tool definitions
    if "tools" in path.stem.lower() or "tool_schema" in source.lower():
        if re.search(r'["\']tenant_id["\']\s*:\s*\{', source):
            errors.append(
                f"ARCH VIOLATION [NO_TENANT_IN_TOOL_SCHEMA] {rel_str}\n"
                "  Found `tenant_id` parameter exposed inside an LLM Tool JSON Schema.\n"
                "  WHY: Prompt injection can trick the LLM into querying another tenant's data (IDOR).\n"
                "  FIX: Remove `tenant_id` from the LLM tool schema and inject it directly from server `AuthContext`."
            )


def main() -> int:
    errors: list[str] = []
    check_agents_md_budget(errors)

    if BACKEND_PKG.exists():
        for py_file in sorted(BACKEND_PKG.rglob("*.py")):
            check_python_file(py_file, errors)

    if errors:
        print("\n\n".join(errors), file=sys.stderr)
        print(f"\nFAILED: {len(errors)} architectural violation(s) detected.", file=sys.stderr)
        return 1

    print("OK: All SentinelOps architectural & security invariants passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
