#!/usr/bin/env python3
"""Deterministic cross-repository guardrails for agent-generated changes."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rs", ".go",
    ".java", ".kt", ".cs", ".yaml", ".yml", ".json", ".toml", ".ini",
    ".cfg", ".conf", ".sh", ".ps1", ".env",
}
EXCLUDED_PARTS = {
    ".git", "node_modules", "target", "dist", "build", ".venv", "venv",
    "__pycache__", "fixtures", "test-fixtures", "heldout",
}
SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("bearer-secret", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{24,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
]
UNSAFE_PATTERNS = [
    ("python-shell-true", re.compile(r"subprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True", re.I)),
    ("python-eval", re.compile(r"\beval\s*\(")),
    ("javascript-eval", re.compile(r"\beval\s*\(")),
    ("javascript-new-function", re.compile(r"\bnew\s+Function\s*\(")),
]


def changed_paths(root: Path, base: str | None) -> list[str]:
    if base:
        result = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", base, "--"],
            check=False,
            capture_output=True,
            text=True,
        )
        tracked = result.stdout
    else:
        tracked = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "HEAD", "--"],
            check=False,
            capture_output=True,
            text=True,
        ).stdout
    untracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
        check=False,
        capture_output=True,
        text=True,
    ).stdout
    return sorted({
        line.replace("\\", "/")
        for line in f"{tracked}\n{untracked}".splitlines()
        if line.strip()
    })


def should_scan(relative: str) -> bool:
    path = Path(relative)
    return (
        path.suffix.lower() in TEXT_EXTENSIONS
        and not any(part.lower() in EXCLUDED_PARTS for part in path.parts)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--base")
    args = parser.parse_args()
    root = args.root.resolve()

    findings: list[str] = []
    for relative in changed_paths(root, args.base):
        if not should_scan(relative):
            continue
        path = root / relative
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, PermissionError, FileNotFoundError):
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(f"{relative}: secret pattern detected: {label}")
        for label, pattern in UNSAFE_PATTERNS:
            if pattern.search(text):
                findings.append(f"{relative}: unsafe construct detected: {label}")

    if findings:
        print("external repository guardrails failed", file=sys.stderr)
        for finding in sorted(set(findings)):
            print(finding, file=sys.stderr)
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        return 1
    print("external repository guardrails passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
