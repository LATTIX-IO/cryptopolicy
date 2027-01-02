#!/usr/bin/env python3
"""Fail closed on protected changes and unsafe repository state."""

from __future__ import annotations

import argparse
import fnmatch
import json
import subprocess
import sys
from pathlib import Path


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def classify(changed: list[str], protected_patterns: list[str]) -> list[str]:
    protected: list[str] = []
    for item in changed:
        candidate = item.replace("\\", "/")
        while candidate.startswith("./"):
            candidate = candidate[2:]
        for pattern in protected_patterns:
            if pattern.endswith("/**"):
                matched = candidate.startswith(pattern[:-3])
            else:
                matched = fnmatch.fnmatchcase(candidate, pattern)
            if matched:
                protected.append(candidate)
                break
    return sorted(set(protected))


def changed_paths(root: Path, base: str | None) -> list[str]:
    if base:
        tracked = git(root, "diff", "--name-only", base, "--")
    else:
        tracked = git(root, "diff", "--name-only", "HEAD", "--")
    untracked = git(root, "ls-files", "--others", "--exclude-standard")
    return [
        line
        for line in f"{tracked}\n{untracked}".splitlines()
        if line.strip()
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--base", help="Git base revision for changed-file comparison")
    parser.add_argument("--require-clean", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()

    policy_path = root / "config" / "engineering-policy.json"
    if not policy_path.is_file():
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print(f"missing engineering policy: {policy_path}", file=sys.stderr)
        return 1

    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    if policy.get("schema_version") != 1:
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print("engineering policy schema_version must be 1", file=sys.stderr)
        return 1
    principles = policy.get("principles")
    objectives = policy.get("objectives")
    if not isinstance(principles, list) or not principles:
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print("engineering policy principles must be a non-empty array", file=sys.stderr)
        return 1
    precedences = [item.get("precedence") for item in principles if isinstance(item, dict)]
    if len(precedences) != len(set(precedences)):
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print("engineering principle precedences must be unique", file=sys.stderr)
        return 1
    if not isinstance(objectives, list) or not objectives:
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print("engineering policy objectives must be a non-empty array", file=sys.stderr)
        return 1

    if args.require_clean:
        status = git(root, "status", "--porcelain=v1")
        if status.strip():
            print("human escalation required: agent:human-review-required", file=sys.stderr)
            print("repository worktree is not clean", file=sys.stderr)
            return 1

    changed = changed_paths(root, args.base)
    protected = classify(changed, policy["protected_paths"])
    if protected:
        print("human escalation required: agent:human-review-required", file=sys.stderr)
        print("protected paths changed: " + ", ".join(protected), file=sys.stderr)
        return 1

    print("engineering policy validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
