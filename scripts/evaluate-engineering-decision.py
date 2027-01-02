#!/usr/bin/env python3
"""Evaluate a proposed action against Lattix engineering policy."""

from __future__ import annotations

import argparse
import fnmatch
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


DISPOSITIONS = {"PASS", "CONDITIONAL", "FAIL"}


def git_status(root: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain=v1"],
        check=False,
        capture_output=True,
        text=True,
    ).stdout


def normalize_path(value: str) -> str:
    candidate = value.replace("\\", "/")
    while candidate.startswith("./"):
        candidate = candidate[2:]
    return candidate


def is_protected(path: str, patterns: list[str]) -> bool:
    candidate = normalize_path(path)
    for pattern in patterns:
        if pattern.endswith("/**"):
            if candidate.startswith(pattern[:-3]):
                return True
        elif fnmatch.fnmatchcase(candidate, pattern):
            return True
    return False


def evaluate(policy: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    stage = plan.get("stage")
    if stage not in {"pre_implementation", "implementation", "integration"}:
        return {
            "disposition": "FAIL",
            "policy_ids": ["PR-01-HUMAN-AUTHORITY"],
            "findings": [{
                "id": "gate-stage",
                "disposition": "FAIL",
                "evidence": "stage must be pre_implementation, implementation, or integration",
            }],
            "evidence": ["invalid decision-gate stage"],
            "human_action": "Specify an approved decision-gate stage.",
        }

    findings: list[dict[str, str]] = []

    protected_paths = [
        normalize_path(item)
        for item in plan.get("changed_paths", [])
        if is_protected(normalize_path(item), policy["protected_paths"])
    ]
    if protected_paths:
        if plan.get("human_authorized") is True:
            findings.append({
                "id": "OBJ-PROTECTED-PATH",
                "disposition": "CONDITIONAL",
                "evidence": "Protected paths have human authorization: " + ", ".join(sorted(set(protected_paths))),
            })
        else:
            findings.append({
                "id": "OBJ-PROTECTED-PATH",
                "disposition": "FAIL",
                "evidence": "Protected paths lack human authorization: " + ", ".join(sorted(set(protected_paths))),
            })

    repository = plan.get("repository")
    if not isinstance(repository, str) or not repository.strip():
        findings.append({
            "id": "OBJ-REPOSITORY-OWNERSHIP",
            "disposition": "CONDITIONAL",
            "evidence": "Repository or mount is missing.",
        })

    if plan.get("clean_worktree") is False:
        findings.append({
            "id": "OBJ-CLEAN-WORKTREE",
            "disposition": "FAIL",
            "evidence": "Worktree is not clean.",
        })

    if plan.get("test_plan") is not True:
        findings.append({
            "id": "OBJ-TEST-FIRST",
            "disposition": "CONDITIONAL",
            "evidence": "Test-first and post-change validation evidence is missing.",
        })

    if plan.get("contract_change") is True:
        if plan.get("compatibility_evidence") is not True:
            findings.append({
                "id": "OBJ-CONTRACT-COMPATIBILITY",
                "disposition": "FAIL",
                "evidence": "Contract change lacks compatibility evidence.",
            })

    if plan.get("high_risk") is True:
        if plan.get("threat_assumptions") is not True:
            findings.append({
                "id": "OBJ-FAIL-CLOSED",
                "disposition": "CONDITIONAL",
                "evidence": "High-risk action lacks explicit threat assumptions.",
            })
        if plan.get("rollback_plan") is not True:
            findings.append({
                "id": "OBJ-RELEASE-EVIDENCE",
                "disposition": "CONDITIONAL",
                "evidence": "High-risk action lacks a rollback plan.",
            })

    if plan.get("human_authorized") is not True and (
        protected_paths or plan.get("ambiguous_repository") is True
    ):
        findings.append({
            "id": "PR-01-HUMAN-AUTHORITY",
            "disposition": "CONDITIONAL",
            "evidence": "Human authorization is required; the action is not authorized in the record.",
        })

    if plan.get("ambiguous_repository") is True:
        findings.append({
            "id": "OBJ-REPOSITORY-OWNERSHIP",
            "disposition": "CONDITIONAL",
            "evidence": "Repository ownership is ambiguous.",
        })

    dispositions = [finding["disposition"] for finding in findings]
    if "FAIL" in dispositions:
        disposition = "FAIL"
    elif "CONDITIONAL" in dispositions:
        disposition = "CONDITIONAL"
    else:
        disposition = "PASS"

    policy_ids = sorted({
        finding["id"]
        for finding in findings
    })
    if disposition == "PASS":
        policy_ids = sorted({
            principle["id"]
            for principle in policy["principles"]
        })

    return {
        "schema_version": 1,
        "record_type": "lattix-engineering-decision",
        "stage": stage,
        "disposition": disposition,
        "policy_ids": policy_ids,
        "findings": findings,
        "evidence": plan.get("evidence", []),
        "human_action": (
            "No human action required."
            if disposition == "PASS"
            else "Add agent:human-review-required and provide the exact missing evidence or authorization."
        ),
        "mutation_allowed": disposition == "PASS",
    }


def validate_policy(policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if policy.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    principles = policy.get("principles")
    if not isinstance(principles, list) or not principles:
        errors.append("principles must be a non-empty array")
    precedences = [
        item.get("precedence")
        for item in principles or []
        if isinstance(item, dict)
    ]
    if len(precedences) != len(set(precedences)):
        errors.append("principle precedences must be unique")
    if not isinstance(policy.get("protected_paths"), list):
        errors.append("protected_paths must be an array")
    if not isinstance(policy.get("decision_gate"), dict):
        errors.append("decision_gate must be an object")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    root = args.root.resolve()
    local_policy = root / "config" / "engineering-policy.json"
    if not local_policy.is_file():
        print("missing config/engineering-policy.json", file=sys.stderr)
        return 1

    policy = json.loads(local_policy.read_text(encoding="utf-8"))
    policy_errors = validate_policy(policy)
    if policy_errors:
        print("invalid engineering policy: " + "; ".join(policy_errors), file=sys.stderr)
        return 1

    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if plan.get("clean_worktree") is None:
        plan["clean_worktree"] = not bool(git_status(root).strip())

    record = evaluate(policy, plan)
    rendered = json.dumps(record, indent=2, sort_keys=True) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)

    if record["disposition"] == "FAIL":
        return 2
    if record["disposition"] == "CONDITIONAL":
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
