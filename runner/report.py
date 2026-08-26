#!/usr/bin/env python3
"""Summarize SWE-bench reports with a fixed intent-to-treat denominator."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Any

ROOT_PATH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_PATH)

from runner.config import ROOT, load_tasks  # noqa: E402


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return 0.0, 0.0
    rate = successes / total
    denom = 1 + z * z / total
    center = (rate + z * z / (2 * total)) / denom
    spread = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / denom
    return max(0.0, center - spread), min(1.0, center + spread)


def exact_mcnemar(arm_only: int, control_only: int) -> float:
    """Two-sided exact McNemar p-value for paired binary outcomes."""
    discordant = arm_only + control_only
    if discordant == 0:
        return 1.0
    tail = sum(math.comb(discordant, i) for i in range(min(arm_only, control_only) + 1)) / (
        2**discordant
    )
    return min(1.0, 2 * tail)


def find_report(arm: str, reports_root: Path) -> Path | None:
    arm_dir = reports_root / arm
    if not arm_dir.exists():
        return None
    preferred = [
        arm_dir / f"keynespatch::{arm}.keynespatch-{arm}.json",
        arm_dir / f"aether::{arm}.aether-{arm}.json",
    ]
    for candidate in preferred:
        if candidate.exists():
            return candidate
    reports = sorted(arm_dir.glob("*.json"))
    return reports[-1] if reports else None


def load_summaries(
    arms: list[str], task_ids: list[str], reports_root: Path
) -> dict[str, dict[str, Any]]:
    task_set = set(task_ids)
    summaries: dict[str, dict[str, Any]] = {}
    for arm in arms:
        report_path = find_report(arm, reports_root)
        if report_path is None:
            continue
        with report_path.open(encoding="utf-8") as fh:
            report = json.load(fh)
        submitted = set(report.get("submitted_ids", [])) & task_set
        resolved = set(report.get("resolved_ids", [])) & task_set
        low, high = wilson_interval(len(resolved), len(task_ids))
        summaries[arm] = {
            "report": str(report_path.relative_to(ROOT)),
            "task_count": len(task_ids),
            "submitted": len(submitted),
            "submitted_ids": sorted(submitted),
            "resolved": len(resolved),
            "resolved_ids": sorted(resolved),
            "coverage_rate": len(submitted) / len(task_ids),
            "resolved_rate": len(resolved) / len(task_ids),
            "conditional_rate": len(resolved) / len(submitted) if submitted else 0.0,
            "wilson_95": [low, high],
            "infra_failures": report.get("infra_failure_instances", 0),
            "ambiguous_failures": report.get("ambiguous_failure_instances", 0),
        }
    control = summaries.get("ctrl")
    if control:
        control_resolved = set(control["resolved_ids"])
        for arm, summary in summaries.items():
            if arm == "ctrl":
                continue
            arm_resolved = set(summary["resolved_ids"])
            arm_only = len(arm_resolved - control_resolved)
            control_only = len(control_resolved - arm_resolved)
            summary["paired_vs_ctrl"] = {
                "arm_only": arm_only,
                "control_only": control_only,
                "both_resolved": len(arm_resolved & control_resolved),
                "neither_resolved": len(task_ids) - len(arm_resolved | control_resolved),
                "exact_mcnemar_p": exact_mcnemar(arm_only, control_only),
            }
    return summaries


def to_markdown(summaries: dict[str, dict[str, Any]]) -> str:
    lines = [
        "| Arm | Patch coverage | Resolved / all | Overall rate | Conditional rate | 95% CI |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for arm, summary in summaries.items():
        low, high = summary["wilson_95"]
        lines.append(
            f"| {arm} | {summary['submitted']}/{summary['task_count']} "
            f"({summary['coverage_rate']:.1%}) | {summary['resolved']}/{summary['task_count']} | "
            f"{summary['resolved_rate']:.1%} | {summary['conditional_rate']:.1%} | "
            f"{low:.1%}–{high:.1%} |"
        )
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("arms", nargs="*", help="default: every arm with a report")
    parser.add_argument("--reports-root", type=Path, default=ROOT / "work" / "reports")
    parser.add_argument("--markdown-out", type=Path)
    parser.add_argument("--json-out", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    task_ids = [task["instance_id"] for task in load_tasks()]
    arms = args.arms or sorted(path.name for path in args.reports_root.iterdir() if path.is_dir())
    summaries = load_summaries(arms, task_ids, args.reports_root)
    markdown = to_markdown(summaries)
    print(markdown, end="")
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(summaries, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
