#!/usr/bin/env python3
"""Aggregate prompt-free KeynesPatch gateway JSONL events."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any


def usage_total(usage: dict[str, Any] | None) -> int:
    if not usage:
        return 0
    if isinstance(usage.get("total_tokens"), int):
        return usage["total_tokens"]
    chat_total = sum(
        value
        for key in ("prompt_tokens", "completion_tokens")
        if isinstance((value := usage.get(key)), int)
    )
    responses_total = sum(
        value
        for key in ("input_tokens", "output_tokens")
        if isinstance((value := usage.get(key)), int)
    )
    return chat_total or responses_total


def read_events(paths: Iterable[Path]) -> Iterable[dict[str, Any]]:
    for path in paths:
        with path.open(encoding="utf-8") as fh:
            for line_number, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"invalid JSONL at {path}:{line_number}") from exc


def summarize(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    requests = set()
    rounds = 0
    all_failed = 0
    candidates = 0
    successful = 0
    compliant = 0
    markers: list[int] = []
    marker_means: list[float] = []
    targets: list[int] = []
    winner_markers: list[int] = []
    elapsed: list[float] = []
    total_tokens = 0
    usage_candidates = 0
    usage_attempts = 0
    token_fields: Counter[str] = Counter()
    winner_indices: Counter[int] = Counter()
    marker_transports: Counter[str] = Counter()
    widths: Counter[int] = Counter()
    selectors: Counter[str] = Counter()
    series: defaultdict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        rounds += 1
        requests.add(event.get("request_id"))
        widths[event.get("n", 0)] += 1
        selectors[str(event.get("selector") or "unknown")] += 1
        if event.get("outcome") == "all_failed":
            all_failed += 1
        if isinstance(event.get("winner"), int):
            winner_indices[event["winner"]] += 1
        if isinstance(event.get("target"), int):
            targets.append(event["target"])
        if isinstance(event.get("marker_mean"), (int, float)):
            marker_means.append(float(event["marker_mean"]))
        if isinstance(event.get("winner_marker"), int):
            winner_markers.append(event["winner_marker"])
        if event.get("outcome") == "selected" and event.get("trajectory_id"):
            series_key = f"{event.get('selector', 'unknown')}:{event['trajectory_id']}"
            series[series_key].append(
                {
                    "created_at": event.get("created_at"),
                    "request_id": event.get("request_id"),
                    "trajectory_turn": event.get("trajectory_turn"),
                    "gateway_pass": event.get("gateway_pass", event.get("round", 0)),
                    "n": event.get("n"),
                    "markers": [
                        item.get("marker") for item in event.get("effective_markers") or []
                    ],
                    "marker_mean": event.get("marker_mean"),
                    "two_thirds_mean": event.get("two_thirds_mean"),
                    "target": event.get("target"),
                    "minimum_marker": event.get("minimum_marker"),
                    "winner": event.get("winner"),
                    "winner_marker": event.get("winner_marker"),
                    "candidate_usage": event.get("candidate_usage") or {},
                    "candidate_tokens": (event.get("candidate_usage") or {}).get("total_tokens"),
                    "selection_elapsed_s": event.get("selection_elapsed_s"),
                }
            )
        for candidate in event.get("candidates") or []:
            candidates += 1
            usages = candidate.get("attempt_usages") or []
            if not usages and isinstance(candidate.get("usage"), dict):
                usages = [candidate["usage"]]
            usages = [usage for usage in usages if isinstance(usage, dict)]
            if usages:
                usage_candidates += 1
                usage_attempts += len(usages)
            for usage in usages:
                for key in (
                    "prompt_tokens",
                    "completion_tokens",
                    "input_tokens",
                    "output_tokens",
                ):
                    if isinstance(usage.get(key), int):
                        token_fields[key] += usage[key]
                total_tokens += usage_total(usage)
            if isinstance(candidate.get("elapsed_s"), (int, float)):
                elapsed.append(float(candidate["elapsed_s"]))
            if candidate.get("ok"):
                successful += 1
                transport = candidate.get("marker_transport")
                if not transport:
                    transport = "text" if isinstance(candidate.get("marker"), int) else "fallback"
                marker_transports[str(transport)] += 1
                if candidate.get("marker_count") == 1:
                    compliant += 1
                if isinstance(candidate.get("marker"), int):
                    markers.append(candidate["marker"])
    for points in series.values():
        points.sort(
            key=lambda point: (
                point["trajectory_turn"] if isinstance(point["trajectory_turn"], int) else -1,
                point["gateway_pass"] if isinstance(point["gateway_pass"], int) else -1,
            )
        )
        previous = None
        for selection_ordinal, point in enumerate(points):
            point["selection_ordinal"] = selection_ordinal
            current = point["marker_mean"]
            point["mean_delta"] = (
                current - previous
                if isinstance(current, (int, float)) and isinstance(previous, (int, float))
                else None
            )
            previous = current
    return {
        "schema_version": 2,
        "requests": len(requests - {None}),
        "rounds": rounds,
        "all_failed_rounds": all_failed,
        "width_rounds": {str(key): value for key, value in sorted(widths.items())},
        "selector_rounds": dict(sorted(selectors.items())),
        "candidates": candidates,
        "successful_candidates": successful,
        "candidate_success_rate": successful / candidates if candidates else 0.0,
        "marker_compliance_rate": compliant / successful if successful else 0.0,
        "marker_transport_candidates": dict(sorted(marker_transports.items())),
        "marker": {
            "count": len(markers),
            "min": min(markers) if markers else None,
            "median": statistics.median(markers) if markers else None,
            "mean": statistics.fmean(markers) if markers else None,
            "max": max(markers) if markers else None,
        },
        "round_marker_mean": {
            "count": len(marker_means),
            "min": min(marker_means) if marker_means else None,
            "median": statistics.median(marker_means) if marker_means else None,
            "mean": statistics.fmean(marker_means) if marker_means else None,
            "max": max(marker_means) if marker_means else None,
        },
        "target_mean": statistics.fmean(targets) if targets else None,
        "winner_marker_mean": statistics.fmean(winner_markers) if winner_markers else None,
        "winner_indices": {str(key): value for key, value in sorted(winner_indices.items())},
        "candidate_elapsed_median_s": statistics.median(elapsed) if elapsed else None,
        "usage_reported_candidates": usage_candidates,
        "usage_reported_attempts": usage_attempts,
        "usage_report_rate": usage_candidates / candidates if candidates else 0.0,
        "candidate_token_fields": dict(sorted(token_fields.items())),
        "candidate_tokens_total": total_tokens,
        "trajectories": dict(sorted(series.items())),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("events", nargs="+", type=Path)
    parser.add_argument("--json-out", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        summary = summarize(read_events(args.events))
    except (OSError, ValueError) as exc:
        print(f"telemetry: {exc}", file=sys.stderr)
        return 2
    output = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    print(output, end="")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
