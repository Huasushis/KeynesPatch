"""Aggregate multiple sanitized checkpoint runs without mixing dependent rounds."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.checkpoint_analysis import load_and_consolidate


class CheckpointCampaignError(RuntimeError):
    """Campaign evidence was incomplete or internally inconsistent."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _stats(values: Sequence[int | float]) -> dict[str, int | float | None]:
    clean = [float(value) for value in values]
    if not clean:
        return {"count": 0, "min": None, "max": None, "mean": None, "median": None}
    return {
        "count": len(clean),
        "min": min(clean),
        "max": max(clean),
        "mean": statistics.fmean(clean),
        "median": statistics.median(clean),
    }


def _pearson(xs: Sequence[int | float], ys: Sequence[int | float]) -> float | None:
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    x_values = [float(value) for value in xs]
    y_values = [float(value) for value in ys]
    x_mean = statistics.fmean(x_values)
    y_mean = statistics.fmean(y_values)
    x_delta = [value - x_mean for value in x_values]
    y_delta = [value - y_mean for value in y_values]
    denominator = math.sqrt(
        sum(value * value for value in x_delta) * sum(value * value for value in y_delta)
    )
    if denominator == 0:
        return None
    return sum(x * y for x, y in zip(x_delta, y_delta, strict=True)) / denominator


def _average_ranks(values: Sequence[int | float]) -> list[float]:
    indexed = sorted(enumerate(values), key=lambda item: (item[1], item[0]))
    ranks = [0.0] * len(values)
    start = 0
    while start < len(indexed):
        stop = start + 1
        while stop < len(indexed) and indexed[stop][1] == indexed[start][1]:
            stop += 1
        average = (start + 1 + stop) / 2
        for original_index, _value in indexed[start:stop]:
            ranks[original_index] = average
        start = stop
    return ranks


def _spearman(xs: Sequence[int | float], ys: Sequence[int | float]) -> float | None:
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    return _pearson(_average_ranks(xs), _average_ranks(ys))


def _row_summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    grades = [row.get("grade_status") for row in rows]
    if any(grade not in {"pass", "fail", "timeout", "infra"} for grade in grades):
        raise CheckpointCampaignError("candidate grade status was invalid")
    numbers = [row["number"] for row in rows if isinstance(row.get("number"), int)]
    tokens = [row["turn_total_tokens"] for row in rows]
    input_tokens = [row["turn_input_tokens"] for row in rows]
    cached_input_tokens = [row["turn_cached_input_tokens"] for row in rows]
    output_tokens = [row["turn_output_tokens"] for row in rows]
    reasoning_tokens = [row["turn_reasoning_output_tokens"] for row in rows]
    durations = [row["duration_ms"] for row in rows if row.get("duration_ms") is not None]
    commands = [row["command_execution_count"] for row in rows]
    patches = [row["patch_bytes"] for row in rows]
    passes = [1 if grade == "pass" else 0 for grade in grades]
    result = {
        "candidate_count": len(rows),
        "grader": {
            "pass_count": sum(passes),
            "pass_rate": sum(passes) / len(rows) if rows else None,
            "fail_count": sum(grade == "fail" for grade in grades),
            "timeout_count": sum(grade == "timeout" for grade in grades),
            "infra_count": sum(grade == "infra" for grade in grades),
        },
        "number": _stats(numbers),
        "turn_input_tokens": _stats(input_tokens),
        "turn_cached_input_tokens": _stats(cached_input_tokens),
        "turn_output_tokens": _stats(output_tokens),
        "turn_reasoning_output_tokens": _stats(reasoning_tokens),
        "turn_total_tokens": _stats(tokens),
        "duration_ms": _stats(durations),
        "command_execution_count": _stats(commands),
        "patch_bytes": _stats(patches),
    }
    if len(numbers) >= 4 and len(numbers) == len(rows):
        result["correlations"] = {
            "number_vs_turn_total_tokens": {
                "pearson": _pearson(numbers, tokens),
                "spearman": _spearman(numbers, tokens),
            },
            "number_vs_reasoning_output_tokens": {
                "pearson": _pearson(numbers, reasoning_tokens),
                "spearman": _spearman(numbers, reasoning_tokens),
            },
            "number_vs_output_tokens": {
                "pearson": _pearson(numbers, output_tokens),
                "spearman": _spearman(numbers, output_tokens),
            },
            "number_vs_duration_ms": {
                "pearson": _pearson(numbers, durations),
                "spearman": _spearman(numbers, durations),
            },
            "number_vs_command_count": {
                "pearson": _pearson(numbers, commands),
                "spearman": _spearman(numbers, commands),
            },
            "number_vs_grader_pass": {
                "pearson": _pearson(numbers, passes),
                "spearman": _spearman(numbers, passes),
            },
        }
    else:
        result["correlations"] = None
    return result


def _source_record(analysis: Mapping[str, Any]) -> dict[str, Any]:
    source = analysis.get("source")
    if not isinstance(source, Mapping) or not isinstance(source.get("sha256"), str):
        raise CheckpointCampaignError("analysis source identity was missing")
    return {
        "sha256": source["sha256"],
        "task_id": analysis.get("task_id"),
        "protocol": analysis.get("protocol"),
        "history_mode": analysis.get("history_mode", "lineage"),
        "maximum": analysis.get("maximum"),
        "round_count": analysis.get("round_count"),
        "turn_count": analysis.get("turn_count"),
    }


def build_campaign(
    analyses: Sequence[Mapping[str, Any]], *, campaign_manifest_sha256: str | None = None
) -> dict[str, Any]:
    """Build a public campaign report from consolidated run analyses."""

    if not analyses:
        raise CheckpointCampaignError("campaign requires at least one run")
    if campaign_manifest_sha256 is not None and (
        len(campaign_manifest_sha256) != 64
        or any(character not in "0123456789abcdef" for character in campaign_manifest_sha256)
    ):
        raise CheckpointCampaignError("campaign manifest SHA-256 was malformed")
    sources = [_source_record(analysis) for analysis in analyses]
    source_hashes = [source["sha256"] for source in sources]
    if len(source_hashes) != len(set(source_hashes)):
        raise CheckpointCampaignError("campaign source was repeated")

    root_rows: list[dict[str, Any]] = []
    history_rows: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    selector_pools: list[dict[str, Any]] = []
    cells: dict[tuple[str, int, int], dict[str, Mapping[str, Any]]] = defaultdict(dict)
    total_turns = 0

    for analysis in analyses:
        rounds = analysis.get("rounds")
        if not isinstance(rounds, list) or not rounds:
            raise CheckpointCampaignError("analysis contained no rounds")
        protocol = analysis.get("protocol")
        history_mode = analysis.get("history_mode", "lineage")
        maximum = analysis.get("maximum")
        task_id = analysis.get("task_id")
        turn_count = analysis.get("turn_count")
        if (
            protocol not in {"primary", "summary-only"}
            or history_mode not in {"lineage", "patch-only"}
            or not isinstance(maximum, int)
            or not isinstance(task_id, str)
            or not isinstance(turn_count, int)
        ):
            raise CheckpointCampaignError("analysis run identity was malformed")
        total_turns += turn_count
        for raw_round in rounds:
            round_index = raw_round.get("round")
            candidates = raw_round.get("candidates")
            if not isinstance(round_index, int) or not isinstance(candidates, list):
                raise CheckpointCampaignError("analysis round was malformed")
            enriched = [
                {
                    **row,
                    "task_id": task_id,
                    "protocol": protocol,
                    "history_mode": history_mode,
                    "maximum": maximum,
                }
                for row in candidates
            ]
            if round_index == 1:
                root_rows.extend(enriched)
            else:
                history_rows[(history_mode, round_index)].extend(enriched)

        root = rounds[0]
        width = root.get("candidate_count")
        if not isinstance(width, int):
            raise CheckpointCampaignError("root candidate count was malformed")
        if len(rounds) == 1:
            key = (task_id, width, maximum)
            if protocol in cells[key]:
                raise CheckpointCampaignError("schema-control cell was ambiguous")
            cells[key][protocol] = analysis
        if protocol == "primary":
            grades = {row["candidate_id"]: row["grade_status"] for row in root["candidates"]}
            minimum = root.get("minimum_winner")
            beauty = root.get("beauty_winner")
            minimum_id = minimum.get("candidate_id") if isinstance(minimum, Mapping) else None
            beauty_id = beauty.get("candidate_id") if isinstance(beauty, Mapping) else None
            if minimum_id not in grades or beauty_id not in grades:
                raise CheckpointCampaignError("selector winner was absent from its pool")
            selector_pools.append(
                {
                    "task_id": task_id,
                    "maximum": maximum,
                    "width": width,
                    "minimum_winner_grade": grades[minimum_id],
                    "beauty_winner_grade": grades[beauty_id],
                    "winners_equal": minimum_id == beauty_id,
                    "pool_pass_rate": sum(grade == "pass" for grade in grades.values())
                    / len(grades),
                }
            )

    if total_turns != sum(source["turn_count"] for source in sources):
        raise CheckpointCampaignError("campaign turn count was inconsistent")
    primary_root = [row for row in root_rows if row["protocol"] == "primary"]
    summary_root = [row for row in root_rows if row["protocol"] == "summary-only"]
    by_maximum = {
        str(maximum): {
            **_row_summary([row for row in primary_root if row["maximum"] == maximum]),
            "normalized_number": _stats(
                [
                    row["number"] / maximum
                    for row in primary_root
                    if row["maximum"] == maximum and row["number"] is not None
                ]
            ),
        }
        for maximum in sorted({row["maximum"] for row in primary_root})
    }
    schema_comparisons: list[dict[str, Any]] = []
    for (task_id, width, maximum), protocols in sorted(cells.items()):
        if set(protocols) != {"primary", "summary-only"}:
            continue
        primary = _row_summary(protocols["primary"]["rounds"][0]["candidates"])
        control = _row_summary(protocols["summary-only"]["rounds"][0]["candidates"])
        schema_comparisons.append(
            {
                "task_id": task_id,
                "width": width,
                "maximum": maximum,
                "primary_pass_rate_minus_control": (
                    primary["grader"]["pass_rate"] - control["grader"]["pass_rate"]
                ),
                "primary_mean_tokens_minus_control": (
                    primary["turn_total_tokens"]["mean"] - control["turn_total_tokens"]["mean"]
                ),
                "primary": primary,
                "summary_only": control,
            }
        )

    return {
        "schema_version": 1,
        "experiment": "keynespatch-v4-checkpoint-campaign-analysis",
        "status": "completed",
        "campaign_manifest_sha256": campaign_manifest_sha256,
        "sources": sources,
        "turns": {
            "total": total_turns,
            "independent_root": len(root_rows),
            "dependent_continuation": total_turns - len(root_rows),
        },
        "root_cohorts": {
            "primary_all_ranges": _row_summary(primary_root),
            "primary_default_m1000": _row_summary(
                [row for row in primary_root if row["maximum"] == 1000]
            ),
            "summary_only": _row_summary(summary_root),
            "primary_by_maximum": by_maximum,
        },
        "selector_pools": {
            "pool_count": len(selector_pools),
            "winner_disagreement_count": sum(not pool["winners_equal"] for pool in selector_pools),
            "minimum_winner_pass_count": sum(
                pool["minimum_winner_grade"] == "pass" for pool in selector_pools
            ),
            "beauty_winner_pass_count": sum(
                pool["beauty_winner_grade"] == "pass" for pool in selector_pools
            ),
            "minimum_winner_pass_rate": (
                sum(pool["minimum_winner_grade"] == "pass" for pool in selector_pools)
                / len(selector_pools)
                if selector_pools
                else None
            ),
            "beauty_winner_pass_rate": (
                sum(pool["beauty_winner_grade"] == "pass" for pool in selector_pools)
                / len(selector_pools)
                if selector_pools
                else None
            ),
            "mean_pool_pass_rate": (
                statistics.fmean(pool["pool_pass_rate"] for pool in selector_pools)
                if selector_pools
                else None
            ),
            "pools": selector_pools,
        },
        "history_cohorts": {
            f"{mode}:round-{round_index}": _row_summary(rows)
            for (mode, round_index), rows in sorted(history_rows.items())
        },
        "schema_comparisons": schema_comparisons,
        "interpretation": {
            "status": "exploratory-screen",
            "effect_claim": False,
            "root_candidates_are_independent_threads": True,
            "continuation_candidates_are_clustered_by_winner_lineage": True,
            "history_arms_share_round_one_samples": False,
        },
    }


def load_campaign(
    paths: Sequence[str | Path], *, campaign_manifest_sha256: str | None = None
) -> dict[str, Any]:
    analyses = [load_and_consolidate(path) for path in paths]
    return build_campaign(analyses, campaign_manifest_sha256=campaign_manifest_sha256)


def write_exclusive(path: str | Path, value: object) -> str:
    destination = Path(path).expanduser().absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    content = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(descriptor, "wb") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
    return hashlib.sha256(content).hexdigest()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", action="append", required=True)
    parser.add_argument("--manifest")
    parser.add_argument("--output", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    manifest_sha256 = (
        _sha256_file(Path(args.manifest).resolve(strict=True)) if args.manifest else None
    )
    result = load_campaign(args.input, campaign_manifest_sha256=manifest_sha256)
    digest = write_exclusive(args.output, result)
    print(json.dumps({"sha256": digest, "turns": result["turns"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
