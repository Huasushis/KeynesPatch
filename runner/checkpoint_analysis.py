"""Derive per-turn token deltas and running means from checkpoint evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


class CheckpointAnalysisError(RuntimeError):
    """Checkpoint evidence was incomplete or internally inconsistent."""


_TOKEN_COUNTER_FIELDS = (
    "cachedInputTokens",
    "inputTokens",
    "outputTokens",
    "reasoningOutputTokens",
    "totalTokens",
)


def _integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CheckpointAnalysisError(f"{label} must be a non-negative integer")
    return value


def _number(value: object, maximum: int) -> int:
    number = _integer(value, "number")
    if number > maximum:
        raise CheckpointAnalysisError("number exceeded the configured maximum")
    return number


def _optional_nonnegative_number(value: object, label: str) -> int | float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise CheckpointAnalysisError(f"{label} must be a finite non-negative number")
    return value


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def consolidate_checkpoint(document: Mapping[str, Any], *, source_sha256: str) -> dict[str, Any]:
    """Return a compact public record with fork-inherited usage removed."""

    if (
        document.get("schema_version") != 1
        or document.get("experiment") != "keynespatch-v4-checkpoint-smoke"
        or document.get("status") != "completed"
        or not isinstance(document.get("rounds"), list)
        or not document["rounds"]
    ):
        raise CheckpointAnalysisError("unsupported checkpoint evidence")
    maximum = _integer(document.get("maximum"), "maximum")
    protocol = document.get("protocol", "primary")
    if protocol not in {"primary", "summary-only"}:
        raise CheckpointAnalysisError("unsupported checkpoint protocol")
    history_mode = document.get("history_mode", "lineage")
    if history_mode not in {"lineage", "patch-only"}:
        raise CheckpointAnalysisError("unsupported checkpoint history mode")
    prior_winner_counter = {field: 0 for field in _TOKEN_COUNTER_FIELDS}
    number_sum = 0
    number_count = 0
    token_sum = 0
    token_count = 0
    public_rounds: list[dict[str, Any]] = []
    running: list[dict[str, Any]] = []

    for expected_round, raw_round in enumerate(document["rounds"], start=1):
        if not isinstance(raw_round, Mapping) or raw_round.get("round") != expected_round:
            raise CheckpointAnalysisError("round order was not contiguous")
        candidates = raw_round.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise CheckpointAnalysisError("round contained no candidates")
        winner_id = raw_round.get("winner_candidate_id")
        rows: list[dict[str, Any]] = []
        winner_counter: dict[str, int] | None = None
        for ordinal, candidate in enumerate(candidates, start=1):
            if not isinstance(candidate, Mapping):
                raise CheckpointAnalysisError("candidate record was malformed")
            candidate_id = candidate.get("candidate_id")
            trajectory = candidate.get("trajectory")
            lineage = candidate.get("lineage")
            grade = candidate.get("grade")
            artifact = candidate.get("artifact")
            if (
                not isinstance(candidate_id, str)
                or not isinstance(trajectory, Mapping)
                or trajectory.get("ok") is not True
                or not isinstance(lineage, Mapping)
                or not isinstance(grade, Mapping)
                or not isinstance(artifact, Mapping)
            ):
                raise CheckpointAnalysisError("candidate evidence was incomplete")
            usage = trajectory.get("token_usage")
            if not isinstance(usage, Mapping) or not isinstance(usage.get("total"), Mapping):
                raise CheckpointAnalysisError("candidate token usage was unavailable")
            thread_counter = {
                field: _integer(usage["total"].get(field), f"thread {field}")
                for field in _TOKEN_COUNTER_FIELDS
            }
            inherited_counter = (
                prior_winner_counter
                if history_mode == "lineage" and expected_round > 1
                else {field: 0 for field in _TOKEN_COUNTER_FIELDS}
            )
            if any(
                thread_counter[field] < inherited_counter[field] for field in _TOKEN_COUNTER_FIELDS
            ):
                raise CheckpointAnalysisError("thread usage fell below inherited winner usage")
            turn_counter = {
                field: thread_counter[field] - inherited_counter[field]
                for field in _TOKEN_COUNTER_FIELDS
            }
            thread_total = thread_counter["totalTokens"]
            inherited_baseline = inherited_counter["totalTokens"]
            turn_total = turn_counter["totalTokens"]
            recorded_baseline = trajectory.get("inherited_token_baseline")
            recorded_turn_total = trajectory.get("turn_total_tokens")
            if recorded_baseline is not None and recorded_baseline != inherited_baseline:
                raise CheckpointAnalysisError("recorded token baseline was inconsistent")
            if recorded_turn_total is not None and recorded_turn_total != turn_total:
                raise CheckpointAnalysisError("recorded turn token delta was inconsistent")
            if protocol == "primary":
                number: int | None = _number(trajectory.get("number"), maximum)
            else:
                if trajectory.get("number") is not None:
                    raise CheckpointAnalysisError("summary-only candidate contained a number")
                number = None
            last = usage.get("last")
            last_call_total = (
                _integer(last.get("totalTokens"), "last call total")
                if isinstance(last, Mapping)
                else None
            )
            item_counts = trajectory.get("item_type_counts")
            item_counts = item_counts if isinstance(item_counts, Mapping) else {}
            row = {
                "round": expected_round,
                "ordinal": ordinal,
                "candidate_id": candidate_id,
                "number": number,
                "inherited_token_baseline": inherited_baseline,
                "observed_thread_total_tokens": thread_total,
                "turn_cached_input_tokens": turn_counter["cachedInputTokens"],
                "turn_input_tokens": turn_counter["inputTokens"],
                "turn_output_tokens": turn_counter["outputTokens"],
                "turn_reasoning_output_tokens": turn_counter["reasoningOutputTokens"],
                "turn_total_tokens": turn_total,
                "last_model_call_tokens": last_call_total,
                "duration_ms": _optional_nonnegative_number(
                    trajectory.get("duration_ms"), "duration"
                ),
                "command_execution_count": _integer(
                    item_counts.get("commandExecution", 0), "command count"
                ),
                "file_change_count": _integer(item_counts.get("fileChange", 0), "file count"),
                "reasoning_item_count": _integer(
                    item_counts.get("reasoning", 0), "reasoning item count"
                ),
                "summary_char_count": _integer(
                    trajectory.get("summary_char_count"), "summary character count"
                ),
                "patch_bytes": _integer(artifact.get("bytes"), "patch bytes"),
                "copied_turn_count": _integer(
                    lineage.get("copied_turn_count"), "copied turn count"
                ),
                "grade_status": grade.get("status"),
                "selected": candidate_id == winner_id,
            }
            if number is not None:
                number_sum += number
                number_count += 1
            token_sum += turn_total
            token_count += 1
            running.append(
                {
                    **row,
                    "number_cumulative_mean": (number_sum / number_count if number_count else None),
                    "turn_token_cumulative_mean": token_sum / token_count,
                }
            )
            rows.append(row)
            if candidate_id == winner_id:
                winner_counter = thread_counter
        if winner_counter is None:
            raise CheckpointAnalysisError("round winner was absent from candidate records")
        prior_winner_counter = winner_counter
        selection = raw_round.get("selection")
        if not isinstance(selection, Mapping):
            raise CheckpointAnalysisError("round selection was malformed")
        if protocol == "primary":
            prefixes = selection.get("prefixes")
            if not isinstance(prefixes, list) or not prefixes:
                raise CheckpointAnalysisError("primary selection prefixes were missing")
            final_selection = prefixes[-1]
            minimum_winner = final_selection["selectors"]["minimum"]["winner"]
            beauty_winner = final_selection["selectors"]["beauty"]["winner"]
            selectors_equal = final_selection["selectors_equivalent"]
            reference_winner = None
        else:
            minimum_winner = None
            beauty_winner = None
            selectors_equal = None
            reference_winner = selection.get("winner")
            if (
                not isinstance(reference_winner, Mapping)
                or reference_winner.get("candidate_id") != winner_id
            ):
                raise CheckpointAnalysisError("summary-only reference winner was inconsistent")
        round_numbers = [row["number"] for row in rows if row["number"] is not None]
        public_rounds.append(
            {
                "round": expected_round,
                "prompt_kind": raw_round.get("prompt_kind"),
                "candidate_count": len(rows),
                "numbers": round_numbers,
                "number_mean": (sum(round_numbers) / len(round_numbers) if round_numbers else None),
                "turn_total_tokens": [row["turn_total_tokens"] for row in rows],
                "turn_token_mean": sum(row["turn_total_tokens"] for row in rows) / len(rows),
                "turn_reasoning_output_tokens": [
                    row["turn_reasoning_output_tokens"] for row in rows
                ],
                "turn_reasoning_output_token_mean": sum(
                    row["turn_reasoning_output_tokens"] for row in rows
                )
                / len(rows),
                "winner_candidate_id": winner_id,
                "winner_number": next(row["number"] for row in rows if row["selected"]),
                "minimum_winner": minimum_winner,
                "beauty_winner": beauty_winner,
                "reference_winner": reference_winner,
                "selector_winners_equal": selectors_equal,
                "all_graders_passed": all(row["grade_status"] == "pass" for row in rows),
                "all_children_copied_expected_turns": all(
                    row["copied_turn_count"]
                    == (
                        expected_round - 1
                        if history_mode == "lineage" and expected_round > 1
                        else 0
                    )
                    for row in rows
                ),
                "candidates": rows,
            }
        )

    return {
        "schema_version": 1,
        "experiment": "keynespatch-v4-checkpoint-smoke-analysis",
        "source": {"sha256": source_sha256},
        "benchmark": document.get("benchmark"),
        "task_id": document.get("task_id"),
        "model": document.get("model"),
        "effort": document.get("effort"),
        "protocol": protocol,
        "maximum": maximum,
        "round_count": len(public_rounds),
        "turn_count": token_count,
        "selector": document.get("selector"),
        "history_mode": history_mode,
        "physical_concurrency": document.get("physical_concurrency"),
        "bootstrap": document.get("bootstrap"),
        "rounds": public_rounds,
        "running": running,
        "overall": {
            "number_mean": number_sum / number_count if number_count else None,
            "turn_token_mean": token_sum / token_count,
            "all_graders_passed": all(
                raw_round["all_graders_passed"] for raw_round in public_rounds
            ),
            "thread_history_verified": document.get("continuity", {}).get(
                "thread_history_verified"
            ),
            "winner_patch_verified": document.get("continuity", {}).get("winner_patch_verified"),
        },
        "privacy": document.get("privacy"),
        "runtime": document.get("runtime"),
        "interpretation": {
            "token_policy": "each-child-thread-counter-minus-parent-winner-thread-counter",
            "status": "engineering-smoke-only",
            "effect_claim": False,
        },
    }


def load_and_consolidate(path: str | Path) -> dict[str, Any]:
    source = Path(path).resolve(strict=True)
    value = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise CheckpointAnalysisError("checkpoint artifact must be a JSON object")
    return consolidate_checkpoint(value, source_sha256=_sha256_file(source))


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
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = load_and_consolidate(args.input)
    digest = write_exclusive(args.output, result)
    print(json.dumps({"sha256": digest, "turn_count": result["turn_count"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
