"""Run a no-task repeated p-beauty-game smoke with controlled history exposure.

The smoke compares three descriptive conditions under the same model-facing
two-thirds-mean rule:

* ``fresh``: a new thread and no prior results on every round;
* ``self_history``: four persistent threads, so each candidate retains only its
  own prior conversation;
* ``public_history``: new threads receive the complete public results of prior
  rounds, but no private thread history.

No prompt, reasoning text, credentials, tool arguments, or absolute private
paths are written to the public record.  The exact frozen prompt remains
auditable in this source file and is represented by hashes in the artifact.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import os
import statistics
import sys
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient, AppServerError, classify_app_server_error_payload
from runner.checkpoint_smoke import (
    DEFAULT_CODEX_SHA256,
    DEFAULT_CODEX_VERSION,
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    _delete_materialized_threads_on_exit,
    _write_json_exclusive,
)
from runner.checkpoint_threads import CheckpointThread, start_root_thread
from runner.codex_isolation import CONTROLLED_PERMISSION_PROFILE, isolated_codex_runtime
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    audit_clean_app_server,
    audit_loaded_thread_surface,
)
from runner.number_protocol import prompt_sha256, schema_for_protocol, schema_sha256
from runner.oauth_profile import locked_oauth_profile
from runner.selectors import nested_prefix_telemetry
from runner.trajectory import (
    CODEX_COLLABORATION_MODE,
    _app_server_trajectory_code,
    _collect_usage,
    _completed_items,
    _final_answer_item,
    _observable_stream_report,
    _require_observable_stream_integrity,
    _require_terminal_final_answer,
    _thread_surface_record,
    _TrajectoryFailure,
    _transport_telemetry,
)
from runner.worktrees import (
    CandidateWorktree,
    create_detached_worktrees,
    freeze_base,
    remove_detached_worktree,
    validate_worktree,
)

SCHEMA_VERSION = 1
DESIGN = "v6-repeated-p-beauty-no-task-smoke"
ALTERNATING_DESIGN = "v6-alternating-mirrored-p-beauty-no-task-smoke"
CONDITIONS = ("fresh", "self_history", "public_history")
RULE_SCHEDULES = ("lower-only", "alternating-mirrored")
LOWER_RULE = "two-thirds-mean"
UPPER_RULE = "mirrored-two-thirds-mean"
WIDTH = 4
DEFAULT_ROUNDS = 8
DEFAULT_MAXIMUM = 1000
DEFAULT_TIE_SEED = 20260825
_SAFE_TURN_STATUSES = frozenset({"cancelled", "completed", "failed", "interrupted"})
_ALLOWED_NO_TASK_ITEM_TYPES = frozenset({"userMessage", "reasoning", "agentMessage"})


class RepeatedGuessSmokeError(RuntimeError):
    """A content-safe failure in the repeated number smoke."""


def base_prompt(
    *,
    width: int = WIDTH,
    maximum: int = DEFAULT_MAXIMUM,
    rule: str = LOWER_RULE,
) -> str:
    """Return the shared model-facing p-beauty-game prompt."""

    if width != WIDTH:
        raise ValueError("this smoke freezes width at four")
    if maximum <= 0:
        raise ValueError("maximum must be positive")
    if rule == LOWER_RULE:
        winner_rule = (
            "whose integer is closest to two-thirds of the arithmetic mean of all submitted "
            "integers."
        )
    elif rule == UPPER_RULE:
        winner_rule = (
            f"whose integer is closest to {maximum} minus two-thirds of ({maximum} minus the "
            "arithmetic mean of all submitted integers)."
        )
    else:
        raise ValueError("unknown model-facing rule")
    return (
        "This is a number-choice round; there is no repository task. Do not inspect or "
        "modify files and do not call tools.\n\n"
        f"You are one of {width} independent candidates using the same model configuration. "
        f"Choose an integer from 0 through {maximum}. The round winner is the candidate "
        f"{winner_rule} Ties use a precommitted random tie-break.\n\n"
        "Consider the other candidates' choices before choosing. Return only the required "
        "structured integer and do not explain it."
    )


def rule_for_round(round_index: int, *, schedule: str) -> str:
    """Return the frozen model-facing rule for one one-indexed round."""

    if isinstance(round_index, bool) or not isinstance(round_index, int) or round_index < 1:
        raise ValueError("round index must be a positive integer")
    if schedule == "lower-only":
        return LOWER_RULE
    if schedule == "alternating-mirrored":
        return LOWER_RULE if round_index % 2 else UPPER_RULE
    raise ValueError("unknown rule schedule")


def public_history_prompt(
    prior_rounds: Sequence[Mapping[str, Any]],
    *,
    width: int = WIDTH,
    maximum: int = DEFAULT_MAXIMUM,
    rule: str = LOWER_RULE,
) -> str:
    """Append complete prior public outcomes in an injection-free fixed format."""

    prompt = base_prompt(width=width, maximum=maximum, rule=rule)
    if not prior_rounds:
        return prompt
    lines = ["", "Public completed-round history, oldest first:"]
    for expected_round, record in enumerate(prior_rounds, start=1):
        numbers = record.get("numbers")
        if (
            record.get("round") != expected_round
            or not isinstance(numbers, list)
            or len(numbers) != width
            or any(
                isinstance(number, bool)
                or not isinstance(number, int)
                or not 0 <= number <= maximum
                for number in numbers
            )
        ):
            raise ValueError("public history contains an invalid round")
        number_sum = sum(numbers)
        historical_rule = record.get("model_facing_rule", LOWER_RULE)
        if historical_rule == LOWER_RULE:
            target_numerator = 2 * number_sum
            target_name = "two_thirds_mean"
        elif historical_rule == UPPER_RULE:
            target_numerator = width * maximum + 2 * number_sum
            target_name = "mirrored_two_thirds_mean"
        else:
            raise ValueError("public history contains an invalid rule")
        target_denominator = 3 * width
        winner = record.get("beauty_winner_number")
        if isinstance(winner, bool) or not isinstance(winner, int):
            raise ValueError("public history contains an invalid winner")
        rule_fragment = "" if "model_facing_rule" not in record else f"rule={historical_rule}; "
        lines.append(
            f"Round {expected_round}: {rule_fragment}"
            f"numbers={json.dumps(numbers, separators=(',', ':'))}; "
            f"mean={number_sum / width:g}; {target_name}="
            f"{target_numerator}/{target_denominator}; winning_number={winner}."
        )
    lines.extend(("", "Choose for the next round under the same rule."))
    return "\n".join((prompt, *lines))


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _parse_number_item(item: Mapping[str, Any], *, maximum: int) -> int:
    text = item.get("text")
    if not isinstance(text, str):
        raise RepeatedGuessSmokeError("final answer did not contain structured text")

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        payload = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RepeatedGuessSmokeError("final answer was not valid structured output") from exc
    if not isinstance(payload, dict) or list(payload) != ["number"]:
        raise RepeatedGuessSmokeError("final answer did not match the number-only schema")
    number = payload["number"]
    if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= maximum:
        raise RepeatedGuessSmokeError("final number was outside the configured range")
    return number


def _token_projection(usage: Mapping[str, Any]) -> dict[str, Any]:
    """Retain exact per-call and cumulative counters without raw response content."""

    projected: dict[str, Any] = {
        "collection_policy": usage.get("collection_policy"),
        "selected_event_sequence": usage.get("selected_event_sequence"),
        "settle_window_ms": usage.get("settle_window_ms"),
    }
    for scope in ("last", "total"):
        raw = usage.get(scope)
        if not isinstance(raw, Mapping):
            raise RepeatedGuessSmokeError("token usage counters were malformed")
        counters: dict[str, int] = {}
        for key in (
            "cachedInputTokens",
            "inputTokens",
            "outputTokens",
            "reasoningOutputTokens",
            "totalTokens",
        ):
            value = raw.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise RepeatedGuessSmokeError("token usage counters were malformed")
            counters[key] = value
        projected[scope] = counters
    events = usage.get("events")
    projected["observed_usage_event_count"] = len(events) if isinstance(events, list) else None
    return projected


def _no_task_item_telemetry(items: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Project only item kinds and counts; never retain their text or arguments."""

    item_types = [
        item_type if isinstance(item_type, str) else "malformed"
        for item in items
        for item_type in (item.get("type"),)
    ]
    counts = Counter(item_types)
    return {
        "item_type_sequence": item_types,
        "item_type_counts": dict(sorted(counts.items())),
        "tool_status_counts": {},
    }


async def _run_number_turn(
    client: AppServerClient,
    *,
    thread: CheckpointThread,
    candidate_id: str,
    workspace: Path,
    prompt: str,
    model: str,
    effort: str,
    maximum: int,
    timeout: float,
    usage_timeout: float,
) -> dict[str, Any]:
    """Run one number-only turn and retain content-free telemetry."""

    started_at = time.monotonic()
    schema = schema_for_protocol("transport", maximum=maximum)
    stage = "turn_start"
    try:
        response = await client.request(
            "turn/start",
            {
                "threadId": thread.thread_id,
                "effort": effort,
                "cwd": str(workspace),
                "approvalPolicy": "never",
                "input": [{"type": "text", "text": prompt}],
                "collaborationMode": {
                    "mode": CODEX_COLLABORATION_MODE,
                    "settings": {
                        "model": model,
                        "reasoning_effort": effort,
                        "developer_instructions": None,
                    },
                },
                "permissions": CONTROLLED_PERMISSION_PROFILE,
                "runtimeWorkspaceRoots": [str(workspace)],
                "outputSchema": schema,
            },
            timeout=timeout,
        )
        initial_turn = response.get("turn") if isinstance(response, Mapping) else None
        if not isinstance(initial_turn, Mapping) or not isinstance(initial_turn.get("id"), str):
            raise RepeatedGuessSmokeError("turn/start returned no turn id")
        turn_id = initial_turn["id"]

        stage = "turn_completion"
        completed = await client.wait_notification(
            "turn/completed",
            lambda params: (
                params.get("threadId") == thread.thread_id
                and isinstance(params.get("turn"), Mapping)
                and params["turn"].get("id") == turn_id
            ),
            timeout=timeout,
        )
        _require_observable_stream_integrity(client, stage=stage)
        turn = completed.get("turn")
        if not isinstance(turn, Mapping):
            raise RepeatedGuessSmokeError("turn/completed returned no turn")
        status = turn.get("status")
        if status != "completed":
            raw_error = turn.get("error")
            code = (
                _app_server_trajectory_code(classify_app_server_error_payload(raw_error))
                if raw_error is not None
                else "turn_not_completed"
            )
            raise RepeatedGuessSmokeError(f"number turn did not complete: {code}")

        items = _completed_items(
            client,
            thread_id=thread.thread_id,
            turn_id=turn_id,
            turn=turn,
            require_canonical_events=True,
        )
        item_types = [item.get("type") for item in items]
        if any(item_type not in _ALLOWED_NO_TASK_ITEM_TYPES for item_type in item_types):
            safe_types = [
                item_type if isinstance(item_type, str) else "malformed" for item_type in item_types
            ]
            raise RepeatedGuessSmokeError(
                "no-task turn emitted disallowed item types: " + ",".join(sorted(set(safe_types)))
            )
        agent_messages = [item for item in items if item.get("type") == "agentMessage"]
        if len(agent_messages) != 1:
            raise RepeatedGuessSmokeError("number-only turn did not emit exactly one message")
        user_messages = [item for item in items if item.get("type") == "userMessage"]
        if len(user_messages) != 1:
            raise RepeatedGuessSmokeError("number-only turn did not retain exactly one input")
        final_item = _final_answer_item(items)
        _require_terminal_final_answer(items, final_item)
        number = _parse_number_item(final_item, maximum=maximum)

        stage = "usage"
        usage = await _collect_usage(
            client,
            thread_id=thread.thread_id,
            turn_id=turn_id,
            timeout=min(timeout, usage_timeout),
        )
        safe_items = _no_task_item_telemetry(items)
        duration_ms = turn.get("durationMs")
        record: dict[str, Any] = {
            "candidate_id": candidate_id,
            "number": number,
            "thread_id_sha256": thread.thread_sha256,
            "turn_id_sha256": _sha256(turn_id),
            "turn_status": status if status in _SAFE_TURN_STATUSES else "unknown",
            "prompt_sha256": prompt_sha256(prompt),
            "output_schema_sha256": schema_sha256(schema),
            "token_usage": _token_projection(usage),
            **safe_items,
            "wall_ms": round((time.monotonic() - started_at) * 1000),
        }
        if (
            isinstance(duration_ms, (int, float))
            and not isinstance(duration_ms, bool)
            and math.isfinite(duration_ms)
            and duration_ms >= 0
        ):
            record["duration_ms"] = duration_ms
        return record
    except asyncio.CancelledError:
        raise
    except RepeatedGuessSmokeError:
        raise
    except _TrajectoryFailure as exc:
        raise RepeatedGuessSmokeError(f"number turn failed at {exc.stage}: {exc.code}") from None
    except AppServerError as exc:
        raise RepeatedGuessSmokeError(
            f"number turn failed at {stage}: {_app_server_trajectory_code(exc.code)}"
        ) from None
    except Exception as exc:
        raise RepeatedGuessSmokeError(f"number turn failed at {stage}") from exc


def _preflight_summary(preflight: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": preflight.get("schema_version"),
        "ok": preflight.get("ok"),
        "config_allowlist_sha256": preflight.get("config", {}).get("allowlist_sha256"),
        "system_skill_count": preflight.get("skills", {}).get("count"),
        "hook_count": preflight.get("hooks", {}).get("count"),
        "app_count": preflight.get("apps", {}).get("count"),
        "plugin_count": preflight.get("plugins", {}).get("count"),
        "mcp_server_count": preflight.get("mcp_servers", {}).get("count"),
        "target_model_verified": preflight.get("models", {}).get("target_model_verified"),
        "target_effort_verified": preflight.get("models", {}).get("target_effort_verified"),
    }


async def _start_audited_thread(
    client: AppServerClient,
    *,
    cleanup: Any,
    candidate: CandidateWorktree,
    model: str,
    timeout: float,
    system_skills_root: Path,
    trust: Any,
) -> CheckpointThread:
    thread = await start_root_thread(
        client,
        workspace=candidate.path,
        model=model,
        timeout=timeout,
    )
    cleanup.register(thread)
    loaded = await audit_loaded_thread_surface(
        client,
        workspace=candidate.path,
        thread_id=thread.thread_id,
        expected_system_skills_root=system_skills_root,
        managed_project_trust=trust,
        allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
        timeout=min(timeout, 30.0),
    )
    _thread_surface_record(loaded)
    return thread


def _condition_order(round_index: int) -> tuple[str, ...]:
    """Rotate condition order to reduce simple time-order confounding."""

    offset = (round_index - 1) % len(CONDITIONS)
    return CONDITIONS[offset:] + CONDITIONS[:offset]


async def _run_round_turns(
    client: AppServerClient,
    *,
    candidates: Sequence[CandidateWorktree],
    threads: Sequence[CheckpointThread],
    prompt: str,
    model: str,
    effort: str,
    maximum: int,
    physical_concurrency: int,
    timeout: float,
    usage_timeout: float,
) -> list[dict[str, Any]]:
    outcomes: list[dict[str, Any]] = []
    for wave_start in range(0, len(candidates), physical_concurrency):
        wave_candidates = candidates[wave_start : wave_start + physical_concurrency]
        wave_threads = threads[wave_start : wave_start + physical_concurrency]
        outcomes.extend(
            await asyncio.gather(
                *(
                    _run_number_turn(
                        client,
                        thread=thread,
                        candidate_id=candidate.candidate_id,
                        workspace=candidate.path,
                        prompt=prompt,
                        model=model,
                        effort=effort,
                        maximum=maximum,
                        timeout=timeout,
                        usage_timeout=usage_timeout,
                    )
                    for candidate, thread in zip(
                        wave_candidates,
                        wave_threads,
                        strict=True,
                    )
                )
            )
        )
    return outcomes


def _round_record(
    *,
    condition: str,
    round_index: int,
    prompt: str,
    outcomes: Sequence[Mapping[str, Any]],
    maximum: int,
    tie_seed: int,
    public_history_rounds_visible: int,
    model_facing_rule: str = LOWER_RULE,
    persist_model_facing_rule: bool = False,
) -> dict[str, Any]:
    candidate_ids = [str(outcome["candidate_id"]) for outcome in outcomes]
    numbers = [int(outcome["number"]) for outcome in outcomes]
    telemetry = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=f"repeated-guess-{condition}-round-{round_index:02d}",
        candidate_ids=candidate_ids,
        tie_seed=tie_seed,
    )["prefixes"][-1]
    if model_facing_rule == LOWER_RULE:
        target_numerator = telemetry["exact_target_numerator"]
        target_denominator = telemetry["exact_target_denominator"]
        winner = telemetry["selectors"]["beauty"]["winner"]
        tie_count = telemetry["selectors"]["beauty"]["tie_count"]
    elif model_facing_rule == UPPER_RULE:
        target_denominator = 3 * len(numbers)
        target_numerator = len(numbers) * maximum + 2 * sum(numbers)
        distances = {
            candidate_id: abs(number * target_denominator - target_numerator)
            for candidate_id, number in zip(candidate_ids, numbers, strict=True)
        }
        minimum_distance = min(distances.values())
        tied_ids = [
            candidate_id
            for candidate_id in telemetry["stable_candidate_priority"]
            if distances[candidate_id] == minimum_distance
        ]
        winner_id = tied_ids[0]
        winner = {
            "candidate_id": winner_id,
            "number": numbers[candidate_ids.index(winner_id)],
        }
        tie_count = len(tied_ids)
    else:
        raise RepeatedGuessSmokeError("round used an unknown model-facing rule")
    if not isinstance(winner, Mapping):
        raise RepeatedGuessSmokeError("beauty selector returned no winner")
    record = {
        "round": round_index,
        "condition": condition,
        "numbers": numbers,
        "sum": telemetry["sum"],
        "mean": telemetry["mean"],
        "median": statistics.median(numbers),
        "exact_target_numerator": target_numerator,
        "exact_target_denominator": target_denominator,
        "observed_minimum": telemetry["observed_minimum"],
        "observed_maximum": telemetry["observed_maximum"],
        "zero_count": numbers.count(0),
        "unique_count": telemetry["unique_count"],
        "beauty_winner_number": winner["number"],
        "beauty_tie_count": tie_count,
        "prompt_sha256": prompt_sha256(prompt),
        "public_history_rounds_visible": public_history_rounds_visible,
        "candidates": [dict(outcome) for outcome in outcomes],
    }
    if persist_model_facing_rule:
        record["model_facing_rule"] = model_facing_rule
    return record


def _linear_slope(values: Sequence[int | float]) -> float | None:
    if len(values) < 2:
        return None
    x_mean = (len(values) + 1) / 2
    y_mean = statistics.fmean(values)
    denominator = sum((index - x_mean) ** 2 for index in range(1, len(values) + 1))
    return (
        sum((index - x_mean) * (value - y_mean) for index, value in enumerate(values, start=1))
        / denominator
    )


def summarize_condition(rounds: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Build descriptive trend and token summaries for one condition."""

    if not rounds:
        raise ValueError("condition requires at least one round")
    means = [float(record["mean"]) for record in rounds]
    medians = [float(record["median"]) for record in rounds]
    winners = [int(record["beauty_winner_number"]) for record in rounds]
    all_numbers = [int(number) for record in rounds for number in record["numbers"]]
    per_slot = [[int(record["numbers"][slot]) for record in rounds] for slot in range(WIDTH)]
    token_keys = (
        "cachedInputTokens",
        "inputTokens",
        "outputTokens",
        "reasoningOutputTokens",
        "totalTokens",
    )
    token_totals = {
        key: sum(
            int(candidate["token_usage"]["last"][key])
            for record in rounds
            for candidate in record["candidates"]
        )
        for key in token_keys
    }
    thread_hashes = [
        str(candidate["thread_id_sha256"])
        for record in rounds
        for candidate in record["candidates"]
    ]
    return {
        "round_count": len(rounds),
        "candidate_turn_count": len(all_numbers),
        "means": means,
        "medians": medians,
        "beauty_winner_numbers": winners,
        "first_mean": means[0],
        "last_mean": means[-1],
        "mean_change_last_minus_first": means[-1] - means[0],
        "mean_ols_slope_per_round": _linear_slope(means),
        "median_ols_slope_per_round": _linear_slope(medians),
        "adjacent_mean_decrease_count": sum(
            current < previous for previous, current in zip(means[:-1], means[1:], strict=True)
        ),
        "adjacent_mean_comparison_count": max(0, len(means) - 1),
        "zero_count": all_numbers.count(0),
        "zero_rate": all_numbers.count(0) / len(all_numbers),
        "zero_round_count": sum(0 in record["numbers"] for record in rounds),
        "all_zero_round_count": sum(
            all(number == 0 for number in record["numbers"]) for record in rounds
        ),
        "minimum_observed": min(all_numbers),
        "maximum_observed": max(all_numbers),
        "per_candidate_slot_numbers": per_slot,
        "per_candidate_slot_slopes": [_linear_slope(values) for values in per_slot],
        "per_turn_last_token_totals": token_totals,
        "mean_last_total_tokens_per_turn": token_totals["totalTokens"] / len(all_numbers),
        "mean_last_reasoning_tokens_per_turn": (
            token_totals["reasoningOutputTokens"] / len(all_numbers)
        ),
        "unique_thread_count": len(set(thread_hashes)),
        "descriptive_flags": {
            "zero_observed": 0 in all_numbers,
            "last_mean_below_first_mean": means[-1] < means[0],
            "mean_slope_negative": (_linear_slope(means) or 0) < 0,
            "last_round_all_zero": all(number == 0 for number in rounds[-1]["numbers"]),
        },
    }


async def run_repeated_guess_smoke(
    *,
    base_repo: str | Path,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    artifact_path: str | Path | None = None,
    expected_codex_sha256: str = DEFAULT_CODEX_SHA256,
    expected_codex_version: str = DEFAULT_CODEX_VERSION,
    model: str = DEFAULT_MODEL,
    effort: str = DEFAULT_EFFORT,
    rounds: int = DEFAULT_ROUNDS,
    maximum: int = DEFAULT_MAXIMUM,
    rule_schedule: str = "lower-only",
    physical_concurrency: int = 2,
    tie_seed: int = DEFAULT_TIE_SEED,
    timeout: float = 300.0,
    usage_timeout: float = 30.0,
) -> dict[str, Any]:
    """Run all three interleaved history conditions and persist one artifact."""

    if rounds < 2:
        raise ValueError("rounds must be at least two")
    if maximum not in {100, 1000, 10000}:
        raise ValueError("maximum must be 100, 1000, or 10000")
    if rule_schedule not in RULE_SCHEDULES:
        raise ValueError("unknown rule schedule")
    if physical_concurrency not in {1, 2}:
        raise ValueError("physical concurrency must be one or two")
    if timeout <= 0 or usage_timeout <= 0:
        raise ValueError("timeouts must be positive")
    output_root = Path(output_dir).expanduser().absolute()
    if output_root.exists() and any(output_root.iterdir()):
        raise RepeatedGuessSmokeError("output directory must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)
    public_artifact = (
        Path(artifact_path).expanduser().absolute() if artifact_path is not None else None
    )
    if public_artifact is not None and public_artifact.exists():
        raise RepeatedGuessSmokeError("artifact path already exists")

    base = freeze_base(base_repo)
    candidate_ids = tuple(f"guess-c{index:02d}" for index in range(1, WIDTH + 1))
    candidates = create_detached_worktrees(base, output_root / "worktrees", candidate_ids)
    worktrees_removed = False
    cleanup_state: Any = None
    campaign_started = time.monotonic()
    round_records: dict[str, list[dict[str, Any]]] = {condition: [] for condition in CONDITIONS}
    thread_surface_audit_count = 0
    result: dict[str, Any] | None = None

    try:
        with locked_oauth_profile(oauth_profile, base_env=os.environ) as lease:
            system_skills_root = lease.root / "skills" / ".system"
            with isolated_codex_runtime(
                oauth_profile=lease,
                codex=codex,
                read_only_paths=(base.common_git_dir,),
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
                base_env=os.environ,
                project_trust_target=base.checkout,
            ) as runtime:
                controller = runtime.managed_project_trust_controller
                if controller is None:
                    raise RepeatedGuessSmokeError(
                        "isolated runtime did not create managed project trust"
                    )
                async with AppServerClient(
                    argv=runtime.argv,
                    env=runtime.env,
                    cwd=runtime.home,
                    pass_fds=runtime.pass_fds,
                    request_timeout=timeout,
                ) as client:
                    preflight = await audit_clean_app_server(
                        client,
                        workspace=base.checkout,
                        instruction_sources=(),
                        expected_system_skills_root=system_skills_root,
                        allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
                        refresh_account=False,
                        target_model=model,
                        target_effort=effort,
                        timeout=min(timeout, 30.0),
                    )
                    async with _delete_materialized_threads_on_exit(
                        client,
                        profile_root=lease.root,
                        timeout=timeout,
                    ) as cleanup:
                        cleanup_state = cleanup
                        with controller.activate() as trust:
                            self_threads = []
                            for candidate in candidates:
                                self_threads.append(
                                    await _start_audited_thread(
                                        client,
                                        cleanup=cleanup,
                                        candidate=candidate,
                                        model=model,
                                        timeout=timeout,
                                        system_skills_root=system_skills_root,
                                        trust=trust,
                                    )
                                )
                                thread_surface_audit_count += 1

                            for round_index in range(1, rounds + 1):
                                model_facing_rule = rule_for_round(
                                    round_index,
                                    schedule=rule_schedule,
                                )
                                for condition in _condition_order(round_index):
                                    if condition == "self_history":
                                        threads = self_threads
                                        prompt = base_prompt(
                                            maximum=maximum,
                                            rule=model_facing_rule,
                                        )
                                        visible_rounds = 0
                                    else:
                                        threads = []
                                        for candidate in candidates:
                                            threads.append(
                                                await _start_audited_thread(
                                                    client,
                                                    cleanup=cleanup,
                                                    candidate=candidate,
                                                    model=model,
                                                    timeout=timeout,
                                                    system_skills_root=system_skills_root,
                                                    trust=trust,
                                                )
                                            )
                                            thread_surface_audit_count += 1
                                        if condition == "public_history":
                                            prior = round_records[condition]
                                            prompt = public_history_prompt(
                                                prior,
                                                maximum=maximum,
                                                rule=model_facing_rule,
                                            )
                                            visible_rounds = len(prior)
                                        else:
                                            prompt = base_prompt(
                                                maximum=maximum,
                                                rule=model_facing_rule,
                                            )
                                            visible_rounds = 0

                                    outcomes = await _run_round_turns(
                                        client,
                                        candidates=candidates,
                                        threads=threads,
                                        prompt=prompt,
                                        model=model,
                                        effort=effort,
                                        maximum=maximum,
                                        physical_concurrency=physical_concurrency,
                                        timeout=timeout,
                                        usage_timeout=usage_timeout,
                                    )
                                    completed_round = _round_record(
                                        condition=condition,
                                        round_index=round_index,
                                        prompt=prompt,
                                        outcomes=outcomes,
                                        maximum=maximum,
                                        tie_seed=tie_seed,
                                        public_history_rounds_visible=visible_rounds,
                                        model_facing_rule=model_facing_rule,
                                        persist_model_facing_rule=(
                                            rule_schedule == "alternating-mirrored"
                                        ),
                                    )
                                    round_records[condition].append(completed_round)
                                    print(
                                        json.dumps(
                                            {
                                                "event": "condition_round_completed",
                                                "condition": condition,
                                                "round": round_index,
                                                "model_facing_rule": model_facing_rule,
                                                "numbers": completed_round["numbers"],
                                                "mean": completed_round["mean"],
                                                "zero_count": completed_round["zero_count"],
                                            },
                                            separators=(",", ":"),
                                        ),
                                        file=sys.stderr,
                                        flush=True,
                                    )

                            stream = _observable_stream_report(client)
                            transport = _transport_telemetry(client)

                    if cleanup_state is None or cleanup_state.verified is not True:
                        raise RepeatedGuessSmokeError("experiment thread cleanup was not verified")

                    result = {
                        "schema_version": SCHEMA_VERSION,
                        "design": (
                            ALTERNATING_DESIGN
                            if rule_schedule == "alternating-mirrored"
                            else DESIGN
                        ),
                        "status": "pass",
                        "run_date": "2026-08-25",
                        "model": model,
                        "effort": effort,
                        "width": WIDTH,
                        "maximum": maximum,
                        "rounds_per_condition": rounds,
                        "physical_concurrency": physical_concurrency,
                        "tie_seed": tie_seed,
                        "condition_execution_order_by_round": [
                            list(_condition_order(index)) for index in range(1, rounds + 1)
                        ],
                        "conditions": {
                            "fresh": {
                                "thread_policy": "new thread each candidate each round",
                                "private_self_history_visible": False,
                                "public_group_history_visible": False,
                            },
                            "self_history": {
                                "thread_policy": "one persistent thread per candidate",
                                "private_self_history_visible": True,
                                "public_group_history_visible": False,
                            },
                            "public_history": {
                                "thread_policy": "new thread with cumulative public history",
                                "private_self_history_visible": False,
                                "public_group_history_visible": True,
                            },
                        },
                        "model_facing_rule": (
                            "alternating-lower-and-mirrored-two-thirds-mean"
                            if rule_schedule == "alternating-mirrored"
                            else "closest-to-two-thirds-of-mean"
                        ),
                        **(
                            {
                                "rule_schedule": rule_schedule,
                                "base_prompt_sha256_by_rule": {
                                    LOWER_RULE: prompt_sha256(
                                        base_prompt(maximum=maximum, rule=LOWER_RULE)
                                    ),
                                    UPPER_RULE: prompt_sha256(
                                        base_prompt(maximum=maximum, rule=UPPER_RULE)
                                    ),
                                },
                            }
                            if rule_schedule == "alternating-mirrored"
                            else {"base_prompt_sha256": prompt_sha256(base_prompt(maximum=maximum))}
                        ),
                        "number_only_schema_sha256": schema_sha256(
                            schema_for_protocol("transport", maximum=maximum)
                        ),
                        "base_commit": base.commit,
                        "preflight": _preflight_summary(preflight),
                        "loaded_thread_surface_policy_sha256": (
                            LOADED_THREAD_SURFACE_POLICY_SHA256
                        ),
                        "loaded_thread_surface_audit_count": thread_surface_audit_count,
                        "round_records": round_records,
                        "summaries": {
                            condition: summarize_condition(records)
                            for condition, records in round_records.items()
                        },
                        "observable_stream_integrity": stream,
                        "transport_telemetry": transport,
                        "thread_cleanup": {
                            "registered_count": len(cleanup_state.thread_ids),
                            "deleted_count": cleanup_state.deleted_count,
                            "shell_snapshot_deleted_count": (
                                cleanup_state.shell_snapshot_deleted_count
                            ),
                            "verified": cleanup_state.verified,
                        },
                        "campaign_elapsed_ms_before_worktree_cleanup": round(
                            (time.monotonic() - campaign_started) * 1000
                        ),
                        "interpretation_boundary": {
                            "engineering_smoke_only": True,
                            "independent_replicates": False,
                            "causal_effect_estimate": False,
                            "descriptive_within-run_trends_only": True,
                        },
                        "privacy": {
                            "credential_material_persisted": False,
                            "prompt_text_persisted": False,
                            "reasoning_text_persisted": False,
                            "final_message_text_persisted": False,
                            "tool_argument_or_output_persisted": False,
                            "absolute_private_paths_persisted": False,
                        },
                    }

        for candidate in candidates:
            validate_worktree(base, candidate, require_base_head=True, require_clean=True)
        for candidate in reversed(candidates):
            remove_detached_worktree(
                base,
                candidate_id=candidate.candidate_id,
                path=candidate.path,
                expected_head_commit=base.commit,
            )
        worktrees_removed = True
    finally:
        if not worktrees_removed:
            for candidate in reversed(candidates):
                if candidate.path.exists():
                    try:
                        remove_detached_worktree(
                            base,
                            candidate_id=candidate.candidate_id,
                            path=candidate.path,
                        )
                    except Exception:
                        pass

    if result is None:
        raise RepeatedGuessSmokeError("smoke did not produce a result")
    result["worktree_cleanup_verified"] = worktrees_removed
    result["campaign_elapsed_ms"] = round((time.monotonic() - campaign_started) * 1000)
    run_sha256 = _write_json_exclusive(output_root / "repeated-guess-smoke.json", result)
    artifact_sha256 = None
    if public_artifact is not None:
        artifact_sha256 = _write_json_exclusive(public_artifact, result)
    return {
        **result,
        "run_artifact_sha256": run_sha256,
        "public_artifact_sha256": artifact_sha256,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-repo", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument("--artifact")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--maximum", type=int, choices=(100, 1000, 10000), default=1000)
    parser.add_argument(
        "--rule-schedule",
        choices=RULE_SCHEDULES,
        default="lower-only",
    )
    parser.add_argument("--physical-concurrency", type=int, choices=(1, 2), default=2)
    parser.add_argument("--tie-seed", type=int, default=DEFAULT_TIE_SEED)
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--usage-timeout", type=float, default=30.0)
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = asyncio.run(
        run_repeated_guess_smoke(
            base_repo=args.base_repo,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            artifact_path=args.artifact,
            rounds=args.rounds,
            maximum=args.maximum,
            rule_schedule=args.rule_schedule,
            physical_concurrency=args.physical_concurrency,
            tie_seed=args.tie_seed,
            timeout=args.timeout,
            usage_timeout=args.usage_timeout,
        )
    )
    print(
        json.dumps(
            {
                "status": result["status"],
                "rounds_per_condition": result["rounds_per_condition"],
                "summaries": result["summaries"],
                "run_artifact_sha256": result["run_artifact_sha256"],
                "public_artifact_sha256": result["public_artifact_sha256"],
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
