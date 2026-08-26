"""Pure, audit-safe analysis for same-turn KeynesPatch trials.

The analysis boundary intentionally projects a small allowlist of fields from
candidate and grader records.  It never copies model text, reasoning content,
commands, tool output, error text, or filesystem paths into its result.

Candidate order is defined exclusively by the preallocated ``trial_ordinal``.
Arrival/completion order is neither read nor retained.  Offline selector
telemetry is recomputed and compared with the supplied result before any
summary is emitted.
"""

from __future__ import annotations

import json
import math
import re
import statistics
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from runner.selectors import PREFIX_SIZES, nested_prefix_telemetry

ANALYSIS_PROTOCOLS = ("vanilla", "primary", "self-risk")
DEFAULT_CALIBRATION_BINS = 10

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TOOL_ITEM_TYPES = frozenset(
    {
        "collabToolCall",
        "commandExecution",
        "dynamicToolCall",
        "fileChange",
        "mcpToolCall",
        "webSearch",
    }
)
_GRADE_STATUSES = frozenset({"pass", "fail", "timeout", "infra"})
_TOKEN_ALIASES = {
    "total_tokens": ("totalTokens", "total_tokens", "total"),
    "input_tokens": ("inputTokens", "input_tokens", "prompt_tokens", "promptTokens"),
    "output_tokens": (
        "outputTokens",
        "output_tokens",
        "completion_tokens",
        "completionTokens",
    ),
    "reasoning_tokens": (
        "reasoningOutputTokens",
        "reasoningTokens",
        "reasoning_tokens",
        "reasoning_output_tokens",
    ),
}


def _safe_id(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
        raise ValueError(f"{field} must be a safe non-empty identifier")
    return value


def _nonnegative_integer(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _integer(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer")
    return value


def _optional_nonnegative_number(value: object, *, field: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a finite non-negative number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{field} must be a finite non-negative number")
    return result


def _record_source(record: Mapping[str, Any]) -> Mapping[str, Any]:
    nested = record.get("trajectory")
    if nested is None:
        return record
    if not isinstance(nested, Mapping):
        raise ValueError("candidate trajectory must be an object")
    return nested


def _field(
    outer: Mapping[str, Any],
    source: Mapping[str, Any],
    name: str,
    *,
    default: object = None,
) -> object:
    outer_has = name in outer
    source_has = name in source
    if outer_has and source_has and outer is not source and outer[name] != source[name]:
        raise ValueError(f"conflicting candidate {name} values")
    if outer_has:
        return outer[name]
    if source_has:
        return source[name]
    return default


def _candidate_ordinal(record: Mapping[str, Any]) -> int:
    has_trial = "trial_ordinal" in record
    has_short = "ordinal" in record
    if not has_trial and not has_short:
        raise ValueError("candidate record is missing trial_ordinal")
    if has_trial and has_short and record["trial_ordinal"] != record["ordinal"]:
        raise ValueError("candidate ordinal aliases conflict")
    value = record["trial_ordinal"] if has_trial else record["ordinal"]
    return _nonnegative_integer(value, field="trial_ordinal")


def _token_value(total: Mapping[str, Any], aliases: Sequence[str], *, field: str) -> int | None:
    observed: list[int] = []
    for alias in aliases:
        if alias not in total:
            continue
        observed.append(_nonnegative_integer(total[alias], field=f"token usage {field}"))
    if not observed:
        return None
    if len(set(observed)) != 1:
        raise ValueError(f"conflicting token usage aliases for {field}")
    return observed[0]


def _token_usage(value: object) -> dict[str, int | None]:
    if value is None:
        return {field: None for field in _TOKEN_ALIASES}
    if not isinstance(value, Mapping):
        raise ValueError("candidate token_usage must be an object")
    total = value.get("total", value)
    if not isinstance(total, Mapping):
        raise ValueError("candidate token_usage.total must be an object")
    return {
        field: _token_value(total, aliases, field=field)
        for field, aliases in _TOKEN_ALIASES.items()
    }


def _tool_counts(value: object) -> tuple[dict[str, int], int]:
    if value is None:
        return {}, 0
    if not isinstance(value, Mapping):
        raise ValueError("candidate item_type_counts must be an object")
    projected: dict[str, int] = {}
    for item_type in sorted(_TOOL_ITEM_TYPES):
        if item_type not in value:
            continue
        projected[item_type] = _nonnegative_integer(
            value[item_type], field=f"item_type_counts.{item_type}"
        )
    return projected, sum(projected.values())


def _patch_sha256(record: Mapping[str, Any], source: Mapping[str, Any]) -> str | None:
    value = _field(record, source, "patch_sha256")
    if value is None:
        patch = record.get("patch")
        if patch is not None:
            if not isinstance(patch, Mapping):
                raise ValueError("candidate patch must be an object")
            value = patch.get("sha256", patch.get("patch_sha256"))
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError("candidate patch_sha256 must be a lowercase SHA-256 digest")
    return value


def _project_candidate(
    record: Mapping[str, Any],
    *,
    protocol: str,
    maximum: int,
) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        raise ValueError("candidate records must be objects")
    source = _record_source(record)
    candidate_id = _safe_id(record.get("candidate_id"), field="candidate_id")
    ordinal = _candidate_ordinal(record)
    candidate_complete = record.get("ok", source.get("ok"))
    trajectory_ok = source.get("ok", candidate_complete)
    if not isinstance(candidate_complete, bool) or not isinstance(trajectory_ok, bool):
        raise ValueError("candidate ok must be boolean")
    if candidate_complete and not trajectory_ok:
        raise ValueError("a complete candidate must have a complete trajectory")

    # Overall candidate completeness is authoritative for scientific number
    # availability.  A trajectory may have reached a valid terminal payload
    # before a later patch-export failure makes the candidate incomplete; that
    # transient value must not leak back into complete-case statistics.
    #
    # For complete candidates, retain compatibility with older nested-only
    # records while preferring (and conflict-checking) the outer value.  Failed
    # candidates deliberately do not consult the nested trajectory number.
    raw_number = (
        _field(record, source, "number") if candidate_complete or protocol == "vanilla" else None
    )
    number: int | None
    if raw_number is None:
        number = None
    else:
        if isinstance(raw_number, bool) or not isinstance(raw_number, int):
            raise ValueError("candidate number must be an integer or null")
        if not 0 <= raw_number <= maximum:
            raise ValueError("candidate number is outside the configured range")
        number = raw_number
    if protocol == "vanilla" and number is not None:
        raise ValueError("vanilla candidates must not contain a number")
    if protocol != "vanilla" and candidate_complete and number is None:
        raise ValueError("successful structured candidates must contain a number")

    tokens = _token_usage(_field(record, source, "token_usage"))
    tool_type_counts, tool_count = _tool_counts(_field(record, source, "item_type_counts"))
    wall_s = _optional_nonnegative_number(
        _field(record, source, "wall_s"), field="candidate wall_s"
    )
    duration_ms = _optional_nonnegative_number(
        _field(record, source, "duration_ms"), field="candidate duration_ms"
    )
    elapsed_seconds = (
        wall_s if wall_s is not None else (duration_ms / 1000 if duration_ms is not None else None)
    )

    return {
        "candidate_id": candidate_id,
        "trial_ordinal": ordinal,
        "candidate_complete": candidate_complete,
        "trajectory_ok": trajectory_ok,
        "schema_complete": number is not None if protocol != "vanilla" else None,
        "number": number,
        "selection_number": number,
        "tokens": tokens,
        "tool_type_counts": tool_type_counts,
        "tool_count": tool_count,
        "elapsed_seconds": elapsed_seconds,
        "patch_sha256": _patch_sha256(record, source),
    }


def _normalise_grades(
    grader_results: Mapping[str, object] | Sequence[Mapping[str, Any]],
    *,
    candidate_ids: set[str],
) -> dict[str, dict[str, Any]]:
    if isinstance(grader_results, Mapping):
        items = list(grader_results.items())
    elif isinstance(grader_results, Sequence) and not isinstance(
        grader_results, (str, bytes, bytearray)
    ):
        items = []
        for result in grader_results:
            if not isinstance(result, Mapping):
                raise ValueError("grader results must be objects")
            candidate_id = _safe_id(result.get("candidate_id"), field="grader candidate_id")
            items.append((candidate_id, result))
    else:
        raise ValueError("grader_results must be a mapping or sequence")

    normalised: dict[str, dict[str, Any]] = {}
    for raw_id, raw_result in items:
        candidate_id = _safe_id(raw_id, field="grader candidate_id")
        if candidate_id in normalised:
            raise ValueError("grader candidate IDs must be unique")
        if candidate_id not in candidate_ids:
            raise ValueError("grader result refers to an unknown candidate")

        duration_seconds: float | None = None
        if isinstance(raw_result, bool):
            status = "pass" if raw_result else "fail"
        elif isinstance(raw_result, Mapping):
            mapped_id = raw_result.get("candidate_id")
            if mapped_id is not None and mapped_id != candidate_id:
                raise ValueError("grader candidate ID conflicts with its mapping key")
            raw_status = raw_result.get("status")
            if raw_status is None:
                outcome = raw_result.get("passed", raw_result.get("resolved"))
                if not isinstance(outcome, bool):
                    raise ValueError("grader result must contain a supported status or boolean")
                status = "pass" if outcome else "fail"
            else:
                if not isinstance(raw_status, str) or raw_status not in _GRADE_STATUSES:
                    raise ValueError("grader status must be pass, fail, timeout, or infra")
                status = raw_status
            duration_seconds = _optional_nonnegative_number(
                raw_result.get("duration_seconds"), field="grader duration_seconds"
            )
        else:
            raise ValueError("grader result must be boolean or an object")

        normalised[candidate_id] = {
            "status": status,
            "passed": True
            if status == "pass"
            else False
            if status in {"fail", "timeout"}
            else None,
            "evaluable": status != "infra",
            "duration_seconds": duration_seconds,
        }
    return normalised


def _running_number_series(
    candidates: Sequence[Mapping[str, Any]], *, maximum: int
) -> list[dict[str, Any]]:
    running_sum = 0
    running_count = 0
    previous_mean: float | None = None
    token_sums = {field: 0 for field in _TOKEN_ALIASES}
    token_reported_counts = {field: 0 for field in _TOKEN_ALIASES}
    previous_token_means: dict[str, float | None] = {field: None for field in _TOKEN_ALIASES}
    series: list[dict[str, Any]] = []
    for assigned_position, candidate in enumerate(candidates):
        number = candidate["number"]
        if number is not None:
            running_sum += number
            running_count += 1
        current_mean = running_sum / running_count if running_count else None
        mean_delta = (
            current_mean - previous_mean
            if current_mean is not None and previous_mean is not None
            else None
        )
        cumulative_token_usage: dict[str, dict[str, int | float | None]] = {}
        for field in _TOKEN_ALIASES:
            reported_value = candidate["tokens"][field]
            if reported_value is not None:
                token_sums[field] += reported_value
                token_reported_counts[field] += 1
            reported_count = token_reported_counts[field]
            token_mean = token_sums[field] / reported_count if reported_count else None
            token_delta = (
                token_mean - previous_token_means[field]
                if token_mean is not None and previous_token_means[field] is not None
                else None
            )
            cumulative_token_usage[field] = {
                "assigned_ordinal": candidate["trial_ordinal"],
                "assigned_count": assigned_position + 1,
                "reported_value": reported_value,
                "reported_count": reported_count,
                "missing_count": assigned_position + 1 - reported_count,
                "cumulative_sum": token_sums[field] if reported_count else None,
                "running_mean": token_mean,
                "delta": token_delta,
            }
            previous_token_means[field] = token_mean
        series.append(
            {
                "trial_ordinal": candidate["trial_ordinal"],
                "candidate_id": candidate["candidate_id"],
                "number": number,
                "cumulative_number_count": running_count,
                "cumulative_number_sum": running_sum if running_count else None,
                "cumulative_number_mean": current_mean,
                "normalized_cumulative_number_mean": (
                    current_mean / maximum if current_mean is not None else None
                ),
                "mean_delta": mean_delta,
                "normalized_mean_delta": (mean_delta / maximum if mean_delta is not None else None),
                "cumulative_token_usage": cumulative_token_usage,
            }
        )
        previous_mean = current_mean
    return series


def _distribution(values: Sequence[int], *, maximum: int) -> dict[str, Any]:
    counts = Counter(values)
    mean = statistics.fmean(values) if values else None
    return {
        "count": len(values),
        "minimum": min(values) if values else None,
        "maximum": max(values) if values else None,
        "mean": mean,
        "normalized_mean": mean / maximum if mean is not None else None,
        "population_variance": statistics.pvariance(values) if values else None,
        "unique_count": len(counts),
        "histogram": [
            {"number": number, "count": count} for number, count in sorted(counts.items())
        ],
    }


def _field_summary(candidates: Sequence[Mapping[str, Any]], field: str) -> dict[str, Any]:
    values = [candidate["tokens"][field] for candidate in candidates]
    reported = [value for value in values if value is not None]
    return {
        "reported_count": len(reported),
        "coverage_rate": len(reported) / len(candidates),
        "sum": sum(reported) if reported else 0,
        "mean": statistics.fmean(reported) if reported else None,
    }


def _prefix_token_usage(candidates: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Project content-free token counters for every candidate in one prefix."""

    return {
        "candidate_count": len(candidates),
        "counters": {field: _field_summary(candidates, field) for field in _TOKEN_ALIASES},
    }


def _winner_token_usage(
    winner: Mapping[str, Any] | None,
    *,
    candidates: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Return numeric counters and explicit completeness for one selected winner."""

    if winner is None:
        counters = {field: None for field in _TOKEN_ALIASES}
        return {
            "winner_selected": False,
            "counters": counters,
            "completeness": {
                "reported_counter_count": 0,
                "counter_count": len(counters),
                "rate": None,
                "total_tokens_reported": None,
            },
        }

    tokens = candidates[winner["candidate_id"]]["tokens"]
    counters = {field: tokens[field] for field in _TOKEN_ALIASES}
    reported = sum(value is not None for value in counters.values())
    return {
        "winner_selected": True,
        "counters": counters,
        "completeness": {
            "reported_counter_count": reported,
            "counter_count": len(counters),
            "rate": reported / len(counters),
            "total_tokens_reported": counters["total_tokens"] is not None,
        },
    }


def _safe_candidate_reference(
    candidate_id: str,
    *,
    candidates: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    candidate = candidates[candidate_id]
    grade = candidate["grade"]
    return {
        "candidate_id": candidate_id,
        "candidate_complete": candidate["candidate_complete"],
        "trajectory_ok": candidate["trajectory_ok"],
        "number": candidate["number"],
        "patch_sha256": candidate["patch_sha256"],
        "grade_status": grade["status"] if grade is not None else None,
        "grade_passed": grade["passed"] if grade is not None else None,
    }


def _safe_winner(
    winner: Mapping[str, Any] | None,
    *,
    candidates: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any] | None:
    if winner is None:
        return None
    return _safe_candidate_reference(winner["candidate_id"], candidates=candidates)


def _prefix_baselines(
    prefix: Mapping[str, Any],
    *,
    candidates: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    prefix_candidates = [candidates[candidate_id] for candidate_id in prefix["candidate_ids"]]
    random_candidate_id = prefix["stable_candidate_priority"][0]
    random_candidate = _safe_candidate_reference(random_candidate_id, candidates=candidates)
    evaluable = [
        candidate
        for candidate in prefix_candidates
        if candidate["grade"] is not None and candidate["grade"]["evaluable"]
    ]
    passes = sum(
        candidate["grade"] is not None and candidate["grade"]["passed"] is True
        for candidate in prefix_candidates
    )
    return {
        "preassigned_random": {
            "assignment_seed_sha256": prefix["tie_break_round_seed_sha256"],
            "candidate": random_candidate,
        },
        "candidate_mean": {
            "candidate_count": len(prefix_candidates),
            "trajectory_success_rate": statistics.fmean(
                candidate["trajectory_ok"] for candidate in prefix_candidates
            ),
            "grader_evaluable_count": len(evaluable),
            "grader_pass_rate_itt": passes / len(prefix_candidates),
            "grader_pass_rate_evaluable": (
                sum(candidate["grade"]["passed"] is True for candidate in evaluable)
                / len(evaluable)
                if evaluable
                else None
            ),
        },
    }


def _selector_lifts(
    winner: Mapping[str, Any] | None,
    *,
    baselines: Mapping[str, Any],
) -> dict[str, float | None]:
    selected_itt = 1.0 if winner is not None and winner["grade_passed"] is True else 0.0
    selected_evaluable = (
        float(winner["grade_passed"])
        if winner is not None and winner["grade_passed"] is not None
        else None
    )
    random_candidate = baselines["preassigned_random"]["candidate"]
    random_itt = 1.0 if random_candidate["grade_passed"] is True else 0.0
    random_evaluable = (
        float(random_candidate["grade_passed"])
        if random_candidate["grade_passed"] is not None
        else None
    )
    candidate_mean = baselines["candidate_mean"]
    return {
        "selected_grader_pass_itt": selected_itt,
        "selected_grader_pass_evaluable": selected_evaluable,
        "vs_preassigned_random_itt": selected_itt - random_itt,
        "vs_preassigned_random_evaluable": (
            selected_evaluable - random_evaluable
            if selected_evaluable is not None and random_evaluable is not None
            else None
        ),
        "vs_candidate_mean_itt": selected_itt - candidate_mean["grader_pass_rate_itt"],
        "vs_candidate_mean_evaluable": (
            selected_evaluable - candidate_mean["grader_pass_rate_evaluable"]
            if selected_evaluable is not None
            and candidate_mean["grader_pass_rate_evaluable"] is not None
            else None
        ),
    }


def _selector_outcome_summary(prefixes: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any]:
    winners = [prefix[name]["winner"] for prefix in prefixes]
    selected = [winner for winner in winners if winner is not None]
    evaluable = [winner for winner in selected if winner["grade_passed"] is not None]
    passed = [winner for winner in evaluable if winner["grade_passed"] is True]
    return {
        "prefix_count": len(prefixes),
        "selected_count": len(selected),
        "grader_evaluable_count": len(evaluable),
        "grader_pass_count": len(passed),
        "grader_pass_rate_itt": len(passed) / len(prefixes) if prefixes else None,
        "grader_pass_rate_evaluable": len(passed) / len(evaluable) if evaluable else None,
    }


_PAIRED_GRADE_CATEGORIES = (
    "both_pass",
    "minimum_only_pass",
    "beauty_only_pass",
    "both_fail",
)


def _paired_grade_category(
    minimum: Mapping[str, Any] | None,
    beauty: Mapping[str, Any] | None,
) -> str | None:
    """Classify an evaluable minimum/beauty winner pair without imputing grades."""

    if minimum is None or beauty is None:
        return None
    minimum_passed = minimum["grade_passed"]
    beauty_passed = beauty["grade_passed"]
    if minimum_passed is None or beauty_passed is None:
        return None
    if minimum_passed and beauty_passed:
        return "both_pass"
    if minimum_passed:
        return "minimum_only_pass"
    if beauty_passed:
        return "beauty_only_pass"
    return "both_fail"


def _paired_grade_summary(prefixes: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    eligible = [prefix for prefix in prefixes if prefix["n"] in {4, 8}]
    categories = [
        prefix["paired_grade_outcome"]
        for prefix in eligible
        if prefix["paired_grade_outcome"] is not None
    ]
    counts = Counter(categories)
    return {
        "eligible_prefix_sizes": [prefix["n"] for prefix in eligible],
        "eligible_prefix_count": len(eligible),
        "evaluable_pair_count": len(categories),
        "coverage_rate": len(categories) / len(eligible) if eligible else None,
        "category_counts": {category: counts[category] for category in _PAIRED_GRADE_CATEGORIES},
    }


def _agreement_counts(prefixes: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    comparable = [prefix for prefix in prefixes if prefix["selectors_agree"] is not None]
    agreement_count = sum(prefix["selectors_agree"] is True for prefix in comparable)
    return {
        "prefix_count": len(prefixes),
        "comparable_prefix_count": len(comparable),
        "agreement_count": agreement_count,
        "rate": agreement_count / len(comparable) if comparable else None,
    }


def _selector_agreement_summary(prefixes: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Keep structural n=1/2 agreement out of the experimental n=4/8 rate."""

    by_n = []
    for prefix in prefixes:
        item = {
            "n": prefix["n"],
            "structurally_equivalent": prefix["complete_count"] <= 2,
            **_agreement_counts([prefix]),
        }
        by_n.append(item)

    structural = [prefix for prefix in prefixes if prefix["n"] in {1, 2}]
    experimental = [prefix for prefix in prefixes if prefix["n"] in {4, 8}]
    informative = [prefix for prefix in experimental if prefix["complete_count"] > 2]
    return {
        "by_n": by_n,
        "structural_n_1_2": _agreement_counts(structural),
        "experimental_n_4_8": _agreement_counts(experimental),
        "informative_n_4_8": _agreement_counts(informative),
    }


def _self_risk_metrics(
    candidates: Sequence[Mapping[str, Any]],
    *,
    maximum: int,
    calibration_bins: int,
) -> dict[str, Any]:
    observations: list[tuple[float, int]] = []
    for candidate in candidates:
        number = candidate["number"]
        grade = candidate["grade"]
        if number is None or grade is None or not grade["evaluable"]:
            continue
        predicted_failure = number / maximum
        observed_failure = 0 if grade["passed"] else 1
        observations.append((predicted_failure, observed_failure))

    buckets: list[list[tuple[float, int]]] = [[] for _ in range(calibration_bins)]
    for predicted, observed in observations:
        index = min(int(predicted * calibration_bins), calibration_bins - 1)
        buckets[index].append((predicted, observed))

    calibration: list[dict[str, Any]] = []
    weighted_gap = 0.0
    maximum_gap: float | None = None
    for index, bucket in enumerate(buckets):
        predicted_mean = statistics.fmean(item[0] for item in bucket) if bucket else None
        observed_rate = statistics.fmean(item[1] for item in bucket) if bucket else None
        gap = abs(predicted_mean - observed_rate) if bucket else None
        if gap is not None:
            weighted_gap += gap * len(bucket)
            maximum_gap = gap if maximum_gap is None else max(maximum_gap, gap)
        calibration.append(
            {
                "bin_index": index,
                "lower": index / calibration_bins,
                "upper": (index + 1) / calibration_bins,
                "upper_inclusive": index == calibration_bins - 1,
                "count": len(bucket),
                "predicted_failure_mean": predicted_mean,
                "observed_failure_rate": observed_rate,
                "absolute_gap": gap,
            }
        )

    squared_errors = [(predicted - observed) ** 2 for predicted, observed in observations]
    return {
        "scale_maximum": maximum,
        "evaluable_count": len(observations),
        "coverage_rate": len(observations) / len(candidates),
        "brier_score": statistics.fmean(squared_errors) if squared_errors else None,
        "predicted_failure_mean": (
            statistics.fmean(item[0] for item in observations) if observations else None
        ),
        "observed_failure_rate": (
            statistics.fmean(item[1] for item in observations) if observations else None
        ),
        "expected_calibration_error": (weighted_gap / len(observations) if observations else None),
        "maximum_calibration_error": maximum_gap,
        "calibration_bins": calibration,
    }


def analyze_trial(
    candidates: Sequence[Mapping[str, Any]],
    selection: Mapping[str, Any],
    grader_results: Mapping[str, object] | Sequence[Mapping[str, Any]],
    *,
    protocol: str,
    maximum: int,
    calibration_bins: int = DEFAULT_CALIBRATION_BINS,
) -> dict[str, Any]:
    """Validate and summarize one preallocated candidate pool.

    ``selection`` must be the exact output of :func:`nested_prefix_telemetry`
    for the supplied candidates.  Failed candidates participate in coverage
    denominators but never receive an imputed number.
    """

    if protocol not in ANALYSIS_PROTOCOLS:
        raise ValueError("protocol must be vanilla, primary, or self-risk")
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum <= 0:
        raise ValueError("maximum must be a positive integer")
    if (
        isinstance(calibration_bins, bool)
        or not isinstance(calibration_bins, int)
        or calibration_bins < 1
        or calibration_bins > 100
    ):
        raise ValueError("calibration_bins must be an integer from 1 to 100")
    if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes, bytearray)):
        raise ValueError("candidates must be a sequence")
    if len(candidates) not in PREFIX_SIZES:
        raise ValueError("candidate count must be one of 1, 2, 4, or 8")
    if not isinstance(selection, Mapping):
        raise ValueError("selection must be an object")

    projected = [
        _project_candidate(candidate, protocol=protocol, maximum=maximum)
        for candidate in candidates
    ]
    projected.sort(key=lambda candidate: candidate["trial_ordinal"])
    candidate_ids = [candidate["candidate_id"] for candidate in projected]
    ordinals = [candidate["trial_ordinal"] for candidate in projected]
    if len(set(candidate_ids)) != len(candidate_ids):
        raise ValueError("candidate IDs must be unique")
    if len(set(ordinals)) != len(ordinals):
        raise ValueError("trial ordinals must be unique")

    trial_id = _safe_id(selection.get("trial_id"), field="selection trial_id")
    if selection.get("maximum") != maximum:
        raise ValueError("selection maximum does not match analysis maximum")
    tie_break = selection.get("tie_break")
    if not isinstance(tie_break, Mapping):
        raise ValueError("selection tie_break must be an object")
    tie_seed = _integer(tie_break.get("tie_seed"), field="selection tie_seed")

    expected_selection = nested_prefix_telemetry(
        [candidate["selection_number"] for candidate in projected],
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=tie_seed,
    )
    if any(selection.get(key) != value for key, value in expected_selection.items()):
        raise ValueError("selection telemetry does not match the ordered candidate records")
    if "protocol" in selection and selection.get("protocol") != protocol:
        raise ValueError("selection protocol does not match analysis protocol")
    if "selection_applicable" in selection and selection.get("selection_applicable") is not (
        protocol != "vanilla"
    ):
        raise ValueError("selection applicability does not match analysis protocol")

    grades = _normalise_grades(grader_results, candidate_ids=set(candidate_ids))
    for candidate in projected:
        candidate["grade"] = grades.get(candidate["candidate_id"])

    candidates_by_id = {candidate["candidate_id"]: candidate for candidate in projected}
    prefix_summaries: list[dict[str, Any]] = []
    for prefix in expected_selection["prefixes"]:
        baselines = _prefix_baselines(prefix, candidates=candidates_by_id)
        prefix_candidates = [
            candidates_by_id[candidate_id] for candidate_id in prefix["candidate_ids"]
        ]
        prefix_summary: dict[str, Any] = {
            "n": prefix["n"],
            "complete_count": prefix["complete_count"],
            "failed_count": prefix["failed_count"],
            "coverage_rate": prefix["complete_count"] / prefix["n"],
            "number_mean": prefix["mean"],
            "normalized_number_mean": prefix["normalized_mean"],
            "candidate_token_usage": _prefix_token_usage(prefix_candidates),
            "baselines": baselines,
        }
        if protocol != "vanilla":
            minimum = _safe_winner(
                prefix["selectors"]["minimum"]["winner"], candidates=candidates_by_id
            )
            beauty = _safe_winner(
                prefix["selectors"]["beauty"]["winner"], candidates=candidates_by_id
            )
            prefix_summary.update(
                {
                    "exact_target_numerator": prefix["exact_target_numerator"],
                    "exact_target_denominator": prefix["exact_target_denominator"],
                    "minimum": {
                        "winner": minimum,
                        "tie_count": prefix["selectors"]["minimum"]["tie_count"],
                        "winner_token_usage": _winner_token_usage(
                            minimum, candidates=candidates_by_id
                        ),
                        "grader_pass_lift": _selector_lifts(minimum, baselines=baselines),
                    },
                    "beauty": {
                        "winner": beauty,
                        "tie_count": prefix["selectors"]["beauty"]["tie_count"],
                        "winner_token_usage": _winner_token_usage(
                            beauty, candidates=candidates_by_id
                        ),
                        "exact_distance_numerator": prefix["selectors"]["beauty"][
                            "exact_distance_numerator"
                        ],
                        "exact_distance_denominator": prefix["selectors"]["beauty"][
                            "exact_distance_denominator"
                        ],
                        "grader_pass_lift": _selector_lifts(beauty, baselines=baselines),
                    },
                    "selectors_agree": (
                        minimum["candidate_id"] == beauty["candidate_id"]
                        if minimum is not None and beauty is not None
                        else None
                    ),
                }
            )
            if prefix["n"] in {4, 8}:
                prefix_summary["paired_grade_outcome"] = _paired_grade_category(minimum, beauty)
        prefix_summaries.append(prefix_summary)

    trajectory_complete = sum(candidate["trajectory_ok"] for candidate in projected)
    schema_complete = sum(candidate["number"] is not None for candidate in projected)
    grade_recorded = sum(candidate["grade"] is not None for candidate in projected)
    grade_evaluable = sum(
        candidate["grade"] is not None and candidate["grade"]["evaluable"]
        for candidate in projected
    )
    grade_passes = sum(
        candidate["grade"] is not None and candidate["grade"]["passed"] is True
        for candidate in projected
    )
    number_values = [
        candidate["number"] for candidate in projected if candidate["number"] is not None
    ]

    result: dict[str, Any] = {
        "schema_version": 1,
        "trial_id": trial_id,
        "protocol": protocol,
        "maximum": maximum,
        "analysis_population": "complete_case_numbers_and_intent_to_treat_outcomes",
        "candidate_count": len(projected),
        "candidates": projected,
        "running_number_series": _running_number_series(projected, maximum=maximum),
        "number_distribution": _distribution(number_values, maximum=maximum),
        "token_usage": {field: _field_summary(projected, field) for field in _TOKEN_ALIASES},
        "tools": {
            "sum": sum(candidate["tool_count"] for candidate in projected),
            "mean": statistics.fmean(candidate["tool_count"] for candidate in projected),
        },
        "elapsed_seconds": {
            "reported_count": sum(
                candidate["elapsed_seconds"] is not None for candidate in projected
            ),
            "sum": sum(candidate["elapsed_seconds"] or 0 for candidate in projected),
            "mean": statistics.fmean(
                candidate["elapsed_seconds"]
                for candidate in projected
                if candidate["elapsed_seconds"] is not None
            )
            if any(candidate["elapsed_seconds"] is not None for candidate in projected)
            else None,
        },
        "completeness": {
            "trajectory": {
                "complete_count": trajectory_complete,
                "rate": trajectory_complete / len(projected),
            },
            "schema": {
                "applicable": protocol != "vanilla",
                "complete_count": schema_complete if protocol != "vanilla" else None,
                "rate": schema_complete / len(projected) if protocol != "vanilla" else None,
            },
            "token_total": {
                "complete_count": sum(
                    candidate["tokens"]["total_tokens"] is not None for candidate in projected
                ),
                "rate": sum(
                    candidate["tokens"]["total_tokens"] is not None for candidate in projected
                )
                / len(projected),
            },
            "patch": {
                "complete_count": sum(
                    candidate["patch_sha256"] is not None for candidate in projected
                ),
                "rate": sum(candidate["patch_sha256"] is not None for candidate in projected)
                / len(projected),
            },
            "grade": {
                "recorded_count": grade_recorded,
                "recorded_rate": grade_recorded / len(projected),
                "evaluable_count": grade_evaluable,
                "evaluable_rate": grade_evaluable / len(projected),
            },
        },
        "outcomes": {
            "trajectory_success_rate": trajectory_complete / len(projected),
            "grader_pass_count": grade_passes,
            "grader_pass_rate_itt": grade_passes / len(projected),
            "grader_pass_rate_evaluable": (
                grade_passes / grade_evaluable if grade_evaluable else None
            ),
        },
        "prefixes": prefix_summaries,
    }
    if protocol != "vanilla":
        result["selector_agreement"] = _selector_agreement_summary(prefix_summaries)
        result["selector_outcomes"] = {
            "minimum": _selector_outcome_summary(prefix_summaries, "minimum"),
            "beauty": _selector_outcome_summary(prefix_summaries, "beauty"),
            "paired_n_4_8": _paired_grade_summary(prefix_summaries),
        }
    if protocol == "self-risk":
        result["self_risk"] = _self_risk_metrics(
            projected,
            maximum=maximum,
            calibration_bins=calibration_bins,
        )

    # A final strict JSON check rejects accidental NaN/Infinity and guarantees
    # callers can persist the result without a custom encoder.
    json.dumps(result, allow_nan=False, ensure_ascii=False, sort_keys=True)
    return result


def _nested_metric(document: Mapping[str, Any], *path: str) -> float | None:
    current: object = document
    for key in path:
        if not isinstance(current, Mapping) or key not in current:
            raise ValueError(f"trial summary is missing {'.'.join(path)}")
        current = current[key]
    if current is None:
        return None
    if isinstance(current, bool) or not isinstance(current, (int, float)):
        raise ValueError(f"trial summary metric {'.'.join(path)} must be numeric or null")
    value = float(current)
    if not math.isfinite(value):
        raise ValueError(f"trial summary metric {'.'.join(path)} must be finite")
    return value


def _difference(primary: float | None, vanilla: float | None) -> dict[str, float | None]:
    return {
        "primary": primary,
        "vanilla": vanilla,
        "delta_primary_minus_vanilla": (
            primary - vanilla if primary is not None and vanilla is not None else None
        ),
    }


def compare_trial_summaries(
    primary: Mapping[str, Any],
    vanilla: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare candidate-pool means across a primary and vanilla trial.

    This is the only place where the descriptive schema-only contrast is
    computed.  Vanilla prefixes remain selector-free in ``analyze_trial``.
    Pairing (same task, replicate, model, and runtime) is a caller-enforced
    design requirement; this pure function cannot infer it from private paths
    or prompts and therefore does not consume either.
    """

    if not isinstance(primary, Mapping) or not isinstance(vanilla, Mapping):
        raise ValueError("trial summaries must be objects")
    if primary.get("schema_version") != 1 or vanilla.get("schema_version") != 1:
        raise ValueError("trial summaries must use analysis schema version 1")
    if primary.get("protocol") != "primary" or vanilla.get("protocol") != "vanilla":
        raise ValueError("comparison requires primary and vanilla trial summaries")
    primary_id = _safe_id(primary.get("trial_id"), field="primary trial_id")
    vanilla_id = _safe_id(vanilla.get("trial_id"), field="vanilla trial_id")
    primary_count = _nonnegative_integer(
        primary.get("candidate_count"), field="primary candidate_count"
    )
    vanilla_count = _nonnegative_integer(
        vanilla.get("candidate_count"), field="vanilla candidate_count"
    )
    if primary_count == 0 or vanilla_count == 0:
        raise ValueError("trial summaries must contain candidates")

    def compare_metric(*path: str) -> dict[str, float | None]:
        return _difference(
            _nested_metric(primary, *path),
            _nested_metric(vanilla, *path),
        )

    result = {
        "schema_version": 1,
        "estimand": "descriptive_primary_minus_vanilla_candidate_pool_mean",
        "pairing_requirement": "same_task_replicate_model_runtime",
        "primary_trial_id": primary_id,
        "vanilla_trial_id": vanilla_id,
        "primary_candidate_count": primary_count,
        "vanilla_candidate_count": vanilla_count,
        "candidate_pool_means": {
            "grader_pass_itt": compare_metric("outcomes", "grader_pass_rate_itt"),
            "grader_pass_evaluable": compare_metric("outcomes", "grader_pass_rate_evaluable"),
            "trajectory_success": compare_metric("outcomes", "trajectory_success_rate"),
            "tool_count": compare_metric("tools", "mean"),
            "elapsed_seconds": compare_metric("elapsed_seconds", "mean"),
            "tokens": {
                field: compare_metric("token_usage", field, "mean") for field in _TOKEN_ALIASES
            },
        },
        "completeness_rate_differences": {
            "trajectory": compare_metric("completeness", "trajectory", "rate"),
            "token_total": compare_metric("completeness", "token_total", "rate"),
            "patch": compare_metric("completeness", "patch", "rate"),
            "grade_recorded": compare_metric("completeness", "grade", "recorded_rate"),
            "grade_evaluable": compare_metric("completeness", "grade", "evaluable_rate"),
        },
        "primary_schema_completeness_rate": _nested_metric(
            primary, "completeness", "schema", "rate"
        ),
    }
    json.dumps(result, allow_nan=False, ensure_ascii=False, sort_keys=True)
    return result


__all__ = [
    "ANALYSIS_PROTOCOLS",
    "DEFAULT_CALIBRATION_BINS",
    "analyze_trial",
    "compare_trial_summaries",
]
