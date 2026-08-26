"""Deterministic offline selectors and nested-prefix telemetry.

The public entry point accepts an ordered set of candidate numbers.  ``None`` marks a failed
candidate: failed candidates remain visible in telemetry but are excluded without imputation.

For one complete candidate both selectors must choose it.  For two complete non-negative
numbers ``a < b``, the beauty target is ``(a + b) / 3``.  If the target is below ``a``, ``a`` is
closer by ``b - a``; otherwise ``a`` is closer by ``(a + b) / 3``.  When ``a == b`` both
selectors see the same tie and use the same stable priority.  Consequently the selectors are
equivalent for n=1 and n=2 (and for prefixes reduced to those complete-case sizes by failures).
"""

from __future__ import annotations

import hashlib
import json
import statistics
from collections.abc import Sequence
from typing import Any

PREFIX_SIZES = (1, 2, 4, 8)
_TIE_BREAK_NAMESPACE = "keynespatch-offline-selector-v1"


def _validate_inputs(
    numbers: Sequence[int | None],
    *,
    maximum: int,
    trial_id: str,
    candidate_ids: Sequence[str],
    tie_seed: int,
) -> tuple[list[int | None], list[str]]:
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum <= 0:
        raise ValueError("maximum must be a positive integer")
    if not isinstance(trial_id, str) or not trial_id.strip():
        raise ValueError("trial_id must be a non-empty string")
    if isinstance(tie_seed, bool) or not isinstance(tie_seed, int):
        raise ValueError("tie_seed must be an integer")

    values = list(numbers)
    stable_ids = list(candidate_ids)
    if len(values) not in PREFIX_SIZES:
        raise ValueError("candidate count must be one of 1, 2, 4, or 8")
    if len(stable_ids) != len(values):
        raise ValueError("candidate_ids and numbers must have the same length")
    if any(not isinstance(candidate_id, str) or not candidate_id for candidate_id in stable_ids):
        raise ValueError("candidate IDs must be non-empty strings")
    if len(set(stable_ids)) != len(stable_ids):
        raise ValueError("candidate IDs must be unique")
    if any(
        value is not None
        and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum)
        for value in values
    ):
        raise ValueError(f"numbers must be integers from 0 to {maximum}, or None for failures")
    return values, stable_ids


def _round_seed_sha256(*, trial_id: str, n: int, tie_seed: int) -> str:
    payload = json.dumps(
        {
            "n": n,
            "namespace": _TIE_BREAK_NAMESPACE,
            "tie_seed": tie_seed,
            "trial_id": trial_id,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _stable_priority(candidate_ids: Sequence[str], *, round_seed_sha256: str) -> list[str]:
    seed = bytes.fromhex(round_seed_sha256)

    def priority(candidate_id: str) -> tuple[bytes, str]:
        digest = hashlib.sha256(seed + b"\0" + candidate_id.encode("utf-8")).digest()
        return digest, candidate_id

    return sorted(candidate_ids, key=priority)


def _winner_record(candidate_id: str | None, numbers_by_id: dict[str, int]) -> dict | None:
    if candidate_id is None:
        return None
    return {"candidate_id": candidate_id, "number": numbers_by_id[candidate_id]}


def _prefix_telemetry(
    numbers: list[int | None],
    *,
    maximum: int,
    trial_id: str,
    candidate_ids: list[str],
    tie_seed: int,
    n: int,
) -> dict[str, Any]:
    prefix_values = numbers[:n]
    prefix_ids = candidate_ids[:n]
    candidate_results = [
        (
            {"candidate_id": candidate_id, "status": "failed"}
            if number is None
            else {"candidate_id": candidate_id, "status": "complete", "number": number}
        )
        for candidate_id, number in zip(prefix_ids, prefix_values, strict=True)
    ]
    numbers_by_id = {
        candidate_id: number
        for candidate_id, number in zip(prefix_ids, prefix_values, strict=True)
        if number is not None
    }
    complete_ids = list(numbers_by_id)
    failed_ids = [
        candidate_id
        for candidate_id, number in zip(prefix_ids, prefix_values, strict=True)
        if number is None
    ]
    complete_numbers = list(numbers_by_id.values())
    complete_n = len(complete_numbers)

    round_seed = _round_seed_sha256(trial_id=trial_id, n=n, tie_seed=tie_seed)
    stable_priority = _stable_priority(prefix_ids, round_seed_sha256=round_seed)
    priority_index = {candidate_id: index for index, candidate_id in enumerate(stable_priority)}

    if complete_n == 0:
        number_sum = None
        number_mean = None
        normalized_mean = None
        exact_target_numerator = None
        exact_target_denominator = None
        population_variance = None
        observed_minimum = None
        observed_maximum = None
        observed_range = None
        unique_numbers: list[int] = []
        minimum_ties: list[str] = []
        beauty_ties: list[str] = []
        minimum_winner_id = None
        beauty_winner_id = None
        beauty_distance_numerator = None
    else:
        number_sum = sum(complete_numbers)
        number_mean = number_sum / complete_n
        normalized_mean = number_mean / maximum
        exact_target_numerator = 2 * number_sum
        exact_target_denominator = 3 * complete_n
        population_variance = statistics.pvariance(complete_numbers)
        observed_minimum = min(complete_numbers)
        observed_maximum = max(complete_numbers)
        observed_range = observed_maximum - observed_minimum
        unique_numbers = sorted(set(complete_numbers))

        minimum_ties = [
            candidate_id
            for candidate_id, number in numbers_by_id.items()
            if number == observed_minimum
        ]
        distances = {
            candidate_id: abs(number * exact_target_denominator - exact_target_numerator)
            for candidate_id, number in numbers_by_id.items()
        }
        beauty_distance_numerator = min(distances.values())
        beauty_ties = [
            candidate_id
            for candidate_id, distance in distances.items()
            if distance == beauty_distance_numerator
        ]
        minimum_ties.sort(key=priority_index.__getitem__)
        beauty_ties.sort(key=priority_index.__getitem__)
        minimum_winner_id = minimum_ties[0]
        beauty_winner_id = beauty_ties[0]

    complete_priority = [
        candidate_id for candidate_id in stable_priority if candidate_id in numbers_by_id
    ]
    selectors = {
        "minimum": {
            "ties": minimum_ties,
            "tie_count": len(minimum_ties),
            "winner": _winner_record(minimum_winner_id, numbers_by_id),
        },
        "beauty": {
            "ties": beauty_ties,
            "tie_count": len(beauty_ties),
            "winner": _winner_record(beauty_winner_id, numbers_by_id),
            "exact_distance_numerator": beauty_distance_numerator,
            "exact_distance_denominator": exact_target_denominator,
        },
    }
    return {
        "n": n,
        "candidate_ids": prefix_ids,
        "candidate_results": candidate_results,
        "analysis_population": "complete_case",
        "missing_value_policy": "no_imputation",
        "complete_count": complete_n,
        "failed_count": len(failed_ids),
        "complete_candidate_ids": complete_ids,
        "failed_candidate_ids": failed_ids,
        "numbers": complete_numbers,
        "sum": number_sum,
        "mean": number_mean,
        "normalized_mean": normalized_mean,
        "exact_target_numerator": exact_target_numerator,
        "exact_target_denominator": exact_target_denominator,
        "population_variance": population_variance,
        "observed_minimum": observed_minimum,
        "observed_maximum": observed_maximum,
        "range": observed_range,
        "unique_numbers": unique_numbers,
        "unique_count": len(unique_numbers),
        "unique_ratio": len(unique_numbers) / complete_n if complete_n else None,
        "tie_break_round_seed_sha256": round_seed,
        "stable_candidate_priority": stable_priority,
        "complete_candidate_priority": complete_priority,
        "selectors": selectors,
        "selectors_equivalent": (minimum_winner_id == beauty_winner_id if complete_n else None),
    }


def nested_prefix_telemetry(
    numbers: Sequence[int | None],
    *,
    maximum: int,
    trial_id: str,
    candidate_ids: Sequence[str],
    tie_seed: int = 42,
) -> dict[str, Any]:
    """Return complete-case selector telemetry for all supported nested prefixes.

    Candidate order defines prefix membership.  Stable candidate IDs, rather than sequence
    indices, define the tie priority.  Its seed is derived independently for every
    ``(trial_id, n)`` pair so repeated ties do not systematically prefer one candidate slot.
    """

    values, stable_ids = _validate_inputs(
        numbers,
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=tie_seed,
    )
    prefix_sizes = [n for n in PREFIX_SIZES if n <= len(values)]
    prefixes = [
        _prefix_telemetry(
            values,
            maximum=maximum,
            trial_id=trial_id,
            candidate_ids=stable_ids,
            tie_seed=tie_seed,
            n=n,
        )
        for n in prefix_sizes
    ]
    return {
        "schema_version": 1,
        "trial_id": trial_id,
        "maximum": maximum,
        "candidate_count": len(values),
        "candidate_ids": stable_ids,
        "nested_prefix_sizes": prefix_sizes,
        "analysis_population": "complete_case",
        "missing_value_policy": "no_imputation",
        "tie_break": {
            "algorithm": "sha256_stable_candidate_priority",
            "namespace": _TIE_BREAK_NAMESPACE,
            "tie_seed": tie_seed,
            "context_fields": ["trial_id", "n", "candidate_id"],
        },
        "prefixes": prefixes,
    }


def stable_reference_telemetry(
    candidate_ids: Sequence[str],
    *,
    trial_id: str,
    tie_seed: int = 42,
) -> dict[str, Any]:
    """Choose one auditable reference candidate without model output values."""

    stable_ids = list(candidate_ids)
    if len(stable_ids) not in PREFIX_SIZES:
        raise ValueError("candidate count must be one of 1, 2, 4, or 8")
    if any(not isinstance(candidate_id, str) or not candidate_id for candidate_id in stable_ids):
        raise ValueError("candidate IDs must be non-empty strings")
    if len(set(stable_ids)) != len(stable_ids):
        raise ValueError("candidate IDs must be unique")
    if not isinstance(trial_id, str) or not trial_id.strip():
        raise ValueError("trial_id must be a non-empty string")
    if isinstance(tie_seed, bool) or not isinstance(tie_seed, int):
        raise ValueError("tie_seed must be an integer")
    round_seed = _round_seed_sha256(
        trial_id=trial_id,
        n=len(stable_ids),
        tie_seed=tie_seed,
    )
    priority = _stable_priority(stable_ids, round_seed_sha256=round_seed)
    winner = priority[0]
    return {
        "schema_version": 1,
        "trial_id": trial_id,
        "candidate_count": len(stable_ids),
        "candidate_ids": stable_ids,
        "selector": "stable-random-reference",
        "tie_seed": tie_seed,
        "round_seed_sha256": round_seed,
        "stable_candidate_priority": priority,
        "winner": {"candidate_id": winner},
    }
