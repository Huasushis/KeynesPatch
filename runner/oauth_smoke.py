"""Retired legacy OAuth smoke helpers.

The former CLI launched ``codex app-server`` without an explicit isolated OAuth
profile. It is intentionally unavailable because that could mutate credentials
used by unrelated Codex sessions on the host.
"""

from __future__ import annotations

import hashlib
import json
import math
import statistics
import sys
from typing import Any

RETIRED_MESSAGE = (
    "oauth-smoke is retired: it did not require an isolated OAuth profile and must not be run. "
    "Use `python -m runner.v3_pilot ... --oauth-profile <dedicated-profile>` instead."
)


def _seeded_tie_choice(candidates: list[int], markers: list[int], seed: int) -> int:
    if len(candidates) == 1:
        return candidates[0]
    payload = json.dumps(
        {"seed": seed, "markers": markers, "candidates": candidates},
        separators=(",", ":"),
    ).encode()
    draw = int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")
    return candidates[draw % len(candidates)]


def selection_summary(markers: list[int], *, tie_seed: int = 42) -> dict[str, Any]:
    """Summarize recorded legacy marker selections without model or auth I/O."""
    if not markers:
        raise ValueError("at least one marker is required")
    if any(
        isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1000
        for value in markers
    ):
        raise ValueError("markers must be integers from 0 to 1000")
    marker_mean = statistics.fmean(markers)
    marker_unique_count = len(set(markers))
    two_thirds_mean = marker_mean * 2 / 3
    rounded_target = math.floor(two_thirds_mean + 0.5)
    minimum_marker = min(markers)
    minimum_ties = [index for index, marker in enumerate(markers) if marker == minimum_marker]
    # Scale both sides by 3*n so rounding cannot change the closest candidate.
    marker_sum = sum(markers)
    exact_distances = [abs(marker * 3 * len(markers) - 2 * marker_sum) for marker in markers]
    beauty_distance = min(exact_distances)
    beauty_ties = [
        index for index, distance in enumerate(exact_distances) if distance == beauty_distance
    ]
    minimum_winner = _seeded_tie_choice(minimum_ties, markers, tie_seed)
    beauty_winner = _seeded_tie_choice(beauty_ties, markers, tie_seed)
    return {
        "markers": markers,
        "marker_mean": marker_mean,
        "marker_population_variance": statistics.pvariance(markers),
        "marker_min": min(markers),
        "marker_max": max(markers),
        "marker_range": max(markers) - min(markers),
        "marker_unique_count": marker_unique_count,
        "marker_unique_ratio": marker_unique_count / len(markers),
        "two_thirds_mean": two_thirds_mean,
        "rounded_target": rounded_target,
        "tie_seed": tie_seed,
        "minimum_ties": minimum_ties,
        "beauty_ties": beauty_ties,
        "minimum_winner": minimum_winner,
        "beauty_winner": beauty_winner,
        "selectors_disagree": minimum_winner != beauty_winner,
    }


def aggregate_usage(candidates: list[dict[str, Any]]) -> dict[str, int]:
    """Aggregate already-recorded usage without contacting Codex."""
    keys = (
        "totalTokens",
        "inputTokens",
        "cachedInputTokens",
        "cacheWriteInputTokens",
        "outputTokens",
        "reasoningOutputTokens",
    )
    return {
        key: sum(
            usage[key]
            for candidate in candidates
            if isinstance((usage := candidate.get("usage")), dict)
            and isinstance(usage.get(key), int)
        )
        for key in keys
    }


def parse_probe_message(turn: dict[str, Any], *, protocol: str) -> dict[str, Any]:
    """Parse a recorded legacy probe response without performing any I/O."""
    messages = [item for item in turn.get("items", []) if item.get("type") == "agentMessage"]
    if len(messages) != 1:
        raise ValueError(f"expected one final agentMessage, got {len(messages)}")
    payload = json.loads(messages[0].get("text") or "")
    expected_keys = ["number"] if protocol == "transport" else ["summary", "number"]
    if not isinstance(payload, dict) or list(payload) != expected_keys:
        raise ValueError("final message does not match the probe schema")
    number = payload["number"]
    if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= 1000:
        raise ValueError("marker is outside 0..1000")
    summary = payload.get("summary")
    if protocol != "transport" and not isinstance(summary, str):
        raise ValueError("probe summary must be a string")
    return {"number": number, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    """Refuse every invocation before parsing flags or touching host state."""
    del argv
    print(RETIRED_MESSAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
