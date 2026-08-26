from __future__ import annotations

import json

import pytest

from runner.selectors import nested_prefix_telemetry
from runner.v3_analysis import analyze_trial, compare_trial_summaries


def _candidate(
    candidate_id: str,
    ordinal: int,
    number: int | None,
    *,
    ok: bool = True,
    completion_ordinal: int | None = None,
) -> dict:
    token_total = 100 + (number or 0)
    return {
        "candidate_id": candidate_id,
        "trial_ordinal": ordinal,
        "completion_ordinal": completion_ordinal,
        "ok": ok,
        "number": number,
        "token_usage": {
            "total": {
                "totalTokens": token_total,
                "inputTokens": 70,
                "outputTokens": 20,
                "reasoningOutputTokens": 10,
            },
            "events": [{"raw": "must not be retained"}],
        },
        "item_type_counts": {
            "reasoning": 3,
            "commandExecution": 2,
            "agentMessage": 1,
        },
        "wall_s": 1.0 + ordinal,
        "patch_sha256": f"{ordinal + 1:064x}",
        "summary": "model text must not be retained",
        "reasoning": "private reasoning must not be retained",
        "command": "rm -rf /private/path",
        "tool_output": "private output",
        "workspace": "/private/absolute/worktree",
    }


def _selection(numbers: list[int | None], candidate_ids: list[str], *, maximum: int = 100):
    return nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id="trial-safe-001",
        candidate_ids=candidate_ids,
        tie_seed=17,
    )


def _prefix(result: dict, n: int) -> dict:
    return next(prefix for prefix in result["prefixes"] if prefix["n"] == n)


def test_running_mean_uses_preallocated_ordinal_not_completion_or_arrival_order():
    ordered_ids = ["candidate-a", "candidate-b", "candidate-c", "candidate-d"]
    ordered_numbers = [0, 2, 4, 10]
    records = [
        _candidate("candidate-d", 3, 10, completion_ordinal=0),
        _candidate("candidate-b", 1, 2, completion_ordinal=3),
        _candidate("candidate-a", 0, 0, completion_ordinal=2),
        _candidate("candidate-c", 2, 4, completion_ordinal=1),
    ]
    grades = {
        "candidate-a": {"status": "fail", "stdout": "secret"},
        "candidate-b": {"status": "pass", "command": ["private"]},
        "candidate-c": {"status": "fail"},
        "candidate-d": {"status": "pass"},
    }

    result = analyze_trial(
        records,
        _selection(ordered_numbers, ordered_ids),
        grades,
        protocol="primary",
        maximum=100,
    )

    assert [item["candidate_id"] for item in result["candidates"]] == ordered_ids
    assert [item["number"] for item in result["running_number_series"]] == ordered_numbers
    assert [item["cumulative_number_mean"] for item in result["running_number_series"]] == [
        0,
        1,
        2,
        4,
    ]
    assert [
        item["normalized_cumulative_number_mean"] for item in result["running_number_series"]
    ] == [0, 0.01, 0.02, 0.04]
    assert [item["mean_delta"] for item in result["running_number_series"]] == [
        None,
        1,
        1,
        2,
    ]
    assert [item["normalized_mean_delta"] for item in result["running_number_series"]] == [
        None,
        0.01,
        0.01,
        0.02,
    ]
    total_token_series = [
        item["cumulative_token_usage"]["total_tokens"] for item in result["running_number_series"]
    ]
    assert [item["assigned_ordinal"] for item in total_token_series] == [0, 1, 2, 3]
    assert [item["assigned_count"] for item in total_token_series] == [1, 2, 3, 4]
    assert [item["reported_value"] for item in total_token_series] == [100, 102, 104, 110]
    assert [item["reported_count"] for item in total_token_series] == [1, 2, 3, 4]
    assert [item["missing_count"] for item in total_token_series] == [0, 0, 0, 0]
    assert [item["cumulative_sum"] for item in total_token_series] == [100, 202, 306, 416]
    assert [item["running_mean"] for item in total_token_series] == [100, 101, 102, 104]
    assert [item["delta"] for item in total_token_series] == [None, 1, 1, 2]
    assert "completion_ordinal" not in json.dumps(result)

    one = _prefix(result, 1)
    two = _prefix(result, 2)
    four = _prefix(result, 4)
    assert one["selectors_agree"] is True
    assert two["selectors_agree"] is True
    assert two["minimum"]["winner"] == two["beauty"]["winner"]
    assert four["minimum"]["winner"]["candidate_id"] == "candidate-a"
    assert four["beauty"]["winner"]["candidate_id"] == "candidate-b"
    assert four["exact_target_numerator"] == 32
    assert four["exact_target_denominator"] == 12
    assert result["selector_agreement"] == {
        "by_n": [
            {
                "n": 1,
                "structurally_equivalent": True,
                "prefix_count": 1,
                "comparable_prefix_count": 1,
                "agreement_count": 1,
                "rate": 1,
            },
            {
                "n": 2,
                "structurally_equivalent": True,
                "prefix_count": 1,
                "comparable_prefix_count": 1,
                "agreement_count": 1,
                "rate": 1,
            },
            {
                "n": 4,
                "structurally_equivalent": False,
                "prefix_count": 1,
                "comparable_prefix_count": 1,
                "agreement_count": 0,
                "rate": 0,
            },
        ],
        "structural_n_1_2": {
            "prefix_count": 2,
            "comparable_prefix_count": 2,
            "agreement_count": 2,
            "rate": 1,
        },
        "experimental_n_4_8": {
            "prefix_count": 1,
            "comparable_prefix_count": 1,
            "agreement_count": 0,
            "rate": 0,
        },
        "informative_n_4_8": {
            "prefix_count": 1,
            "comparable_prefix_count": 1,
            "agreement_count": 0,
            "rate": 0,
        },
    }

    assert result["number_distribution"] == {
        "count": 4,
        "minimum": 0,
        "maximum": 10,
        "mean": 4.0,
        "normalized_mean": 0.04,
        "population_variance": 14,
        "unique_count": 4,
        "histogram": [
            {"number": 0, "count": 1},
            {"number": 2, "count": 1},
            {"number": 4, "count": 1},
            {"number": 10, "count": 1},
        ],
    }
    assert result["token_usage"]["total_tokens"] == {
        "reported_count": 4,
        "coverage_rate": 1.0,
        "sum": 416,
        "mean": 104.0,
    }
    assert result["token_usage"]["reasoning_tokens"]["sum"] == 40
    assert result["tools"] == {"sum": 8, "mean": 2.0}
    assert result["outcomes"]["grader_pass_rate_itt"] == 0.5
    assert result["selector_outcomes"]["minimum"]["grader_pass_count"] == 0
    assert result["selector_outcomes"]["beauty"]["grader_pass_count"] == 1
    assert result["selector_outcomes"]["paired_n_4_8"] == {
        "eligible_prefix_sizes": [4],
        "eligible_prefix_count": 1,
        "evaluable_pair_count": 1,
        "coverage_rate": 1,
        "category_counts": {
            "both_pass": 0,
            "minimum_only_pass": 0,
            "beauty_only_pass": 1,
            "both_fail": 0,
        },
    }
    assert four["paired_grade_outcome"] == "beauty_only_pass"
    assert four["normalized_number_mean"] == 0.04
    assert four["candidate_token_usage"]["counters"]["total_tokens"] == {
        "reported_count": 4,
        "coverage_rate": 1,
        "sum": 416,
        "mean": 104,
    }
    assert four["minimum"]["winner_token_usage"] == {
        "winner_selected": True,
        "counters": {
            "total_tokens": 100,
            "input_tokens": 70,
            "output_tokens": 20,
            "reasoning_tokens": 10,
        },
        "completeness": {
            "reported_counter_count": 4,
            "counter_count": 4,
            "rate": 1,
            "total_tokens_reported": True,
        },
    }
    assert four["minimum"]["grader_pass_lift"]["vs_candidate_mean_itt"] == -0.5
    assert four["beauty"]["grader_pass_lift"]["vs_candidate_mean_itt"] == 0.5
    random_baseline = four["baselines"]["preassigned_random"]
    assert random_baseline["candidate"]["candidate_id"] in ordered_ids
    random_pass = 1.0 if random_baseline["candidate"]["grade_passed"] else 0.0
    assert four["beauty"]["grader_pass_lift"]["vs_preassigned_random_itt"] == (1.0 - random_pass)
    assert "self_risk" not in result

    serialized = json.dumps(result, sort_keys=True)
    for forbidden in (
        "model text must not be retained",
        "private reasoning",
        "rm -rf",
        "private output",
        "/private/absolute/worktree",
        '"command"',
        '"tool_output"',
        '"reasoning"',
        '"summary"',
        '"stdout"',
    ):
        assert forbidden not in serialized


def test_failed_candidates_are_missing_from_complete_case_numbers_and_preserve_coverage():
    candidate_ids = ["candidate-a", "candidate-b", "candidate-c", "candidate-d"]
    numbers = [10, None, 30, None]
    records = [
        _candidate("candidate-d", 3, None, ok=False),
        _candidate("candidate-a", 0, 10),
        _candidate("candidate-c", 2, 30),
        _candidate("candidate-b", 1, None, ok=False),
    ]
    # Failed candidates do not have durable patches in this fixture.
    records[0]["patch_sha256"] = None
    records[3]["patch_sha256"] = None
    grades = {
        "candidate-a": {"status": "pass"},
        "candidate-c": {"status": "fail"},
        "candidate-d": {"status": "infra"},
    }

    result = analyze_trial(
        records,
        _selection(numbers, candidate_ids),
        grades,
        protocol="primary",
        maximum=100,
    )

    assert result["number_distribution"]["count"] == 2
    assert result["number_distribution"]["mean"] == 20
    assert result["number_distribution"]["normalized_mean"] == 0.2
    assert [item["cumulative_number_mean"] for item in result["running_number_series"]] == [
        10,
        10,
        20,
        20,
    ]
    assert [item["mean_delta"] for item in result["running_number_series"]] == [
        None,
        0,
        10,
        0,
    ]
    assert result["completeness"]["trajectory"] == {"complete_count": 2, "rate": 0.5}
    assert result["completeness"]["schema"] == {
        "applicable": True,
        "complete_count": 2,
        "rate": 0.5,
    }
    assert result["completeness"]["patch"] == {"complete_count": 2, "rate": 0.5}
    assert result["completeness"]["grade"] == {
        "recorded_count": 3,
        "recorded_rate": 0.75,
        "evaluable_count": 2,
        "evaluable_rate": 0.5,
    }
    final = _prefix(result, 4)
    assert final["complete_count"] == 2
    assert final["failed_count"] == 2
    assert final["coverage_rate"] == 0.5
    assert final["minimum"]["winner"]["candidate_id"] == "candidate-a"
    assert result["outcomes"]["grader_pass_rate_itt"] == 0.25
    assert result["outcomes"]["grader_pass_rate_evaluable"] == 0.5
    assert result["selector_agreement"]["experimental_n_4_8"]["rate"] == 1
    assert result["selector_agreement"]["informative_n_4_8"] == {
        "prefix_count": 0,
        "comparable_prefix_count": 0,
        "agreement_count": 0,
        "rate": None,
    }


def test_prefix_and_winner_token_counters_report_missingness_without_imputation():
    candidate_ids = ["candidate-a", "candidate-b", "candidate-c", "candidate-d"]
    numbers = [0, 2, 4, 10]
    records = [
        _candidate(candidate_id, ordinal, number)
        for ordinal, (candidate_id, number) in enumerate(zip(candidate_ids, numbers, strict=True))
    ]
    records[0]["token_usage"] = None
    records[1]["token_usage"] = {"total": {"totalTokens": 102}}

    result = analyze_trial(
        records,
        _selection(numbers, candidate_ids),
        {candidate_id: False for candidate_id in candidate_ids},
        protocol="primary",
        maximum=100,
    )

    prefix = _prefix(result, 4)
    assert prefix["candidate_token_usage"] == {
        "candidate_count": 4,
        "counters": {
            "total_tokens": {
                "reported_count": 3,
                "coverage_rate": 0.75,
                "sum": 316,
                "mean": 316 / 3,
            },
            "input_tokens": {
                "reported_count": 2,
                "coverage_rate": 0.5,
                "sum": 140,
                "mean": 70,
            },
            "output_tokens": {
                "reported_count": 2,
                "coverage_rate": 0.5,
                "sum": 40,
                "mean": 20,
            },
            "reasoning_tokens": {
                "reported_count": 2,
                "coverage_rate": 0.5,
                "sum": 20,
                "mean": 10,
            },
        },
    }
    assert prefix["minimum"]["winner_token_usage"] == {
        "winner_selected": True,
        "counters": {
            "total_tokens": None,
            "input_tokens": None,
            "output_tokens": None,
            "reasoning_tokens": None,
        },
        "completeness": {
            "reported_counter_count": 0,
            "counter_count": 4,
            "rate": 0,
            "total_tokens_reported": False,
        },
    }
    assert prefix["beauty"]["winner_token_usage"] == {
        "winner_selected": True,
        "counters": {
            "total_tokens": 102,
            "input_tokens": None,
            "output_tokens": None,
            "reasoning_tokens": None,
        },
        "completeness": {
            "reported_counter_count": 1,
            "counter_count": 4,
            "rate": 0.25,
            "total_tokens_reported": True,
        },
    }
    total_token_series = [
        item["cumulative_token_usage"]["total_tokens"] for item in result["running_number_series"]
    ]
    assert total_token_series[0] == {
        "assigned_ordinal": 0,
        "assigned_count": 1,
        "reported_value": None,
        "reported_count": 0,
        "missing_count": 1,
        "cumulative_sum": None,
        "running_mean": None,
        "delta": None,
    }
    assert total_token_series[1] == {
        "assigned_ordinal": 1,
        "assigned_count": 2,
        "reported_value": 102,
        "reported_count": 1,
        "missing_count": 1,
        "cumulative_sum": 102,
        "running_mean": 102,
        "delta": None,
    }
    assert total_token_series[-1]["reported_count"] == 3
    assert total_token_series[-1]["missing_count"] == 1
    assert total_token_series[-1]["cumulative_sum"] == 316
    assert total_token_series[-1]["running_mean"] == pytest.approx(316 / 3)


def test_running_token_trajectory_distinguishes_missing_from_reported_zero():
    candidate_ids = ["candidate-a", "candidate-b"]
    records = [
        _candidate("candidate-a", 0, 1),
        _candidate("candidate-b", 1, 2),
    ]
    records[0]["token_usage"] = None
    records[1]["token_usage"] = {
        "total": {
            "totalTokens": 0,
            "inputTokens": 0,
            "outputTokens": 0,
            "reasoningOutputTokens": 0,
        }
    }

    result = analyze_trial(
        records,
        _selection([1, 2], candidate_ids),
        {candidate_id: False for candidate_id in candidate_ids},
        protocol="primary",
        maximum=100,
    )

    for counter in ("total_tokens", "input_tokens", "output_tokens", "reasoning_tokens"):
        first = result["running_number_series"][0]["cumulative_token_usage"][counter]
        second = result["running_number_series"][1]["cumulative_token_usage"][counter]
        assert first["reported_value"] is None
        assert first["reported_count"] == 0
        assert first["missing_count"] == 1
        assert first["cumulative_sum"] is None
        assert first["running_mean"] is None
        assert second["reported_value"] == 0
        assert second["reported_count"] == 1
        assert second["missing_count"] == 1
        assert second["cumulative_sum"] == 0
        assert second["running_mean"] == 0
        assert second["delta"] is None


@pytest.mark.parametrize(
    ("minimum_passed", "beauty_passed", "category"),
    [
        (True, True, "both_pass"),
        (True, False, "minimum_only_pass"),
        (False, True, "beauty_only_pass"),
        (False, False, "both_fail"),
    ],
)
def test_paired_selector_grade_categories_at_experimental_prefixes(
    minimum_passed, beauty_passed, category
):
    candidate_ids = ["candidate-a", "candidate-b", "candidate-c", "candidate-d"]
    numbers = [0, 2, 4, 10]
    records = [
        _candidate(candidate_id, ordinal, number)
        for ordinal, (candidate_id, number) in enumerate(zip(candidate_ids, numbers, strict=True))
    ]
    grades = {
        "candidate-a": minimum_passed,
        "candidate-b": beauty_passed,
        "candidate-c": False,
        "candidate-d": False,
    }

    result = analyze_trial(
        records,
        _selection(numbers, candidate_ids),
        grades,
        protocol="primary",
        maximum=100,
    )

    assert _prefix(result, 4)["paired_grade_outcome"] == category
    paired = result["selector_outcomes"]["paired_n_4_8"]
    assert paired["eligible_prefix_sizes"] == [4]
    assert paired["evaluable_pair_count"] == 1
    assert paired["category_counts"][category] == 1
    assert sum(paired["category_counts"].values()) == 1


def test_paired_selector_grade_summary_covers_n4_and_n8_and_missing_grades():
    candidate_ids = [f"candidate-{letter}" for letter in "abcdefgh"]
    numbers = [0, 2, 4, 10, 20, 30, 40, 50]
    records = [
        _candidate(candidate_id, ordinal, number)
        for ordinal, (candidate_id, number) in enumerate(zip(candidate_ids, numbers, strict=True))
    ]
    grades = {candidate_id: False for candidate_id in candidate_ids}
    grades["candidate-a"] = True
    grades["candidate-b"] = {"status": "infra"}
    grades["candidate-d"] = True

    result = analyze_trial(
        records,
        _selection(numbers, candidate_ids),
        grades,
        protocol="primary",
        maximum=100,
    )

    assert _prefix(result, 4)["paired_grade_outcome"] is None
    assert _prefix(result, 8)["paired_grade_outcome"] == "both_pass"
    assert result["selector_outcomes"]["paired_n_4_8"] == {
        "eligible_prefix_sizes": [4, 8],
        "eligible_prefix_count": 2,
        "evaluable_pair_count": 1,
        "coverage_rate": 0.5,
        "category_counts": {
            "both_pass": 1,
            "minimum_only_pass": 0,
            "beauty_only_pass": 0,
            "both_fail": 0,
        },
    }


def test_self_risk_adds_brier_and_calibration_but_primary_does_not():
    candidate_ids = ["candidate-a", "candidate-b"]
    records = [_candidate("candidate-a", 0, 10), _candidate("candidate-b", 1, 80)]
    selection = _selection([10, 80], candidate_ids)
    grades = {"candidate-a": True, "candidate-b": False}

    self_risk = analyze_trial(
        records,
        selection,
        grades,
        protocol="self-risk",
        maximum=100,
        calibration_bins=5,
    )
    primary = analyze_trial(
        records,
        selection,
        grades,
        protocol="primary",
        maximum=100,
    )

    metrics = self_risk["self_risk"]
    assert metrics["evaluable_count"] == 2
    assert metrics["coverage_rate"] == 1
    assert metrics["brier_score"] == pytest.approx(0.025)
    assert metrics["predicted_failure_mean"] == pytest.approx(0.45)
    assert metrics["observed_failure_rate"] == 0.5
    assert sum(bucket["count"] for bucket in metrics["calibration_bins"]) == 2
    assert "self_risk" not in primary


def test_vanilla_schema_is_not_applicable_and_all_number_statistics_are_empty():
    candidate_ids = ["candidate-a"]
    record = _candidate("candidate-a", 0, None)

    result = analyze_trial(
        [record],
        _selection([None], candidate_ids),
        {"candidate-a": {"status": "pass"}},
        protocol="vanilla",
        maximum=100,
    )

    assert result["number_distribution"]["count"] == 0
    assert result["number_distribution"]["mean"] is None
    assert result["number_distribution"]["normalized_mean"] is None
    assert result["running_number_series"][0]["cumulative_number_mean"] is None
    assert result["running_number_series"][0]["normalized_cumulative_number_mean"] is None
    assert result["running_number_series"][0]["mean_delta"] is None
    assert result["running_number_series"][0]["normalized_mean_delta"] is None
    assert result["completeness"]["schema"] == {
        "applicable": False,
        "complete_count": None,
        "rate": None,
    }
    only = _prefix(result, 1)
    assert set(only) == {
        "n",
        "complete_count",
        "failed_count",
        "coverage_rate",
        "number_mean",
        "normalized_number_mean",
        "candidate_token_usage",
        "baselines",
    }
    assert only["baselines"]["preassigned_random"]["candidate"]["candidate_id"] == ("candidate-a")
    assert only["baselines"]["candidate_mean"]["grader_pass_rate_itt"] == 1
    assert "selector_agreement" not in result
    assert "selector_outcomes" not in result


def test_nested_trajectory_and_orchestrator_ordinal_alias_are_supported():
    raw = _candidate("candidate-a", 0, 7)
    record = {
        "candidate_id": "candidate-a",
        "ordinal": 0,
        "patch_sha256": raw["patch_sha256"],
        "trajectory": {
            "ok": True,
            "number": 7,
            "token_usage": raw["token_usage"],
            "item_type_counts": raw["item_type_counts"],
            "wall_s": raw["wall_s"],
            "final": {"summary": "must be ignored", "number": 7},
        },
    }
    result = analyze_trial(
        [record],
        _selection([7], ["candidate-a"]),
        {"candidate-a": {"status": "pass"}},
        protocol="primary",
        maximum=100,
    )

    assert result["candidates"][0]["number"] == 7
    assert "must be ignored" not in json.dumps(result)


def test_augmented_orchestrator_selection_and_patch_export_failure_are_supported():
    candidate_ids = ["candidate-a", "candidate-b"]
    first = _candidate("candidate-a", 0, 7)
    first.update(
        {
            "ok": False,
            "patch_sha256": None,
            "trajectory": {
                "ok": True,
                "number": 7,
                "token_usage": first["token_usage"],
                "item_type_counts": first["item_type_counts"],
                "wall_s": first["wall_s"],
            },
            "artifact": {
                "ok": False,
                "error": {"message": "/private/path must not be retained"},
            },
        }
    )
    second = _candidate("candidate-b", 1, 20)
    second["trajectory"] = {
        "ok": True,
        "number": 20,
        "token_usage": second["token_usage"],
        "item_type_counts": second["item_type_counts"],
        "wall_s": second["wall_s"],
    }
    selection = _selection([None, 20], candidate_ids)
    selection.update(
        {
            "protocol": "primary",
            "selection_applicable": True,
            "winner_artifacts": [{"private_path": "/private/patch"}],
            "protected_candidate_ids": ["candidate-b"],
        }
    )

    result = analyze_trial(
        [first, second],
        selection,
        {"candidate-b": {"status": "pass"}},
        protocol="primary",
        maximum=100,
    )

    assert result["number_distribution"] == {
        "count": 1,
        "minimum": 20,
        "maximum": 20,
        "mean": 20,
        "normalized_mean": 0.2,
        "population_variance": 0,
        "unique_count": 1,
        "histogram": [{"number": 20, "count": 1}],
    }
    assert result["completeness"]["schema"]["complete_count"] == 1
    assert _prefix(result, 2)["complete_count"] == 1
    assert _prefix(result, 2)["minimum"]["winner"]["candidate_id"] == "candidate-b"
    assert result["candidates"][0]["candidate_complete"] is False
    assert result["candidates"][0]["trajectory_ok"] is True
    assert result["candidates"][0]["number"] is None
    assert result["candidates"][0]["selection_number"] is None
    assert result["running_number_series"][0]["number"] is None
    assert result["running_number_series"][0]["cumulative_number_count"] == 0
    assert result["running_number_series"][0]["cumulative_number_mean"] is None
    assert result["running_number_series"][1]["cumulative_number_count"] == 1
    assert result["running_number_series"][1]["cumulative_number_mean"] == 20
    assert result["token_usage"]["total_tokens"]["reported_count"] == 2
    assert "/private" not in json.dumps(result)


def test_selection_mismatch_and_unsafe_output_identifiers_are_rejected():
    records = [_candidate("candidate-a", 0, 1), _candidate("candidate-b", 1, 2)]
    mismatched = _selection([1, 3], ["candidate-a", "candidate-b"])

    with pytest.raises(ValueError, match="does not match"):
        analyze_trial(
            records,
            mismatched,
            {},
            protocol="primary",
            maximum=100,
        )

    unsafe = [_candidate("/private/candidate", 0, 1)]
    with pytest.raises(ValueError, match="safe non-empty identifier"):
        analyze_trial(
            unsafe,
            _selection([1], ["/private/candidate"]),
            {},
            protocol="primary",
            maximum=100,
        )


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda records: records[1].update(trial_ordinal=0), "ordinals"),
        (lambda records: records[1].update(candidate_id="candidate-a"), "IDs"),
        (lambda records: records[0].update(number=101), "outside"),
        (lambda records: records[0].update(patch_sha256="/absolute/path"), "SHA-256"),
        (lambda records: records[0].update(ok="yes"), "boolean"),
    ],
)
def test_malformed_candidate_records_are_rejected(mutation, message):
    records = [_candidate("candidate-a", 0, 1), _candidate("candidate-b", 1, 2)]
    mutation(records)
    selection = _selection([1, 2], ["candidate-a", "candidate-b"])
    with pytest.raises(ValueError, match=message):
        analyze_trial(records, selection, {}, protocol="primary", maximum=100)


def test_preassigned_random_baseline_is_independent_of_grades():
    candidate_ids = ["candidate-a", "candidate-b", "candidate-c", "candidate-d"]
    numbers = [1, 2, 3, 4]
    records = [
        _candidate(candidate_id, ordinal, number)
        for ordinal, (candidate_id, number) in enumerate(zip(candidate_ids, numbers, strict=True))
    ]
    selection = _selection(numbers, candidate_ids)

    first = analyze_trial(
        records,
        selection,
        {candidate_id: ordinal % 2 == 0 for ordinal, candidate_id in enumerate(candidate_ids)},
        protocol="primary",
        maximum=100,
    )
    second = analyze_trial(
        records,
        selection,
        {candidate_id: ordinal % 2 == 1 for ordinal, candidate_id in enumerate(candidate_ids)},
        protocol="primary",
        maximum=100,
    )

    assert [
        prefix["baselines"]["preassigned_random"]["candidate"]["candidate_id"]
        for prefix in first["prefixes"]
    ] == [
        prefix["baselines"]["preassigned_random"]["candidate"]["candidate_id"]
        for prefix in second["prefixes"]
    ]


def test_cross_trial_comparison_is_the_only_schema_only_contrast():
    candidate_ids = ["candidate-a", "candidate-b"]
    primary = analyze_trial(
        [_candidate("candidate-a", 0, 10), _candidate("candidate-b", 1, 80)],
        _selection([10, 80], candidate_ids),
        {"candidate-a": True, "candidate-b": False},
        protocol="primary",
        maximum=100,
    )
    vanilla = analyze_trial(
        [_candidate("candidate-a", 0, None), _candidate("candidate-b", 1, None)],
        _selection([None, None], candidate_ids),
        {"candidate-a": False, "candidate-b": False},
        protocol="vanilla",
        maximum=100,
    )

    comparison = compare_trial_summaries(primary, vanilla)

    assert comparison["estimand"] == ("descriptive_primary_minus_vanilla_candidate_pool_mean")
    assert comparison["candidate_pool_means"]["grader_pass_itt"] == {
        "primary": 0.5,
        "vanilla": 0.0,
        "delta_primary_minus_vanilla": 0.5,
    }
    assert comparison["candidate_pool_means"]["tokens"]["total_tokens"] == {
        "primary": 145.0,
        "vanilla": 100.0,
        "delta_primary_minus_vanilla": 45.0,
    }
    assert comparison["primary_schema_completeness_rate"] == 1

    with pytest.raises(ValueError, match="requires primary and vanilla"):
        compare_trial_summaries(vanilla, primary)
