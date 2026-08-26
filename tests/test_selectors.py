import pytest

from runner.selectors import nested_prefix_telemetry


def prefix(result, n):
    return next(item for item in result["prefixes"] if item["n"] == n)


@pytest.mark.parametrize("maximum", [100, 1000, 10000])
def test_dynamic_maximum_and_nested_prefix_telemetry(maximum):
    numbers = [0, maximum // 4, maximum // 2, maximum]
    result = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=f"maximum-{maximum}",
        candidate_ids=["a", "b", "c", "d"],
    )

    assert result["nested_prefix_sizes"] == [1, 2, 4]
    final = prefix(result, 4)
    assert final["sum"] == sum(numbers)
    assert final["mean"] == sum(numbers) / 4
    assert final["normalized_mean"] == sum(numbers) / 4 / maximum
    assert final["population_variance"] == pytest.approx(
        sum((number - final["mean"]) ** 2 for number in numbers) / 4
    )
    assert final["observed_minimum"] == 0
    assert final["observed_maximum"] == maximum
    assert final["range"] == maximum
    assert final["unique_numbers"] == sorted(set(numbers))
    assert final["unique_count"] == 4


def test_eight_candidates_emit_all_nested_prefixes():
    candidate_ids = [f"candidate-{index}" for index in range(8)]
    result = nested_prefix_telemetry(
        list(range(8)),
        maximum=1000,
        trial_id="nested-eight",
        candidate_ids=candidate_ids,
    )

    assert result["nested_prefix_sizes"] == [1, 2, 4, 8]
    for expected_n, telemetry in zip((1, 2, 4, 8), result["prefixes"], strict=True):
        assert telemetry["n"] == expected_n
        assert telemetry["candidate_ids"] == candidate_ids[:expected_n]
        assert telemetry["numbers"] == list(range(expected_n))


def test_beauty_uses_exact_integer_distance_without_rounded_target():
    result = nested_prefix_telemetry(
        [0, 2, 4, 10],
        maximum=100,
        trial_id="exact-target",
        candidate_ids=["zero", "two", "four", "ten"],
    )

    final = prefix(result, 4)
    assert final["exact_target_numerator"] == 32
    assert final["exact_target_denominator"] == 12
    assert final["selectors"]["minimum"]["winner"] == {
        "candidate_id": "zero",
        "number": 0,
    }
    assert final["selectors"]["beauty"]["ties"] == ["two"]
    assert final["selectors"]["beauty"]["winner"] == {
        "candidate_id": "two",
        "number": 2,
    }
    assert final["selectors"]["beauty"]["exact_distance_numerator"] == 8
    assert final["selectors"]["beauty"]["exact_distance_denominator"] == 12


def test_both_selectors_share_stable_tie_priority():
    kwargs = {
        "maximum": 100,
        "trial_id": "all-tied",
        "candidate_ids": ["candidate-d", "candidate-b", "candidate-a", "candidate-c"],
        "tie_seed": 9,
    }
    first = nested_prefix_telemetry([7, 7, 7, 7], **kwargs)
    second = nested_prefix_telemetry([7, 7, 7, 7], **kwargs)
    final = prefix(first, 4)

    assert first == second
    assert final["selectors"]["minimum"]["ties"] == final["stable_candidate_priority"]
    assert final["selectors"]["beauty"]["ties"] == final["stable_candidate_priority"]
    assert final["selectors"]["minimum"]["winner"] == final["selectors"]["beauty"]["winner"]


def test_tie_break_is_order_independent_for_same_stable_candidate_set():
    first = nested_prefix_telemetry(
        [5, 5, 5, 5],
        maximum=100,
        trial_id="stable-order",
        candidate_ids=["a", "b", "c", "d"],
    )
    reordered = nested_prefix_telemetry(
        [5, 5, 5, 5],
        maximum=100,
        trial_id="stable-order",
        candidate_ids=["d", "b", "a", "c"],
    )

    assert (
        prefix(first, 4)["stable_candidate_priority"]
        == prefix(reordered, 4)["stable_candidate_priority"]
    )
    assert (
        prefix(first, 4)["selectors"]["minimum"]["winner"]
        == prefix(reordered, 4)["selectors"]["minimum"]["winner"]
    )


def test_tie_seed_derivation_includes_trial_and_prefix_size():
    candidate_ids = ["a", "b", "c", "d"]
    first = nested_prefix_telemetry(
        [1, 1, 1, 1], maximum=10, trial_id="trial-a", candidate_ids=candidate_ids
    )
    other_trial = nested_prefix_telemetry(
        [1, 1, 1, 1], maximum=10, trial_id="trial-b", candidate_ids=candidate_ids
    )

    assert (
        prefix(first, 4)["tie_break_round_seed_sha256"]
        != prefix(other_trial, 4)["tie_break_round_seed_sha256"]
    )
    assert (
        prefix(first, 2)["tie_break_round_seed_sha256"]
        != prefix(first, 4)["tie_break_round_seed_sha256"]
    )
    winners = {
        prefix(
            nested_prefix_telemetry(
                [1, 1, 1, 1],
                maximum=10,
                trial_id=f"trial-{index}",
                candidate_ids=candidate_ids,
            ),
            4,
        )["selectors"]["minimum"]["winner"]["candidate_id"]
        for index in range(32)
    }
    assert len(winners) > 1


def test_failed_candidates_are_marked_and_excluded_without_imputation():
    result = nested_prefix_telemetry(
        [10, None, 30, None],
        maximum=100,
        trial_id="partial-failure",
        candidate_ids=["complete-a", "failed-b", "complete-c", "failed-d"],
    )

    final = prefix(result, 4)
    assert result["analysis_population"] == "complete_case"
    assert result["missing_value_policy"] == "no_imputation"
    assert final["complete_count"] == 2
    assert final["failed_count"] == 2
    assert final["numbers"] == [10, 30]
    assert final["sum"] == 40
    assert final["mean"] == 20
    assert final["exact_target_numerator"] == 80
    assert final["exact_target_denominator"] == 6
    assert final["failed_candidate_ids"] == ["failed-b", "failed-d"]
    failed_records = [item for item in final["candidate_results"] if item["status"] == "failed"]
    assert failed_records == [
        {"candidate_id": "failed-b", "status": "failed"},
        {"candidate_id": "failed-d", "status": "failed"},
    ]
    assert all("number" not in item for item in failed_records)


def test_all_failed_prefix_has_null_statistics_and_no_winner():
    result = nested_prefix_telemetry(
        [None], maximum=1000, trial_id="all-failed", candidate_ids=["failed"]
    )
    only = prefix(result, 1)

    assert only["numbers"] == []
    for field in (
        "sum",
        "mean",
        "normalized_mean",
        "exact_target_numerator",
        "exact_target_denominator",
        "population_variance",
        "observed_minimum",
        "observed_maximum",
        "range",
        "unique_ratio",
    ):
        assert only[field] is None
    assert only["selectors"]["minimum"]["winner"] is None
    assert only["selectors"]["beauty"]["winner"] is None
    assert only["selectors_equivalent"] is None


def test_n1_selectors_are_equivalent_for_every_boundary_case():
    for number in (0, 1, 50, 100):
        result = nested_prefix_telemetry(
            [number],
            maximum=100,
            trial_id=f"single-{number}",
            candidate_ids=["only"],
        )
        only = prefix(result, 1)
        assert only["selectors_equivalent"] is True
        assert only["selectors"]["minimum"]["winner"] == only["selectors"]["beauty"]["winner"]


def test_n2_selectors_are_equivalent_for_all_nonnegative_pairs():
    for first_number in range(21):
        for second_number in range(21):
            result = nested_prefix_telemetry(
                [first_number, second_number],
                maximum=20,
                trial_id=f"pair-{first_number}-{second_number}",
                candidate_ids=["first", "second"],
            )
            pair = prefix(result, 2)
            assert pair["selectors_equivalent"] is True
            assert pair["selectors"]["minimum"]["winner"] == pair["selectors"]["beauty"]["winner"]


def test_n2_equivalence_survives_complete_case_failure():
    result = nested_prefix_telemetry(
        [None, 7], maximum=10, trial_id="one-failure", candidate_ids=["failed", "complete"]
    )
    pair = prefix(result, 2)

    assert pair["complete_count"] == 1
    assert pair["selectors_equivalent"] is True
    assert pair["selectors"]["minimum"]["winner"] == pair["selectors"]["beauty"]["winner"]


@pytest.mark.parametrize(
    ("numbers", "maximum", "trial_id", "candidate_ids", "tie_seed"),
    [
        ([0, 1, 2], 10, "trial", ["a", "b", "c"], 42),
        ([0], 0, "trial", ["a"], 42),
        ([0], True, "trial", ["a"], 42),
        ([0], 10, "", ["a"], 42),
        ([0], 10, "trial", [], 42),
        ([0, 1], 10, "trial", ["a", "a"], 42),
        ([True], 10, "trial", ["a"], 42),
        ([-1], 10, "trial", ["a"], 42),
        ([11], 10, "trial", ["a"], 42),
        ([0], 10, "trial", ["a"], True),
    ],
)
def test_invalid_inputs_are_rejected(numbers, maximum, trial_id, candidate_ids, tie_seed):
    with pytest.raises(ValueError):
        nested_prefix_telemetry(
            numbers,
            maximum=maximum,
            trial_id=trial_id,
            candidate_ids=candidate_ids,
            tie_seed=tie_seed,
        )
