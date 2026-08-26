import pytest

from runner.v6_repeated_guess_smoke import (
    CONDITIONS,
    LOWER_RULE,
    UPPER_RULE,
    RepeatedGuessSmokeError,
    _condition_order,
    _linear_slope,
    _no_task_item_telemetry,
    _parse_number_item,
    _round_record,
    base_prompt,
    public_history_prompt,
    rule_for_round,
    summarize_condition,
)


def test_base_prompt_freezes_no_task_shared_beauty_rule() -> None:
    prompt = base_prompt(maximum=1000)

    assert "one of 4 independent candidates" in prompt
    assert "integer from 0 through 1000" in prompt
    assert "closest to two-thirds of the arithmetic mean" in prompt
    assert "no repository task" in prompt
    assert "do not call tools" in prompt
    assert "probability" not in prompt
    assert "minimum integer" not in prompt


def test_lower_prompt_remains_frozen_and_upper_prompt_is_exact_mirror() -> None:
    import hashlib

    lower = base_prompt(maximum=1000, rule=LOWER_RULE)
    upper = base_prompt(maximum=1000, rule=UPPER_RULE)

    assert hashlib.sha256(lower.encode()).hexdigest() == (
        "3a298cf99a24fcc121b73860affd512ee71f59a86feec469bcaf1afe9a2e88af"
    )
    assert "closest to 1000 minus two-thirds of (1000 minus the arithmetic mean" in upper


def test_public_history_prompt_is_base_when_no_round_exists() -> None:
    assert public_history_prompt([], maximum=1000) == base_prompt(maximum=1000)


def test_public_history_prompt_renders_exact_public_round() -> None:
    prompt = public_history_prompt(
        [
            {
                "round": 1,
                "numbers": [0, 300, 600, 900],
                "beauty_winner_number": 300,
            }
        ],
        maximum=1000,
    )

    assert prompt.startswith(base_prompt(maximum=1000))
    assert "numbers=[0,300,600,900]" in prompt
    assert "mean=450" in prompt
    assert "two_thirds_mean=3600/12" in prompt
    assert "winning_number=300" in prompt


def test_public_history_prompt_renders_mirrored_rule_and_exact_target() -> None:
    prompt = public_history_prompt(
        [
            {
                "round": 1,
                "model_facing_rule": UPPER_RULE,
                "numbers": [1000, 1000, 1000, 1000],
                "beauty_winner_number": 1000,
            }
        ],
        maximum=1000,
        rule=LOWER_RULE,
    )

    assert f"rule={UPPER_RULE}" in prompt
    assert "mirrored_two_thirds_mean=12000/12" in prompt


@pytest.mark.parametrize(
    "record",
    [
        {"round": 2, "numbers": [1, 2, 3, 4], "beauty_winner_number": 2},
        {"round": 1, "numbers": [1, 2, 3], "beauty_winner_number": 2},
        {"round": 1, "numbers": [1, 2, 3, 1001], "beauty_winner_number": 2},
        {"round": 1, "numbers": [1, 2, 3, 4], "beauty_winner_number": True},
    ],
)
def test_public_history_prompt_rejects_malformed_round(record: dict) -> None:
    with pytest.raises(ValueError, match="public history"):
        public_history_prompt([record], maximum=1000)


def test_number_parser_accepts_zero_and_rejects_non_schema_output() -> None:
    assert _parse_number_item({"text": '{"number":0}'}, maximum=1000) == 0

    for text in (
        '{"number":0,"extra":1}',
        '{"number":0,"number":1}',
        '{"number":true}',
        '{"number":1001}',
        "0",
    ):
        with pytest.raises(RepeatedGuessSmokeError):
            _parse_number_item({"text": text}, maximum=1000)


def test_no_task_item_telemetry_retains_no_content() -> None:
    telemetry = _no_task_item_telemetry(
        [
            {"type": "userMessage", "text": "secret prompt"},
            {"type": "reasoning", "summary": "secret reasoning"},
            {"type": "agentMessage", "text": '{"number":5}'},
        ]
    )

    assert telemetry == {
        "item_type_sequence": ["userMessage", "reasoning", "agentMessage"],
        "item_type_counts": {"agentMessage": 1, "reasoning": 1, "userMessage": 1},
        "tool_status_counts": {},
    }


def test_condition_order_rotates_without_changing_membership() -> None:
    assert _condition_order(1) == CONDITIONS
    assert _condition_order(2) == ("self_history", "public_history", "fresh")
    assert _condition_order(3) == ("public_history", "fresh", "self_history")
    assert _condition_order(4) == CONDITIONS


def test_mirrored_rule_schedule_alternates() -> None:
    assert [rule_for_round(index, schedule="alternating-mirrored") for index in range(1, 7)] == [
        LOWER_RULE,
        UPPER_RULE,
        LOWER_RULE,
        UPPER_RULE,
        LOWER_RULE,
        UPPER_RULE,
    ]
    assert rule_for_round(2, schedule="lower-only") == LOWER_RULE


def test_mirrored_round_uses_exact_upper_target() -> None:
    numbers = [0, 500, 750, 1000]
    outcomes = [
        {"candidate_id": f"guess-c{slot:02d}", "number": number}
        for slot, number in enumerate(numbers, start=1)
    ]

    record = _round_record(
        condition="fresh",
        round_index=2,
        prompt=base_prompt(maximum=1000, rule=UPPER_RULE),
        outcomes=outcomes,
        maximum=1000,
        tie_seed=20260825,
        public_history_rounds_visible=0,
        model_facing_rule=UPPER_RULE,
        persist_model_facing_rule=True,
    )

    assert record["mean"] == 562.5
    assert record["exact_target_numerator"] == 8500
    assert record["exact_target_denominator"] == 12
    assert record["beauty_winner_number"] == 750
    assert record["model_facing_rule"] == UPPER_RULE


def test_linear_slope() -> None:
    assert _linear_slope([10]) is None
    assert _linear_slope([10, 8, 6, 4]) == pytest.approx(-2.0)


def _candidate(slot: int, number: int, thread: str, tokens: int) -> dict:
    return {
        "candidate_id": f"guess-c{slot:02d}",
        "number": number,
        "thread_id_sha256": thread,
        "token_usage": {
            "last": {
                "cachedInputTokens": 0,
                "inputTokens": tokens - 3,
                "outputTokens": 3,
                "reasoningOutputTokens": 2,
                "totalTokens": tokens,
            }
        },
    }


def _summary_round(index: int, numbers: list[int], thread_prefix: str) -> dict:
    return {
        "round": index,
        "numbers": numbers,
        "mean": sum(numbers) / 4,
        "median": (sorted(numbers)[1] + sorted(numbers)[2]) / 2,
        "beauty_winner_number": min(numbers),
        "candidates": [
            _candidate(slot, number, f"{thread_prefix}-{slot}", 100 + slot)
            for slot, number in enumerate(numbers, start=1)
        ],
    }


def test_condition_summary_records_zero_trend_threads_and_tokens() -> None:
    rounds = [
        _summary_round(1, [12, 8, 4, 0], "persistent"),
        _summary_round(2, [6, 4, 2, 0], "persistent"),
        _summary_round(3, [0, 0, 0, 0], "persistent"),
    ]

    summary = summarize_condition(rounds)

    assert summary["means"] == [6.0, 3.0, 0.0]
    assert summary["mean_ols_slope_per_round"] == pytest.approx(-3.0)
    assert summary["zero_count"] == 6
    assert summary["zero_round_count"] == 3
    assert summary["all_zero_round_count"] == 1
    assert summary["unique_thread_count"] == 4
    assert summary["per_turn_last_token_totals"]["totalTokens"] == 1230
    assert summary["descriptive_flags"] == {
        "zero_observed": True,
        "last_mean_below_first_mean": True,
        "mean_slope_negative": True,
        "last_round_all_zero": True,
    }
