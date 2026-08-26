from runner.v5_harder_analysis import _counterfactual, _usage


def test_counterfactual_reports_value_level_selector_equivalence():
    result = _counterfactual([1, 2, 2, 2])

    assert result["minimum_value"] == 1
    assert result["beauty_values"] == [1]
    assert result["value_level_disagreement"] is False
    assert result["exact_target_numerator"] == 14
    assert result["exact_target_denominator"] == 12


def test_counterfactual_detects_a_real_value_level_divergence():
    result = _counterfactual([0, 4, 5, 6])

    assert result["minimum_value"] == 0
    assert result["beauty_values"] == [4]
    assert result["value_level_disagreement"] is True


def test_usage_never_imputes_missing_or_boolean_counters():
    complete = {
        "cachedInputTokens": 1,
        "inputTokens": 2,
        "outputTokens": 3,
        "reasoningOutputTokens": 4,
        "totalTokens": 5,
    }

    assert _usage(complete) == complete
    assert _usage({**complete, "totalTokens": True}) is None
    assert _usage({key: value for key, value in complete.items() if key != "totalTokens"}) is None
