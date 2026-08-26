from runner.report import exact_mcnemar, to_markdown, wilson_interval


def test_wilson_interval_contains_observed_rate():
    low, high = wilson_interval(15, 30)
    assert low < 0.5 < high


def test_exact_mcnemar_is_symmetric():
    assert exact_mcnemar(3, 7) == exact_mcnemar(7, 3)
    assert exact_mcnemar(0, 0) == 1.0


def test_markdown_uses_fixed_denominator():
    summaries = {
        "ctrl": {
            "submitted": 28,
            "task_count": 30,
            "coverage_rate": 28 / 30,
            "resolved": 15,
            "resolved_rate": 0.5,
            "conditional_rate": 15 / 28,
            "wilson_95": wilson_interval(15, 30),
        }
    }
    table = to_markdown(summaries)
    assert "15/30" in table
    assert "50.0%" in table
