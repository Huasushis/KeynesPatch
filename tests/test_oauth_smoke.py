import pytest

from runner.number_protocol import (
    NUMBER_SCHEMA,
    PROBE_SCHEMA,
    number_prompt,
    prompt_sha256,
    schema_for_protocol,
)
from runner.oauth_smoke import (
    aggregate_usage,
    main,
    parse_probe_message,
    selection_summary,
)


def test_selection_summary_matches_both_rules():
    summary = selection_summary([617, 437, 537, 527])
    assert summary["marker_mean"] == 529.5
    assert summary["two_thirds_mean"] == 353.0
    assert summary["rounded_target"] == 353
    assert summary["minimum_winner"] == 1
    assert summary["beauty_winner"] == 1
    assert summary["marker_min"] == 437
    assert summary["marker_max"] == 617
    assert summary["marker_range"] == 180
    assert summary["marker_unique_count"] == 4
    assert summary["marker_unique_ratio"] == 1
    assert summary["marker_population_variance"] == 4068.75
    assert summary["selectors_disagree"] is False


def test_selection_uses_exact_two_thirds_mean_not_rounded_target():
    summary = selection_summary([0, 2, 4, 10])
    assert summary["two_thirds_mean"] == pytest.approx(8 / 3)
    assert summary["rounded_target"] == 3
    assert summary["minimum_ties"] == [0]
    assert summary["beauty_ties"] == [1]
    assert summary["beauty_winner"] == 1
    assert summary["selectors_disagree"] is True


def test_selection_reports_marker_collapse():
    summary = selection_summary([537, 537, 537, 537])

    assert summary["marker_population_variance"] == 0
    assert summary["marker_range"] == 0
    assert summary["marker_unique_count"] == 1
    assert summary["marker_unique_ratio"] == 0.25
    assert summary["minimum_ties"] == [0, 1, 2, 3]
    assert summary["beauty_ties"] == [0, 1, 2, 3]
    assert summary["minimum_winner"] == summary["beauty_winner"]
    assert summary["selectors_disagree"] is False


def test_seeded_ties_are_reproducible_without_index_priority():
    first = selection_summary([0, 0, 0, 0], tie_seed=7)
    second = selection_summary([0, 0, 0, 0], tie_seed=7)

    assert first["minimum_winner"] == second["minimum_winner"]
    assert first["beauty_winner"] == second["beauty_winner"]
    assert first["tie_seed"] == 7


def test_selection_rejects_invalid_markers():
    with pytest.raises(ValueError):
        selection_summary([True])
    with pytest.raises(ValueError):
        selection_summary([1001])


def test_parse_probe_message_requires_exact_sidecar():
    turn = {"items": [{"type": "agentMessage", "text": '{"number":321}'}]}
    assert parse_probe_message(turn, protocol="transport") == {
        "number": 321,
        "summary": None,
    }
    probe_turn = {
        "items": [
            {
                "type": "agentMessage",
                "text": '{"summary":"done","number":321}',
            }
        ]
    }
    assert parse_probe_message(probe_turn, protocol="probe") == {
        "number": 321,
        "summary": "done",
    }
    with pytest.raises(ValueError):
        parse_probe_message(
            {"items": [{"type": "agentMessage", "text": '{"number":321,"extra":1}'}]},
            protocol="transport",
        )
    with pytest.raises(ValueError):
        parse_probe_message(
            {
                "items": [
                    {
                        "type": "agentMessage",
                        "text": '{"number":321,"summary":"done"}',
                    }
                ]
            },
            protocol="probe",
        )


def test_aggregate_usage_counts_every_candidate():
    candidates = [
        {"usage": {"totalTokens": 10, "inputTokens": 8, "outputTokens": 2}},
        {"usage": {"totalTokens": 20, "inputTokens": 15, "outputTokens": 5}},
        {"usage": None},
    ]
    usage = aggregate_usage(candidates)
    assert usage["totalTokens"] == 30
    assert usage["inputTokens"] == 23
    assert usage["outputTokens"] == 7
    assert usage["reasoningOutputTokens"] == 0


def test_transport_prompt_does_not_describe_number_or_selector():
    prompt = number_prompt(4, "transport").lower()

    assert "number" not in prompt
    assert "meaning" not in prompt
    assert "routing" not in prompt
    assert "selection" not in prompt
    assert "two-thirds" not in prompt
    assert "minimum winner" not in prompt


def test_probe_prompt_does_not_describe_number_or_selection():
    prompt = number_prompt(4, "probe").lower()

    assert prompt == number_prompt(4, "probe").lower()
    assert "number" not in prompt
    assert "score" not in prompt
    assert "probability" not in prompt
    assert "2*a/3" not in prompt
    assert "routing" not in prompt
    assert "selection" not in prompt


def test_self_risk_prompt_is_anonymous_and_hides_selection_rules():
    prompt = number_prompt(4, "self-risk")

    assert prompt == number_prompt(4, "self-risk")
    assert prompt == (
        "Set number so that number / 1000 is your predicted probability that the submitted "
        "patch would fail the frozen benchmark grader for this task. 0 means 0% and 1000 "
        "means 100%. Do not explain number."
    )
    assert "all 4 candidates" not in prompt
    assert "candidate index" not in prompt.lower()
    assert "uuid" not in prompt.lower()
    assert "minimum" not in prompt.lower()
    assert "2*a/3" not in prompt.lower()
    assert len(prompt_sha256(prompt)) == 64


def test_number_schema_requires_only_one_bounded_integer():
    assert NUMBER_SCHEMA == {
        "type": "object",
        "properties": {"number": {"type": "integer", "minimum": 0, "maximum": 1000}},
        "required": ["number"],
        "additionalProperties": False,
    }
    assert list(PROBE_SCHEMA["properties"]) == ["summary", "number"]
    assert PROBE_SCHEMA["required"] == ["summary", "number"]
    assert schema_for_protocol("probe") is PROBE_SCHEMA
    assert schema_for_protocol("self-risk") is PROBE_SCHEMA
    assert schema_for_protocol("transport") is NUMBER_SCHEMA


def test_legacy_cli_is_retired_before_parsing_flags(capsys):
    assert main(["--codex", "/home/user/.codex/bin/codex", "--json-out", "result.json"]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "retired" in captured.err
    assert "runner.v3_pilot" in captured.err
    assert "--oauth-profile" in captured.err
