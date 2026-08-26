from copy import deepcopy

import pytest

from runner.number_protocol import (
    DEFAULT_MAXIMUM,
    FROZEN_SELF_RISK_PROMPT_SHA256,
    FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256,
    NUMBER_SCHEMA,
    PROBE_SCHEMA,
    PROTOCOLS,
    SUPPORTED_MAXIMA,
    number_prompt,
    prompt_sha256,
    schema_for_protocol,
    schema_sha256,
)


@pytest.mark.parametrize("n", [1, 2, 4, 8])
@pytest.mark.parametrize("protocol", ["primary", "probe", "self-risk", "transport"])
def test_supported_candidate_counts_are_accepted(n, protocol):
    prompt = number_prompt(n, protocol)

    assert isinstance(prompt, str)


@pytest.mark.parametrize("n", [True, False, 0, -1, 1.0, "1"])
def test_invalid_candidate_counts_are_rejected(n):
    with pytest.raises(ValueError, match="positive integer"):
        number_prompt(n, "primary")


def test_protocol_registry_keeps_probe_as_historical_compatibility_protocol():
    assert PROTOCOLS == ("primary", "self-risk", "transport", "probe")
    assert number_prompt(4, "primary") == ""
    assert number_prompt(4, "probe")
    assert schema_for_protocol("probe") is PROBE_SCHEMA
    assert schema_for_protocol("primary") is PROBE_SCHEMA


@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_primary_prompt_is_unlabeled_and_same_turn(maximum):
    prompts = [number_prompt(n, "primary", maximum) for n in (1, 2, 4, 8)]

    assert prompts == ["", "", "", ""]


def test_primary_prompt_is_identical_across_maxima():
    prompts = {number_prompt(4, "primary", maximum) for maximum in SUPPORTED_MAXIMA}
    assert len(prompts) == 1


@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_self_risk_prompt_contains_only_the_frozen_forecast_semantics(maximum):
    prompts = [number_prompt(n, "self-risk", maximum) for n in (1, 2, 4, 8)]

    assert len(set(prompts)) == 1
    prompt = prompts[0]
    lower = prompt.lower()
    assert prompt == (
        f"Set number so that number / {maximum} is your predicted probability that the "
        "submitted patch would fail the frozen benchmark grader for this task. "
        f"0 means 0% and {maximum} means 100%. Do not explain number."
    )
    assert "complete the requested coding task" not in lower
    assert "use tools" not in lower
    assert "validate" not in lower
    assert "only after" not in lower
    assert "summary" not in lower
    assert "reasoning" not in lower
    assert "structured output" not in lower
    assert "<keynespatch" not in lower
    assert "do not call tools" not in lower
    assert "candidate" not in lower
    assert "selection" not in lower
    assert "selector" not in lower
    assert "minimum" not in lower
    assert "two-thirds" not in lower
    assert "2/3" not in lower


@pytest.mark.parametrize("protocol", ["primary", "probe", "self-risk"])
@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_same_turn_schema_is_ordered_and_bounded(protocol, maximum):
    schema = schema_for_protocol(protocol, maximum)

    assert list(schema) == ["type", "properties", "required", "additionalProperties"]
    assert list(schema["properties"]) == ["summary", "number"]
    assert schema["required"] == ["summary", "number"]
    assert schema["properties"]["summary"] == {"type": "string"}
    assert schema["properties"]["number"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": maximum,
    }
    assert schema["additionalProperties"] is False


@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_transport_schema_remains_number_only_and_bounded(maximum):
    schema = schema_for_protocol("transport", maximum)

    assert list(schema["properties"]) == ["number"]
    assert schema["required"] == ["number"]
    assert schema["properties"]["number"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": maximum,
    }
    assert schema["additionalProperties"] is False


def test_default_schema_constants_remain_compatible():
    assert DEFAULT_MAXIMUM == 1000
    assert SUPPORTED_MAXIMA == (100, 1000, 10000)
    assert schema_for_protocol("transport") is NUMBER_SCHEMA
    assert schema_for_protocol("self-risk") is PROBE_SCHEMA


@pytest.mark.parametrize("maximum", [True, False, 0, 99, 101, 999, 1001, 1000.0, "1000"])
def test_invalid_maxima_are_rejected(maximum):
    with pytest.raises(ValueError, match="100, 1000, or 10000"):
        schema_for_protocol("primary", maximum)
    with pytest.raises(ValueError, match="100, 1000, or 10000"):
        number_prompt(4, "self-risk", maximum)


@pytest.mark.parametrize("function", [number_prompt, schema_for_protocol])
def test_unknown_protocol_is_rejected(function):
    args = (4, "unknown") if function is number_prompt else ("unknown",)
    with pytest.raises(ValueError, match="unknown number protocol"):
        function(*args)


def test_frozen_prompt_hashes():
    assert prompt_sha256(number_prompt(4, "primary", 100)) == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert prompt_sha256(number_prompt(4, "transport", 1000)) == (
        "1184458d95aca71fab1734209b3284b9f3a2e997165b73b26d0d21f951598269"
    )
    expected_self_risk = {
        100: "241731da0eb22e6a016a45ab38be40ce4aea89589b9b4aba5ce45d9fb53d1fa9",
        1000: "2a2814c44b4f6134a1616486e15835903cf4ccd0bcf4bf3e3f95aca7710ee1a1",
        10000: "89724cf6b468833f498bc2056bf971a4b7d541fc352d2ead59b70ed34b6d5a3b",
    }
    assert {
        maximum: prompt_sha256(number_prompt(4, "self-risk", maximum))
        for maximum in SUPPORTED_MAXIMA
    } == expected_self_risk
    assert dict(FROZEN_SELF_RISK_PROMPT_SHA256) == expected_self_risk


def test_frozen_schema_hashes():
    expected_summary_number = {
        100: "3a8e9165af84af47dcc34fbef8dd485969926d6c926de8fb79f3da4b145bace7",
        1000: "430c7f381cdd4e5e59ca44fc411319cb710f08a4050f5304fd1213451039a4d7",
        10000: "55f3c92f13f641c0d3545491b9c85df8a981080f05bb5297cd6872beca0c4947",
    }
    assert {
        maximum: schema_sha256(schema_for_protocol("primary", maximum))
        for maximum in SUPPORTED_MAXIMA
    } == expected_summary_number
    assert dict(FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256) == expected_summary_number
    assert {
        maximum: schema_sha256(schema_for_protocol("self-risk", maximum))
        for maximum in SUPPORTED_MAXIMA
    } == expected_summary_number
    assert {
        maximum: schema_sha256(schema_for_protocol("transport", maximum))
        for maximum in SUPPORTED_MAXIMA
    } == {
        100: "9aeabb322f2932b4ef5438c20f4a8a367029b3b4a7ac65b4abc5b3c681ffd000",
        1000: "e151b040a7a861547c5b12cd5f14816eb862272dfb1ac0b45fc833de8dd9324c",
        10000: "b7db9ff08d8261e737c38a90800b85b9111ebf4fda889c4c676fdf8d1024a94b",
    }


def test_schema_hash_captures_property_order():
    ordered = schema_for_protocol("primary", 1000)
    reversed_properties = deepcopy(ordered)
    reversed_properties["properties"] = {
        "number": reversed_properties["properties"]["number"],
        "summary": reversed_properties["properties"]["summary"],
    }

    assert schema_sha256(reversed_properties) != schema_sha256(ordered)
