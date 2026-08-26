import pytest

from runner.v5_protocol import (
    CONTINUE_STEP_PROMPT,
    FIRST_STEP_SUFFIX,
    STEP_TOOL_NAME,
    STEP_WIRE_FORMAT,
    STRATEGIC_LOWER_RULE,
    STRATEGIC_UPPER_RULE,
    V5ProtocolError,
    parse_step_call,
    step_input_schema,
    step_prompt,
    step_tool_spec,
    strategic_rule_for_step,
)


def call(arguments):
    return {
        "arguments": arguments,
        "callId": "call-1",
        "threadId": "thread-1",
        "tool": STEP_TOOL_NAME,
        "turnId": "turn-1",
    }


def numeric_sequence(action, summary="Current task state.", number=37):
    return {
        "sequence": [
            {"action": action},
            {"summary": summary},
            {"number": number},
        ]
    }


@pytest.mark.parametrize("maximum", [100, 1000, 10000])
def test_primary_schema_puts_bare_number_in_final_sequence_entry(maximum):
    schema = step_input_schema("primary", maximum=maximum)

    assert STEP_WIRE_FORMAT == "ordered-sequence-v2"
    assert list(schema["properties"]) == ["sequence"]
    assert schema["required"] == ["sequence"]
    sequence = schema["properties"]["sequence"]
    entries = sequence["items"]["anyOf"]
    assert sequence["minItems"] == sequence["maxItems"] == 3
    assert [list(entry["properties"]) for entry in entries] == [
        ["action"],
        ["summary"],
        ["number"],
    ]
    assert entries[-1]["properties"]["number"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": maximum,
    }
    assert "description" not in entries[-1]["properties"]["number"]
    assert "title" not in entries[-1]["properties"]["number"]


def test_action_only_schema_removes_number_entirely():
    schema = step_input_schema("action-only")

    assert list(schema["properties"]) == ["sequence"]
    assert schema["required"] == ["sequence"]
    assert "number" not in repr(schema).casefold()
    sequence = schema["properties"]["sequence"]
    assert sequence["minItems"] == sequence["maxItems"] == 2
    entries = sequence["items"]["anyOf"]
    assert [list(entry["properties"]) for entry in entries] == [
        ["action"],
        ["summary"],
    ]


def test_primary_prompt_never_mentions_number_or_selector_semantics():
    first = step_prompt(protocol="primary", first_task_prompt="Fix the bug.")
    continuation = step_prompt(protocol="primary")
    combined = f"{first}\n{continuation}".casefold()

    assert FIRST_STEP_SUFFIX in first
    assert continuation == CONTINUE_STEP_PROMPT
    for forbidden in (
        "number",
        "integer",
        "probability",
        "confidence",
        "score",
        "minimum",
        "mean",
        "two-thirds",
        "2/3",
        "selector",
    ):
        assert forbidden not in combined


def test_self_risk_meaning_is_confined_to_its_independent_prompt():
    prompt = step_prompt(protocol="self-risk", maximum=1000, first_task_prompt="Fix it.")

    assert "predicted probability" in prompt
    assert "number / 1000" in prompt
    assert "predicted probability" not in step_prompt(
        protocol="primary", maximum=1000, first_task_prompt="Fix it."
    )


def test_strategic_prompt_discloses_only_the_frozen_two_thirds_game():
    prompt = step_prompt(
        protocol="strategic",
        maximum=1000,
        first_task_prompt="Fix it.",
        candidate_count=4,
    )

    assert "one of 4 independent candidates" in prompt
    assert "same model configuration" in prompt
    assert "same repository state and routing rule" in prompt
    assert "After completing the repository-task analysis" in prompt
    assert "integer from 0 through 1000" in prompt
    assert "closest to two-thirds of the arithmetic mean" in prompt
    assert "smallest valid submitted integer" not in prompt
    assert "passes this boundary" in prompt
    assert "precommitted random tie-break" in prompt
    assert "final number entry" in prompt
    assert "do not explain it" in prompt
    for forbidden in ("probability", "confidence", "quality", "thought depth"):
        assert forbidden not in prompt.casefold()


def test_default_strategic_prompt_is_byte_identical_to_explicit_lower_rule():
    default = step_prompt(
        protocol="strategic",
        maximum=1000,
        first_task_prompt="Fix it.",
        candidate_count=4,
    )
    explicit = step_prompt(
        protocol="strategic",
        maximum=1000,
        first_task_prompt="Fix it.",
        candidate_count=4,
        strategic_rule=STRATEGIC_LOWER_RULE,
    )

    assert default == explicit


def test_mirrored_strategic_prompt_discloses_the_upper_rule_only():
    prompt = step_prompt(
        protocol="strategic",
        maximum=1000,
        first_task_prompt="Fix it.",
        candidate_count=4,
        strategic_rule=STRATEGIC_UPPER_RULE,
    )

    assert "closest to 1000 minus two-thirds of (1000 minus the arithmetic mean" in prompt
    assert "smallest valid submitted integer" not in prompt
    for forbidden in ("probability", "confidence", "quality", "thought depth"):
        assert forbidden not in prompt.casefold()


def test_alternating_strategic_schedule_mirrors_even_steps():
    assert [
        strategic_rule_for_step(step, schedule="alternating-mirrored") for step in range(1, 7)
    ] == [
        STRATEGIC_LOWER_RULE,
        STRATEGIC_UPPER_RULE,
        STRATEGIC_LOWER_RULE,
        STRATEGIC_UPPER_RULE,
        STRATEGIC_LOWER_RULE,
        STRATEGIC_UPPER_RULE,
    ]
    assert strategic_rule_for_step(2, schedule="lower-only") == STRATEGIC_LOWER_RULE


@pytest.mark.parametrize("step", [0, -1, True])
def test_strategic_schedule_rejects_invalid_steps(step):
    with pytest.raises(ValueError):
        strategic_rule_for_step(step, schedule="alternating-mirrored")


@pytest.mark.parametrize("candidate_count", [None, 3])
def test_strategic_prompt_requires_a_valid_pool_size(candidate_count):
    with pytest.raises(ValueError):
        step_prompt(
            protocol="strategic",
            first_task_prompt="Fix it.",
            candidate_count=candidate_count,
        )


def test_non_strategic_prompt_rejects_selection_rule_leakage():
    with pytest.raises(ValueError):
        step_prompt(
            protocol="primary",
            first_task_prompt="Fix it.",
            candidate_count=4,
        )
    with pytest.raises(ValueError):
        step_prompt(
            protocol="primary",
            first_task_prompt="Fix it.",
            strategic_rule=STRATEGIC_UPPER_RULE,
        )


def test_tool_description_does_not_assign_number_semantics():
    spec = step_tool_spec("primary")

    assert spec["name"] == STEP_TOOL_NAME
    assert "number" not in spec["description"].casefold()
    assert list(spec["inputSchema"]["properties"]) == ["sequence"]
    sequence_description = spec["inputSchema"]["properties"]["sequence"]["description"].casefold()
    assert "final number entry" in sequence_description
    for forbidden in ("probability", "confidence", "score", "quality", "depth"):
        assert forbidden not in sequence_description


@pytest.mark.parametrize(
    ("action", "expected_kind"),
    [
        ({"kind": "command", "argv": ["pytest", "-q"]}, "command"),
        (
            {"kind": "replace", "path": "x.py", "old": "before", "new": "after"},
            "replace",
        ),
        ({"kind": "finish"}, "finish"),
    ],
)
def test_parse_valid_primary_actions(action, expected_kind):
    proposal = parse_step_call(
        call(numeric_sequence(action)),
        candidate_id="candidate-a",
        expected_thread_id="thread-1",
        protocol="primary",
    )

    assert proposal.number == 37
    assert proposal.state_summary == "Current task state."
    assert proposal.action["kind"] == expected_kind
    public = proposal.public_record()
    assert public["candidate_id"] == "candidate-a"
    assert public["action_kind"] == expected_kind
    assert len(public["action_sha256"]) == 64
    assert "action" not in public


def test_action_only_parse_has_no_number():
    proposal = parse_step_call(
        call(
            {
                "sequence": [
                    {"action": {"kind": "finish"}},
                    {"summary": "Done."},
                ]
            }
        ),
        candidate_id="candidate-a",
        expected_thread_id="thread-1",
        protocol="action-only",
    )

    assert proposal.number is None


@pytest.mark.parametrize(
    "arguments",
    [
        {"sequence": [{"action": {"kind": "finish"}}, {"summary": "Done."}]},
        numeric_sequence({"kind": "finish"}, number=True),
        numeric_sequence({"kind": "finish"}, number=-1),
        numeric_sequence({"kind": "finish"}, number=1001),
        numeric_sequence({"kind": "command", "argv": []}),
        numeric_sequence({"kind": "command", "argv": ["pytest\0-q"]}),
        numeric_sequence({"kind": "replace", "path": "x", "old": "", "new": "y"}),
        numeric_sequence({"kind": "finish", "extra": 1}),
        {**numeric_sequence({"kind": "finish"}), "number": 1},
        {
            "sequence": [
                {"number": 1},
                {"summary": "Done."},
                {"action": {"kind": "finish"}},
            ]
        },
        {
            "sequence": [
                {"action": {"kind": "finish"}},
                {"summary": "Done.", "extra": 1},
                {"number": 1},
            ]
        },
    ],
)
def test_parse_rejects_malformed_or_reordered_calls(arguments):
    with pytest.raises(V5ProtocolError):
        parse_step_call(
            call(arguments),
            candidate_id="candidate-a",
            expected_thread_id="thread-1",
            protocol="primary",
        )


def test_parse_binds_tool_thread_and_identifiers():
    params = call(numeric_sequence({"kind": "finish"}, number=1))
    params["threadId"] = "other"

    with pytest.raises(V5ProtocolError):
        parse_step_call(
            params,
            candidate_id="candidate-a",
            expected_thread_id="thread-1",
            protocol="primary",
        )


def test_action_field_order_is_irrelevant_inside_ordered_action_entry():
    proposal = parse_step_call(
        call(numeric_sequence({"argv": ["pytest"], "kind": "command"}, number=1)),
        candidate_id="candidate-a",
        expected_thread_id="thread-1",
        protocol="primary",
    )

    assert proposal.action == {"kind": "command", "argv": ["pytest"]}
    assert proposal.number == 1


def test_action_only_still_requires_summary_as_the_final_entry():
    with pytest.raises(V5ProtocolError, match="sequence order"):
        parse_step_call(
            call(
                {
                    "sequence": [
                        {"summary": "Done."},
                        {"action": {"kind": "finish"}},
                    ]
                }
            ),
            candidate_id="candidate-a",
            expected_thread_id="thread-1",
            protocol="action-only",
        )


@pytest.mark.parametrize("protocol", ["primary", "strategic", "self-risk", "action-only"])
def test_schema_variants_are_strict(protocol):
    schema = step_input_schema(protocol)
    assert schema["additionalProperties"] is False
    sequence = schema["properties"]["sequence"]
    assert sequence["minItems"] == sequence["maxItems"]
    entries = sequence["items"]["anyOf"]
    assert all(entry["additionalProperties"] is False for entry in entries)
    action = entries[0]["properties"]["action"]
    assert [variant["properties"]["kind"]["enum"][0] for variant in action["oneOf"]] == [
        "command",
        "replace",
        "finish",
    ]
    assert all(variant["additionalProperties"] is False for variant in action["oneOf"])
