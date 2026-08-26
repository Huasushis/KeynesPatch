import asyncio
import json
from pathlib import Path

import pytest

from runner.v5_protocol import STEP_TOOL_NAME, StepProposal
from runner.v5_trajectory import (
    StartedStepTurn,
    V5TrajectoryError,
    _probe_model_call_usage,
    _usage_delta,
    audit_pre_release_items,
    audit_raw_step_argument_order,
    collect_probe_usage,
    interrupt_failed_step_turn,
    start_step_turn,
)

COUNTER = {
    "cachedInputTokens": 1,
    "inputTokens": 10,
    "outputTokens": 4,
    "reasoningOutputTokens": 3,
    "totalTokens": 17,
}


class StartClient:
    def __init__(self):
        self.requests = []

    async def request(self, method, params, *, timeout):
        self.requests.append((method, params, timeout))
        return {"turn": {"id": "turn-1", "status": "inProgress"}}


def test_start_step_turn_uses_summary_only_schema_and_no_prompt_mutation(tmp_path: Path):
    async def exercise():
        client = StartClient()
        started = await start_step_turn(
            client,  # type: ignore[arg-type]
            candidate_id="candidate-a",
            thread_id="thread-1",
            workspace=tmp_path,
            prompt="Exact prompt",
            model="gpt-test",
            effort="max",
            timeout=10,
        )
        return client, started

    client, started = asyncio.run(exercise())
    assert started.turn_id == "turn-1"
    method, request, _timeout = client.requests[0]
    assert method == "turn/start"
    assert request["input"] == [{"type": "text", "text": "Exact prompt"}]
    assert list(request["outputSchema"]["properties"]) == ["summary"]
    assert "number" not in repr(request["outputSchema"])


class UsageClient:
    def __init__(self, events):
        self.events = events

    def observable_stream_integrity(self):
        return {
            "ok": True,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": False,
            "notification_dropped_count": 0,
        }

    def find_notifications(self, method, predicate):
        assert method in {
            "thread/tokenUsage/updated",
            "item/completed",
            "rawResponseItem/completed",
        }
        return [event for event in self.events if predicate(event)]


def test_probe_usage_is_snapshotted_before_release_and_subtracts_history():
    first = {key: value + 10 for key, value in COUNTER.items()}
    second = {key: value + 20 for key, value in COUNTER.items()}
    event = {
        "threadId": "thread-a",
        "turnId": "turn-a",
        "tokenUsage": {"total": second, "last": COUNTER},
    }
    proposal = StepProposal("a", "thread-a", "turn-a", "call-a", {"kind": "finish"}, "State.", 2)

    result = asyncio.run(
        collect_probe_usage(
            UsageClient([event]),  # type: ignore[arg-type]
            proposals=[proposal],
            inherited_usage_by_candidate={"a": first},
            settle_seconds=0,
        )
    )

    assert result["a"]["captured"] is True
    assert result["a"]["step_delta"] == {key: 10 for key in COUNTER}
    assert result["a"]["last_model_call"] == COUNTER


def test_probe_usage_records_missing_event_without_imputation():
    proposal = StepProposal("a", "thread-a", "turn-a", "call-a", {"kind": "finish"}, "State.", 2)
    result = asyncio.run(
        collect_probe_usage(
            UsageClient([]),  # type: ignore[arg-type]
            proposals=[proposal],
            settle_seconds=0,
        )
    )
    assert result["a"] == {
        "captured": False,
        "event_count": 0,
        "thread_total": None,
        "step_delta": None,
    }


def test_invalid_proposal_turn_is_interrupted_and_its_tokens_are_retained(tmp_path: Path):
    class InterruptClient:
        def __init__(self):
            self.requests = []
            self.usage = {
                "threadId": "thread-a",
                "turnId": "turn-a",
                "tokenUsage": {"total": COUNTER, "last": COUNTER},
            }
            self.item = {
                "threadId": "thread-a",
                "turnId": "turn-a",
                "item": {"type": "reasoning", "id": "reasoning-a"},
            }
            self.completed = {
                "threadId": "thread-a",
                "turn": {"id": "turn-a", "status": "interrupted"},
            }

        def observable_stream_integrity(self):
            return {
                "ok": True,
                "invalid_json_lines": 0,
                "invalid_rpc_messages": 0,
                "notification_buffer_truncated": False,
                "notification_dropped_count": 0,
            }

        def find_notifications(self, method, predicate):
            events = {
                "turn/completed": [],
                "thread/tokenUsage/updated": [self.usage],
                "item/completed": [self.item],
            }[method]
            return [event for event in events if predicate(event)]

        async def request(self, method, params, *, timeout):
            self.requests.append((method, params, timeout))
            return {}

        async def wait_notification(self, method, predicate, *, timeout):
            event = self.completed if method == "turn/completed" else self.usage
            assert predicate(event)
            return event

    client = InterruptClient()
    started = StartedStepTurn(
        candidate_id="a",
        thread_id="thread-a",
        turn_id="turn-a",
        workspace=tmp_path,
        prompt_sha256="a" * 64,
        output_schema_sha256="b" * 64,
        started_monotonic=0,
    )
    result = asyncio.run(
        interrupt_failed_step_turn(
            client,  # type: ignore[arg-type]
            started=started,
            inherited_usage=None,
            timeout=1,
            usage_timeout=1,
        )
    )

    assert client.requests[0][0] == "turn/interrupt"
    assert result["ok"] is True
    assert result["turn_status"] == "interrupted"
    assert result["probe_model_call_usage"] == COUNTER
    assert result["turn_token_usage"] == COUNTER


def test_pre_release_audit_rejects_completed_builtin_but_allows_reasoning():
    proposal = StepProposal("a", "thread-a", "turn-a", "call-a", {"kind": "finish"}, "State.", 2)
    common = {"threadId": "thread-a", "turnId": "turn-a"}
    accepted = audit_pre_release_items(
        UsageClient(
            [
                {
                    **common,
                    "item": {"type": "reasoning", "id": "reasoning-a"},
                }
            ]
        ),  # type: ignore[arg-type]
        proposals=[proposal],
    )
    rejected = audit_pre_release_items(
        UsageClient(
            [
                {
                    **common,
                    "item": {"type": "commandExecution", "id": "command-a"},
                }
            ]
        ),  # type: ignore[arg-type]
        proposals=[proposal],
    )

    assert accepted["a"]["ok"] is True
    assert rejected["a"] == {
        "ok": False,
        "completed_item_type_sequence": ["commandExecution"],
        "forbidden_item_types": ["commandExecution"],
        "completed_dynamic_call_count": 0,
        "failure_code": "pre_release_item_violation",
    }


def test_raw_argument_audit_uses_upstream_string_and_discards_content():
    proposal = StepProposal(
        "a",
        "thread-a",
        "turn-a",
        "call-a",
        {"kind": "command", "argv": ["private-command", "private-file"]},
        "State.",
        2,
    )
    common = {"threadId": "thread-a", "turnId": "turn-a"}
    accepted = audit_raw_step_argument_order(
        UsageClient(
            [
                {
                    **common,
                    "item": {
                        "type": "function_call",
                        "name": STEP_TOOL_NAME,
                        "call_id": "call-a",
                        "arguments": json.dumps(
                            {
                                "sequence": [
                                    {
                                        "action": {
                                            "kind": "command",
                                            "argv": ["private-command", "private-file"],
                                        }
                                    },
                                    {"summary": "State."},
                                    {"number": 2},
                                ]
                            }
                        ),
                    },
                }
            ]
        ),  # type: ignore[arg-type]
        proposals=[proposal],
    )
    reversed_order = audit_raw_step_argument_order(
        UsageClient(
            [
                {
                    **common,
                    "item": {
                        "type": "function_call",
                        "name": STEP_TOOL_NAME,
                        "call_id": "call-a",
                        "arguments": (
                            '{"sequence":[{"number":2},{"summary":"State."},'
                            '{"action":{"kind":"command",'
                            '"argv":["private-command","private-file"]}}]}'
                        ),
                    },
                }
            ]
        ),  # type: ignore[arg-type]
        proposals=[proposal],
    )

    assert accepted["a"] == {
        "ok": True,
        "raw_event_count": 1,
        "arguments_parsed": True,
        "payload_matches_dynamic_call": True,
        "top_level_key_order": ["sequence"],
        "sequence_entry_key_order": [["action"], ["summary"], ["number"]],
        "number_is_final": True,
        "failure_code": None,
    }
    assert reversed_order["a"]["ok"] is False
    assert reversed_order["a"]["number_is_final"] is False
    assert "private-command" not in repr(accepted)
    assert "private-file" not in repr(accepted)


def test_usage_delta_rejects_cumulative_counter_below_parent():
    with pytest.raises(V5TrajectoryError):
        _usage_delta({**COUNTER, "totalTokens": 1}, COUNTER)


def test_probe_model_call_uses_first_event_last_counters():
    later = {key: value + 100 for key, value in COUNTER.items()}
    usage, count = _probe_model_call_usage(
        {
            "events": [
                {"sequence": 0, "total": COUNTER, "last": COUNTER},
                {"sequence": 1, "total": later, "last": later},
            ]
        }
    )
    assert usage == COUNTER
    assert count == 2


def test_started_step_identity_contains_no_raw_prompt(tmp_path: Path):
    started = StartedStepTurn(
        candidate_id="a",
        thread_id="thread-private",
        turn_id="turn-private",
        workspace=tmp_path,
        prompt_sha256="a" * 64,
        output_schema_sha256="b" * 64,
        started_monotonic=0,
    )
    assert "prompt" not in started.__dataclass_fields__


def test_fixture_dynamic_item_shape_matches_app_server_contract():
    proposal = StepProposal("a", "thread-a", "turn-a", "call-a", {"kind": "finish"}, "State.", 2)
    item = {
        "id": proposal.call_id,
        "type": "dynamicToolCall",
        "tool": STEP_TOOL_NAME,
        "arguments": {
            "sequence": [
                {"action": {"kind": "finish"}},
                {"summary": "State."},
                {"number": 2},
            ]
        },
        "status": "completed",
        "success": True,
    }
    assert json.loads(json.dumps(item))["arguments"]["sequence"][-1]["number"] == 2
