"""Start and audit one V5 micro-turn around a paused dynamic-tool call."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient, AppServerError
from runner.codex_isolation import CONTROLLED_PERMISSION_PROFILE
from runner.number_protocol import schema_sha256 as output_schema_sha256
from runner.number_protocol import summary_only_schema
from runner.trajectory import (
    CODEX_COLLABORATION_MODE,
    _collect_usage,
    _completed_items,
    _final_answer_item,
    _observable_stream_report,
    _parse_final,
    _require_observable_stream_integrity,
    _require_terminal_final_answer,
    _safe_item_telemetry,
    _transport_telemetry,
    _usage_from_event,
)
from runner.v5_protocol import STEP_TOOL_NAME, StepProposal, prompt_sha256

_SAFE_TURN_STATUSES = frozenset({"cancelled", "completed", "failed", "interrupted"})
_FORBIDDEN_STEP_ITEMS = frozenset(
    {
        "collabAgentToolCall",
        "collabToolCall",
        "commandExecution",
        "fileChange",
        "mcpToolCall",
        "webSearch",
    }
)
_USAGE_COUNTERS = (
    "cachedInputTokens",
    "inputTokens",
    "outputTokens",
    "reasoningOutputTokens",
    "totalTokens",
)


class V5TrajectoryError(RuntimeError):
    """A content-safe V5 turn failure."""

    def __init__(self, code: str, stage: str) -> None:
        self.code = code
        self.stage = stage
        super().__init__(f"V5 trajectory failed at {stage}: {code}")


@dataclass(frozen=True, slots=True)
class StartedStepTurn:
    candidate_id: str
    thread_id: str
    turn_id: str
    workspace: Path
    prompt_sha256: str
    output_schema_sha256: str
    started_monotonic: float


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _zero_usage() -> dict[str, int]:
    return {counter: 0 for counter in _USAGE_COUNTERS}


def _usage_delta(total: Mapping[str, Any], baseline: Mapping[str, Any]) -> dict[str, int]:
    delta: dict[str, int] = {}
    for counter in _USAGE_COUNTERS:
        current = total.get(counter)
        inherited = baseline.get(counter, 0)
        if (
            isinstance(current, bool)
            or not isinstance(current, int)
            or isinstance(inherited, bool)
            or not isinstance(inherited, int)
            or current < inherited
        ):
            raise V5TrajectoryError("invalid_inherited_token_baseline", "usage")
        delta[counter] = current - inherited
    return delta


def _probe_model_call_usage(usage: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Return the first call's counters from collected per-turn usage events."""

    events = usage.get("events")
    if not isinstance(events, list) or not events:
        raise V5TrajectoryError("model_call_usage_missing", "usage")
    first = events[0]
    first_call = first.get("last") if isinstance(first, Mapping) else None
    if not isinstance(first_call, Mapping):
        raise V5TrajectoryError("model_call_usage_missing", "usage")
    return dict(first_call), len(events)


async def start_step_turn(
    client: AppServerClient,
    *,
    candidate_id: str,
    thread_id: str,
    workspace: str | Path,
    prompt: str,
    model: str,
    effort: str,
    timeout: float,
    permissions_profile: str = CONTROLLED_PERMISSION_PROFILE,
) -> StartedStepTurn:
    """Start one turn; return as soon as App Server assigns its turn ID."""

    if not isinstance(candidate_id, str) or not candidate_id:
        raise ValueError("candidate_id must be non-empty")
    if not isinstance(thread_id, str) or not thread_id:
        raise ValueError("thread_id must be non-empty")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be non-empty")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    root = Path(workspace).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("workspace must be a directory")
    schema = summary_only_schema()
    started = time.monotonic()
    try:
        result = await client.request(
            "turn/start",
            {
                "threadId": thread_id,
                "effort": effort,
                "cwd": str(root),
                "approvalPolicy": "never",
                "input": [{"type": "text", "text": prompt}],
                "collaborationMode": {
                    "mode": CODEX_COLLABORATION_MODE,
                    "settings": {
                        "model": model,
                        "reasoning_effort": effort,
                        "developer_instructions": None,
                    },
                },
                "permissions": permissions_profile,
                "runtimeWorkspaceRoots": [str(root)],
                "outputSchema": schema,
            },
            timeout=timeout,
        )
    except AppServerError as exc:
        raise V5TrajectoryError(f"app_server_{exc.code}", "turn_start") from None
    turn = result.get("turn")
    if not isinstance(turn, Mapping) or not isinstance(turn.get("id"), str):
        raise V5TrajectoryError("invalid_turn_response", "turn_start")
    return StartedStepTurn(
        candidate_id=candidate_id,
        thread_id=thread_id,
        turn_id=turn["id"],
        workspace=root,
        prompt_sha256=prompt_sha256(prompt),
        output_schema_sha256=output_schema_sha256(schema),
        started_monotonic=started,
    )


async def collect_probe_usage(
    client: AppServerClient,
    *,
    proposals: Sequence[StepProposal],
    inherited_usage_by_candidate: Mapping[str, Mapping[str, Any]] | None = None,
    settle_seconds: float = 0.2,
) -> dict[str, dict[str, Any]]:
    """Snapshot tokens while every proposed action is still paused."""

    if settle_seconds < 0:
        raise ValueError("settle_seconds must be non-negative")
    if settle_seconds:
        await asyncio.sleep(settle_seconds)
    _require_observable_stream_integrity(client, stage="probe_usage")
    baselines = inherited_usage_by_candidate or {}
    result: dict[str, dict[str, Any]] = {}
    for proposal in proposals:
        events = client.find_notifications(
            "thread/tokenUsage/updated",
            lambda params, expected=proposal: (
                params.get("threadId") == expected.thread_id
                and params.get("turnId") == expected.turn_id
            ),
        )
        usages = [usage for event in events if (usage := _usage_from_event(event)) is not None]
        if not usages:
            result[proposal.candidate_id] = {
                "captured": False,
                "event_count": 0,
                "thread_total": None,
                "step_delta": None,
            }
            continue
        selected = max(
            usages,
            key=lambda usage: usage["total"]["totalTokens"],
        )
        baseline = baselines.get(proposal.candidate_id, _zero_usage())
        result[proposal.candidate_id] = {
            "captured": True,
            "event_count": len(usages),
            "thread_total": selected["total"],
            "last_model_call": selected["last"],
            "step_delta": _usage_delta(selected["total"], baseline),
        }
    return result


async def interrupt_failed_step_turn(
    client: AppServerClient,
    *,
    started: StartedStepTurn,
    inherited_usage: Mapping[str, Any] | None,
    timeout: float,
    usage_timeout: float,
) -> dict[str, Any]:
    """Terminate an invalid proposal turn and retain its otherwise-lost usage."""

    if timeout <= 0 or usage_timeout <= 0:
        raise ValueError("timeouts must be positive")

    def matches(params: Mapping[str, Any]) -> bool:
        return (
            params.get("threadId") == started.thread_id
            and isinstance(params.get("turn"), Mapping)
            and params["turn"].get("id") == started.turn_id
        )

    try:
        existing = client.find_notifications("turn/completed", matches)
        interrupt_requested = not existing
        if interrupt_requested:
            await client.request(
                "turn/interrupt",
                {"threadId": started.thread_id, "turnId": started.turn_id},
                timeout=timeout,
            )
            completed = await client.wait_notification(
                "turn/completed",
                matches,
                timeout=timeout,
            )
        else:
            completed = existing[-1]
        turn = completed.get("turn")
        if not isinstance(turn, Mapping):
            raise V5TrajectoryError("invalid_turn_completion", "failed_proposal_cleanup")
        status = turn.get("status")
        if status not in _SAFE_TURN_STATUSES:
            raise V5TrajectoryError("invalid_turn_status", "failed_proposal_cleanup")
        items = _completed_items(
            client,
            thread_id=started.thread_id,
            turn_id=started.turn_id,
            turn=turn,
            require_canonical_events=True,
        )
        forbidden = [
            item.get("type") for item in items if item.get("type") in _FORBIDDEN_STEP_ITEMS
        ]
        if forbidden:
            raise V5TrajectoryError("built_in_tool_used", "failed_proposal_cleanup")
        usage = await _collect_usage(
            client,
            thread_id=started.thread_id,
            turn_id=started.turn_id,
            timeout=min(timeout, usage_timeout),
        )
        baseline = inherited_usage or _zero_usage()
        first_model_call, model_call_count = _probe_model_call_usage(usage)
        return {
            "schema_version": 1,
            "ok": True,
            "candidate_id": started.candidate_id,
            "turn_status": status,
            "interrupt_requested": interrupt_requested,
            "wall_ms": round((time.monotonic() - started.started_monotonic) * 1000),
            "token_usage": usage,
            "inherited_token_usage": dict(baseline),
            "turn_token_usage": _usage_delta(usage["total"], baseline),
            "probe_model_call_usage": first_model_call,
            "model_call_count": model_call_count,
            **_safe_item_telemetry(items),
        }
    except asyncio.CancelledError:
        raise
    except V5TrajectoryError:
        raise
    except AppServerError as exc:
        raise V5TrajectoryError(f"app_server_{exc.code}", "failed_proposal_cleanup") from None
    except Exception as exc:
        raise V5TrajectoryError("trajectory_exception", "failed_proposal_cleanup") from exc


def audit_pre_release_items(
    client: AppServerClient,
    *,
    proposals: Sequence[StepProposal],
) -> dict[str, dict[str, Any]]:
    """Reject candidates that executed a built-in action before the barrier."""

    _require_observable_stream_integrity(client, stage="pre_release_items")
    records: dict[str, dict[str, Any]] = {}
    for proposal in proposals:
        events = client.find_notifications(
            "item/completed",
            lambda params, expected=proposal: (
                params.get("threadId") == expected.thread_id
                and params.get("turnId") == expected.turn_id
            ),
        )
        items = [event.get("item") for event in events]
        malformed = any(not isinstance(item, Mapping) for item in items)
        item_types = [
            item.get("type") if isinstance(item.get("type"), str) else "unknown"
            for item in items
            if isinstance(item, Mapping)
        ]
        forbidden = [item_type for item_type in item_types if item_type in _FORBIDDEN_STEP_ITEMS]
        # The dynamic item cannot be complete while its reverse request is
        # waiting on this barrier. Seeing one here means the ordering guarantee
        # has already been violated or a second call was attempted.
        completed_dynamic_count = item_types.count("dynamicToolCall")
        valid = not malformed and not forbidden and completed_dynamic_count == 0
        records[proposal.candidate_id] = {
            "ok": valid,
            "completed_item_type_sequence": item_types,
            "forbidden_item_types": forbidden,
            "completed_dynamic_call_count": completed_dynamic_count,
            "failure_code": None if valid else "pre_release_item_violation",
        }
    return records


def audit_raw_step_argument_order(
    client: AppServerClient,
    *,
    proposals: Sequence[StepProposal],
) -> dict[str, dict[str, Any]]:
    """Verify token-level top-level key order from raw Responses function calls.

    ``DynamicToolCallParams.arguments`` is already a JSON object and therefore
    cannot prove serialization order. With ``experimentalRawEvents`` pinned on,
    Codex 0.149 also emits the upstream function-call ``arguments`` string. Raw
    content is parsed in memory and discarded; only field names and booleans
    cross this function's return boundary.
    """

    _require_observable_stream_integrity(client, stage="raw_argument_order")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate key")
            value[key] = item
        return value

    records: dict[str, dict[str, Any]] = {}
    for proposal in proposals:
        events = client.find_notifications(
            "rawResponseItem/completed",
            lambda params, expected=proposal: (
                params.get("threadId") == expected.thread_id
                and params.get("turnId") == expected.turn_id
                and isinstance(params.get("item"), Mapping)
                and params["item"].get("type") == "function_call"
                and params["item"].get("name") == STEP_TOOL_NAME
                and params["item"].get("call_id") == expected.call_id
            ),
        )
        payload: dict[str, Any] | None = None
        key_order: list[str] = []
        sequence_entry_key_order: list[list[str]] = []
        parse_ok = False
        if len(events) == 1:
            item = events[0].get("item")
            arguments = item.get("arguments") if isinstance(item, Mapping) else None
            if isinstance(arguments, str):
                try:
                    parsed = json.loads(arguments, object_pairs_hook=reject_duplicates)
                except (json.JSONDecodeError, ValueError):
                    parsed = None
                if isinstance(parsed, dict):
                    payload = parsed
                    key_order = list(parsed)
                    parsed_sequence = parsed.get("sequence")
                    if isinstance(parsed_sequence, list) and all(
                        isinstance(entry, Mapping) for entry in parsed_sequence
                    ):
                        sequence_entry_key_order = [list(entry) for entry in parsed_sequence]
                    parse_ok = True
        expected_sequence = [
            {"action": dict(proposal.action)},
            {"summary": proposal.state_summary},
        ]
        expected_sequence_entry_order = [["action"], ["summary"]]
        if proposal.number is not None:
            expected_sequence.append({"number": proposal.number})
            expected_sequence_entry_order.append(["number"])
        expected_payload = {"sequence": expected_sequence}
        expected_order = ["sequence"]
        payload_matches = payload == expected_payload
        order_matches = (
            key_order == expected_order
            and sequence_entry_key_order == expected_sequence_entry_order
        )
        ok = len(events) == 1 and parse_ok and payload_matches and order_matches
        records[proposal.candidate_id] = {
            "ok": ok,
            "raw_event_count": len(events),
            "arguments_parsed": parse_ok,
            "payload_matches_dynamic_call": payload_matches,
            "top_level_key_order": key_order,
            "sequence_entry_key_order": sequence_entry_key_order,
            "number_is_final": (
                sequence_entry_key_order[-1] == ["number"]
                if proposal.number is not None and sequence_entry_key_order
                else None
            ),
            "failure_code": None if ok else "raw_argument_order_not_verified",
        }
    return records


def _validate_dynamic_item(
    items: Sequence[Mapping[str, Any]],
    *,
    proposal: StepProposal,
) -> None:
    forbidden = [item.get("type") for item in items if item.get("type") in _FORBIDDEN_STEP_ITEMS]
    if forbidden:
        raise V5TrajectoryError("built_in_tool_used", "turn_items")
    dynamic = [item for item in items if item.get("type") == "dynamicToolCall"]
    if len(dynamic) != 1:
        raise V5TrajectoryError("dynamic_call_count_mismatch", "turn_items")
    item = dynamic[0]
    if item.get("tool") != STEP_TOOL_NAME or item.get("id") != proposal.call_id:
        raise V5TrajectoryError("dynamic_call_identity_mismatch", "turn_items")
    sequence = [
        {"action": dict(proposal.action)},
        {"summary": proposal.state_summary},
    ]
    if proposal.number is not None:
        sequence.append({"number": proposal.number})
    if item.get("arguments") != {"sequence": sequence}:
        raise V5TrajectoryError("dynamic_call_arguments_mismatch", "turn_items")


async def finish_step_turn(
    client: AppServerClient,
    *,
    started: StartedStepTurn,
    proposal: StepProposal,
    inherited_usage: Mapping[str, Any] | None,
    timeout: float,
    usage_timeout: float,
    require_completed: bool,
) -> dict[str, Any]:
    """Wait for a released micro-turn and retain only content-safe evidence."""

    if proposal.candidate_id != started.candidate_id:
        raise ValueError("proposal and started turn candidate disagree")
    if proposal.thread_id != started.thread_id or proposal.turn_id != started.turn_id:
        raise ValueError("proposal and started turn identity disagree")
    try:
        completed = await client.wait_notification(
            "turn/completed",
            lambda params: (
                params.get("threadId") == started.thread_id
                and isinstance(params.get("turn"), Mapping)
                and params["turn"].get("id") == started.turn_id
            ),
            timeout=timeout,
        )
        _require_observable_stream_integrity(client, stage="turn_completion")
        turn = completed.get("turn")
        if not isinstance(turn, Mapping):
            raise V5TrajectoryError("invalid_turn_completion", "turn_completion")
        status = turn.get("status")
        safe_status = status if status in _SAFE_TURN_STATUSES else "unknown"
        if require_completed and status != "completed":
            raise V5TrajectoryError("winner_turn_not_completed", "turn_completion")
        if not require_completed and status not in {"completed", "interrupted", "cancelled"}:
            raise V5TrajectoryError("loser_turn_not_terminated", "turn_completion")
        items = _completed_items(
            client,
            thread_id=started.thread_id,
            turn_id=started.turn_id,
            turn=turn,
            require_canonical_events=True,
        )
        _validate_dynamic_item(items, proposal=proposal)
        usage = await _collect_usage(
            client,
            thread_id=started.thread_id,
            turn_id=started.turn_id,
            timeout=min(timeout, usage_timeout),
        )
        baseline = inherited_usage or _zero_usage()
        turn_usage = _usage_delta(usage["total"], baseline)
        first_model_call, model_call_count = _probe_model_call_usage(usage)
        record: dict[str, Any] = {
            "schema_version": 1,
            "ok": True,
            "candidate_id": started.candidate_id,
            "thread_id_sha256": _sha256(started.thread_id),
            "turn_id_sha256": _sha256(started.turn_id),
            "prompt_sha256": started.prompt_sha256,
            "output_schema_sha256": started.output_schema_sha256,
            "turn_status": safe_status,
            "wall_ms": round((time.monotonic() - started.started_monotonic) * 1000),
            "token_usage": usage,
            "inherited_token_usage": dict(baseline),
            "turn_token_usage": turn_usage,
            # A valid V5 micro-turn has no built-in tool before its sole dynamic
            # call. The first model-call usage therefore measures generation up
            # to and including action+number, even when App Server delays the
            # notification until the reverse tool request has been released.
            "probe_model_call_usage": first_model_call,
            "model_call_count": model_call_count,
            **_safe_item_telemetry(items),
        }
        duration = turn.get("durationMs")
        if (
            isinstance(duration, (int, float))
            and not isinstance(duration, bool)
            and math.isfinite(duration)
            and duration >= 0
        ):
            record["duration_ms"] = duration
        if status == "completed":
            final_item = _final_answer_item(items)
            _require_terminal_final_answer(items, final_item)
            final = _parse_final(final_item, protocol="summary-only", maximum=1000)
            summary = final["summary"]
            record["summary_sha256"] = _sha256(summary)
            record["summary_char_count"] = len(summary)
        if stream := _observable_stream_report(client):
            record["observable_stream_integrity"] = stream
        if transport := _transport_telemetry(client):
            record["transport_telemetry"] = transport
        return record
    except asyncio.CancelledError:
        raise
    except V5TrajectoryError:
        raise
    except AppServerError as exc:
        raise V5TrajectoryError(f"app_server_{exc.code}", "turn_completion") from None
    except Exception as exc:
        raise V5TrajectoryError("trajectory_exception", "turn_completion") from exc
