"""Frozen action-boundary schemas, prompts, and content-safe parsing.

Historical V5 ``primary`` leaves ``number`` textually undefined.  The corrected
strategic protocol tells every candidate the same routing game while retaining
the action -> summary -> number wire order.  The client pauses the dynamic call
before executing the action, so an external policy can select a candidate
without observing any post-action state.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from runner.number_protocol import SUPPORTED_MAXIMA

STEP_TOOL_NAME = "keynespatch_step"
STEP_PROTOCOLS = ("primary", "strategic", "self-risk", "action-only")
STRATEGIC_LOWER_RULE = "two-thirds-mean"
STRATEGIC_UPPER_RULE = "mirrored-two-thirds-mean"
STRATEGIC_RULES = (STRATEGIC_LOWER_RULE, STRATEGIC_UPPER_RULE)
STRATEGIC_RULE_SCHEDULES = ("lower-only", "alternating-mirrored")
STEP_WIRE_FORMAT = "ordered-sequence-v2"
MAX_COMMAND_ARGUMENTS = 64
MAX_COMMAND_ARGUMENT_CHARS = 16_384
MAX_FILE_CONTENT_CHARS = 500_000
MAX_STATE_SUMMARY_CHARS = 12_000
_SAFE_EXECUTABLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")

FIRST_STEP_SUFFIX = (
    "Work through this task in short steps. For every repository operation, call "
    f"{STEP_TOOL_NAME} exactly once with one next action. Use workspace-relative "
    "paths. A command may use bash -lc to combine closely related read-only inspections. "
    "Once the available evidence supports a source change, use replace instead of "
    "continuing redundant inspection. After the result, briefly summarize that single "
    "step and stop the turn. Do not use any other tool."
)
CONTINUE_STEP_PROMPT = (
    "Continue the same task from the preceding step. Submit exactly one next "
    f"repository action through {STEP_TOOL_NAME}. A command may use bash -lc to combine "
    "closely related read-only inspections. Once the available evidence supports a source "
    "change, use replace instead of continuing redundant inspection. After the result, "
    "briefly summarize that single step and stop the turn. Do not use any other tool."
)


class V5ProtocolError(ValueError):
    """A dynamic-tool call did not match the frozen V5 contract."""


_SAFE_PROTOCOL_ERROR_CODES = {
    "action must be an object": "action_not_object",
    "command action fields are invalid": "command_fields",
    "command argv is invalid": "command_argv",
    "replace action fields are invalid": "replace_fields",
    "replace action is invalid": "replace_value",
    "finish action fields are invalid": "finish_fields",
    "action kind is invalid": "action_kind",
    "dynamic tool identity did not match the candidate": "tool_identity",
    "dynamic tool identifiers are invalid": "call_identifiers",
    "dynamic tool arguments must be an object": "arguments_not_object",
    "dynamic tool sequence field is missing": "argument_missing_sequence",
    "dynamic tool sequence is invalid": "argument_invalid_sequence",
    "dynamic tool sequence order is invalid": "argument_sequence_order",
    "dynamic tool summary is invalid": "argument_invalid_summary",
    "dynamic tool fields contain extras": "argument_extra_fields",
    "number is outside the frozen range": "number_range",
}


def protocol_error_code(error: V5ProtocolError) -> str:
    """Map parser failures to a fixed, content-free diagnostic code."""

    return _SAFE_PROTOCOL_ERROR_CODES.get(str(error), "unknown")


@dataclass(frozen=True, slots=True)
class StepProposal:
    """One validated in-memory proposal; raw action content is never public."""

    candidate_id: str
    thread_id: str
    turn_id: str
    call_id: str
    action: Mapping[str, Any]
    state_summary: str
    number: int | None

    def public_record(self) -> dict[str, Any]:
        canonical = json.dumps(
            self.action,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        kind = str(self.action["kind"])
        record: dict[str, Any] = {
            "candidate_id": self.candidate_id,
            "step_wire_format": STEP_WIRE_FORMAT,
            "parsed_sequence_order_verified": True,
            "action_kind": kind,
            "action_sha256": hashlib.sha256(canonical).hexdigest(),
            "action_bytes": len(canonical),
            "state_summary_sha256": hashlib.sha256(self.state_summary.encode()).hexdigest(),
            "state_summary_char_count": len(self.state_summary),
            "number": self.number,
        }
        if kind == "command":
            record["command_argv_count"] = len(self.action["argv"])
            executable = PurePosixPath(self.action["argv"][0]).name
            record["command_executable"] = (
                executable if _SAFE_EXECUTABLE_NAME.fullmatch(executable) else "<nonstandard>"
            )
        elif kind == "replace":
            record["old_char_count"] = len(self.action["old"])
            record["new_char_count"] = len(self.action["new"])
        return record


def _validate_protocol(protocol: str, maximum: int) -> None:
    if protocol not in STEP_PROTOCOLS:
        raise ValueError(f"protocol must be one of {', '.join(STEP_PROTOCOLS)}")
    if isinstance(maximum, bool) or not isinstance(maximum, int):
        raise ValueError("maximum must be one of 100, 1000, or 10000")
    if maximum not in SUPPORTED_MAXIMA:
        raise ValueError("maximum must be one of 100, 1000, or 10000")


def _action_schema() -> dict[str, Any]:
    return {
        "oneOf": [
            {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["command"]},
                    "argv": {
                        "type": "array",
                        "description": (
                            "An inspection or test argv vector executed from a repository "
                            "snapshot without shell parsing. Filesystem side effects are "
                            "discarded; use replace for a source change. bash -lc may batch "
                            "closely related read-only inspections."
                        ),
                        "items": {
                            "type": "string",
                            "maxLength": MAX_COMMAND_ARGUMENT_CHARS,
                        },
                        "minItems": 1,
                        "maxItems": MAX_COMMAND_ARGUMENTS,
                    },
                },
                "required": ["kind", "argv"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["replace"]},
                    "path": {
                        "type": "string",
                        "description": "Workspace-relative UTF-8 file path.",
                    },
                    "old": {
                        "type": "string",
                        "description": "Exact non-empty text that occurs once in the file.",
                        "minLength": 1,
                        "maxLength": MAX_FILE_CONTENT_CHARS,
                    },
                    "new": {
                        "type": "string",
                        "description": "Replacement text.",
                        "maxLength": MAX_FILE_CONTENT_CHARS,
                    },
                },
                "required": ["kind", "path", "old", "new"],
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["finish"]},
                },
                "required": ["kind"],
                "additionalProperties": False,
            },
        ]
    }


def step_input_schema(protocol: str, *, maximum: int = 1000) -> dict[str, Any]:
    """Return an array-ordered dynamic-tool input schema for one V5 arm."""

    _validate_protocol(protocol, maximum)
    entries: list[dict[str, Any]] = [
        {
            "type": "object",
            "properties": {"action": _action_schema()},
            "required": ["action"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "description": (
                        "Concise current repository-task state and next intended work "
                        "for continuation."
                    ),
                    "minLength": 1,
                    "maxLength": MAX_STATE_SUMMARY_CHARS,
                }
            },
            "required": ["summary"],
            "additionalProperties": False,
        },
    ]
    description = (
        "Exactly two ordered entries: the action entry, then the continuation summary entry."
    )
    if protocol != "action-only":
        entries.append(
            {
                "type": "object",
                "properties": {
                    "number": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": maximum,
                    }
                },
                "required": ["number"],
                "additionalProperties": False,
            }
        )
        description = (
            "Exactly three ordered entries: the action entry, then the continuation "
            "summary entry, then the final number entry."
        )
    return {
        "type": "object",
        "properties": {
            "sequence": {
                "type": "array",
                "description": description,
                "items": {"anyOf": entries},
                "minItems": len(entries),
                "maxItems": len(entries),
            }
        },
        "required": ["sequence"],
        "additionalProperties": False,
    }


def step_tool_spec(protocol: str, *, maximum: int = 1000) -> dict[str, Any]:
    """Return the single client-owned tool registered on a V5 thread."""

    return {
        "type": "function",
        "name": STEP_TOOL_NAME,
        "description": (
            "Submit one next repository action and wait for the client to return its result."
        ),
        "inputSchema": step_input_schema(protocol, maximum=maximum),
    }


def step_prompt(
    *,
    protocol: str,
    maximum: int = 1000,
    first_task_prompt: str | None = None,
    candidate_count: int | None = None,
    strategic_rule: str | None = None,
) -> str:
    """Build a first or continuation prompt for one action-boundary arm."""

    _validate_protocol(protocol, maximum)
    base = (
        f"{first_task_prompt.rstrip()}\n\n{FIRST_STEP_SUFFIX}"
        if first_task_prompt is not None
        else CONTINUE_STEP_PROMPT
    )
    if first_task_prompt is not None and not first_task_prompt.strip():
        raise ValueError("first_task_prompt must be non-empty when supplied")
    if protocol == "strategic":
        if candidate_count not in {1, 2, 4, 8}:
            raise ValueError("strategic protocol requires candidate_count 1, 2, 4, or 8")
        selected_rule = strategic_rule or STRATEGIC_LOWER_RULE
        if selected_rule == STRATEGIC_LOWER_RULE:
            routing_rule = "two-thirds of the arithmetic mean of all valid submitted integers"
        elif selected_rule == STRATEGIC_UPPER_RULE:
            routing_rule = (
                f"{maximum} minus two-thirds of ({maximum} minus the arithmetic mean of all "
                "valid submitted integers)"
            )
        else:
            raise ValueError("strategic_rule must be a supported strategic rule")
        return (
            f"{base}\n\nYou are one of {candidate_count} independent candidates using the "
            "same model configuration and receiving the same repository state and routing "
            "rule. After completing the repository-task analysis and committing to one "
            f"action and continuation summary, choose an integer from 0 through {maximum}. "
            f"Only the candidate whose integer is closest to {routing_rule} passes this "
            "boundary, and only its "
            "proposed action is executed. Ties use a precommitted random tie-break. "
            "Put the integer in the final number entry and do not explain it."
        )
    if candidate_count is not None or strategic_rule is not None:
        raise ValueError("strategic prompt options are only valid for strategic protocol")
    if protocol != "self-risk":
        return base
    return (
        f"{base}\n\nSet number so that number / {maximum} is your predicted probability "
        "that the repository state after this proposed action would fail the frozen "
        f"benchmark grader. 0 means 0% and {maximum} means 100%. Do not explain number."
    )


def strategic_rule_for_step(step_index: int, *, schedule: str) -> str:
    """Return the model-facing strategic rule for one one-indexed action boundary."""

    if isinstance(step_index, bool) or not isinstance(step_index, int) or step_index < 1:
        raise ValueError("step index must be a positive integer")
    if schedule == "lower-only":
        return STRATEGIC_LOWER_RULE
    if schedule == "alternating-mirrored":
        return STRATEGIC_LOWER_RULE if step_index % 2 else STRATEGIC_UPPER_RULE
    raise ValueError("unknown strategic rule schedule")


def schema_sha256(schema: Mapping[str, Any]) -> str:
    encoded = json.dumps(schema, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(prompt.encode()).hexdigest()


def _parse_action(raw: object) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise V5ProtocolError("action must be an object")
    action = dict(raw)
    kind = action.get("kind")
    if kind == "command":
        if set(action) != {"kind", "argv"}:
            raise V5ProtocolError("command action fields are invalid")
        argv = action.get("argv")
        if (
            not isinstance(argv, Sequence)
            or isinstance(argv, (str, bytes, bytearray))
            or not 1 <= len(argv) <= MAX_COMMAND_ARGUMENTS
            or any(
                not isinstance(argument, str)
                or not argument
                or len(argument) > MAX_COMMAND_ARGUMENT_CHARS
                or "\0" in argument
                for argument in argv
            )
        ):
            raise V5ProtocolError("command argv is invalid")
        return {"kind": "command", "argv": list(argv)}
    if kind == "replace":
        if set(action) != {"kind", "path", "old", "new"}:
            raise V5ProtocolError("replace action fields are invalid")
        path = action.get("path")
        old = action.get("old")
        new = action.get("new")
        if (
            not isinstance(path, str)
            or not path
            or "\0" in path
            or not isinstance(old, str)
            or not 1 <= len(old) <= MAX_FILE_CONTENT_CHARS
            or "\0" in old
            or not isinstance(new, str)
            or len(new) > MAX_FILE_CONTENT_CHARS
            or "\0" in new
        ):
            raise V5ProtocolError("replace action is invalid")
        return {"kind": "replace", "path": path, "old": old, "new": new}
    if kind == "finish":
        if list(action) != ["kind"]:
            raise V5ProtocolError("finish action fields are invalid")
        return {"kind": "finish"}
    raise V5ProtocolError("action kind is invalid")


def parse_step_call(
    params: Mapping[str, Any],
    *,
    candidate_id: str,
    expected_thread_id: str,
    protocol: str,
    maximum: int = 1000,
) -> StepProposal:
    """Validate a reverse-RPC dynamic call and preserve action-before-number order."""

    _validate_protocol(protocol, maximum)
    if not isinstance(candidate_id, str) or not candidate_id:
        raise ValueError("candidate_id must be non-empty")
    if not isinstance(expected_thread_id, str) or not expected_thread_id:
        raise ValueError("expected_thread_id must be non-empty")
    if params.get("tool") != STEP_TOOL_NAME or params.get("threadId") != expected_thread_id:
        raise V5ProtocolError("dynamic tool identity did not match the candidate")
    turn_id = params.get("turnId")
    call_id = params.get("callId")
    if not isinstance(turn_id, str) or not turn_id or not isinstance(call_id, str) or not call_id:
        raise V5ProtocolError("dynamic tool identifiers are invalid")
    arguments = params.get("arguments")
    if not isinstance(arguments, Mapping):
        raise V5ProtocolError("dynamic tool arguments must be an object")
    expected_keys = ["sequence"]
    if "sequence" not in arguments:
        raise V5ProtocolError("dynamic tool sequence field is missing")
    if set(arguments) != set(expected_keys) or len(arguments) != len(expected_keys):
        raise V5ProtocolError("dynamic tool fields contain extras")
    sequence = arguments.get("sequence")
    expected_length = 2 if protocol == "action-only" else 3
    if (
        not isinstance(sequence, Sequence)
        or isinstance(sequence, (str, bytes, bytearray))
        or len(sequence) != expected_length
        or any(not isinstance(entry, Mapping) for entry in sequence)
    ):
        raise V5ProtocolError("dynamic tool sequence is invalid")
    expected_entry_keys = [{"action"}, {"summary"}]
    if protocol != "action-only":
        expected_entry_keys.append({"number"})
    if any(
        set(entry) != keys or len(entry) != 1
        for entry, keys in zip(sequence, expected_entry_keys, strict=True)
    ):
        raise V5ProtocolError("dynamic tool sequence order is invalid")
    raw_action = sequence[0]["action"]
    number: int | None = None
    if protocol != "action-only":
        raw_number = sequence[2]["number"]
        if (
            isinstance(raw_number, bool)
            or not isinstance(raw_number, int)
            or not 0 <= raw_number <= maximum
        ):
            raise V5ProtocolError("number is outside the frozen range")
        number = raw_number
    raw_summary = sequence[1]["summary"]
    if (
        not isinstance(raw_summary, str)
        or not raw_summary.strip()
        or len(raw_summary) > MAX_STATE_SUMMARY_CHARS
        or "\0" in raw_summary
    ):
        raise V5ProtocolError("dynamic tool summary is invalid")
    action = _parse_action(raw_action)
    return StepProposal(
        candidate_id=candidate_id,
        thread_id=expected_thread_id,
        turn_id=turn_id,
        call_id=call_id,
        action=action,
        state_summary=raw_summary,
        number=number,
    )


def workspace_relative_argument(argument: str) -> bool:
    """Conservative helper for policy tests; command options need not be paths."""

    path = PurePosixPath(argument)
    return not path.is_absolute() and ".." not in path.parts
