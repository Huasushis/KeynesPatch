"""One bounded Codex turn on an explicitly supplied conversation thread.

This is the v4 experimental counterpart to :mod:`runner.trajectory`.  It does
not create, resume, or fork threads itself.  The caller owns that lineage and
passes a freshly forked thread into each checkpoint turn.

Only content-free telemetry crosses the return boundary.  In particular, the
model's summary, reasoning, tool arguments, commands, and command output are
never returned or persisted.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient, AppServerError, classify_app_server_error_payload
from runner.codex_isolation import CONTROLLED_PERMISSION_PROFILE
from runner.number_protocol import (
    prompt_sha256,
    schema_for_protocol,
    schema_sha256,
    summary_only_schema,
)
from runner.trajectory import (
    CODEX_COLLABORATION_MODE,
    _app_server_trajectory_code,
    _collect_usage,
    _completed_items,
    _final_answer_item,
    _observable_stream_report,
    _parse_final,
    _require_observable_stream_integrity,
    _require_terminal_final_answer,
    _safe_item_telemetry,
    _TrajectoryFailure,
    _transport_telemetry,
)

_SAFE_TURN_STATUSES = frozenset({"cancelled", "completed", "failed", "interrupted"})


class CheckpointTrajectoryError(RuntimeError):
    """A content-safe failure while running a checkpoint turn."""

    def __init__(self, code: str, stage: str) -> None:
        self.code = code
        self.stage = stage
        super().__init__(f"checkpoint trajectory failed at {stage}: {code}")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


async def run_checkpoint_turn(
    client: AppServerClient,
    *,
    thread_id: str,
    workspace: str | Path,
    prompt: str,
    model: str,
    effort: str,
    protocol: str = "primary",
    maximum: int = 1000,
    timeout: float = 900.0,
    usage_timeout: float = 30.0,
    permissions_profile: str = CONTROLLED_PERMISSION_PROFILE,
) -> tuple[str, dict[str, Any]]:
    """Run one checkpoint and return its raw turn id plus a safe record.

    ``thread_id`` and the returned turn id are process-local orchestration state.
    The record contains only their hashes.  The primary ordered
    ``summary, number`` schema or summary-only structured control is supplied in
    the same ``turn/start`` request, with no output-format text added to
    ``prompt``.
    """

    started = time.monotonic()
    stage = "configuration"
    if not isinstance(thread_id, str) or not thread_id:
        raise ValueError("thread_id must be non-empty text")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be non-empty text")
    if timeout <= 0 or usage_timeout <= 0:
        raise ValueError("timeouts must be positive")
    if protocol not in {"primary", "summary-only"}:
        raise ValueError("protocol must be primary or summary-only")
    workspace_path = Path(workspace).resolve(strict=True)
    if not workspace_path.is_dir():
        raise ValueError("workspace must be an existing directory")

    schema = (
        schema_for_protocol("primary", maximum=maximum)
        if protocol == "primary"
        else summary_only_schema()
    )
    expected_properties = ["summary", "number"] if protocol == "primary" else ["summary"]
    if list(schema.get("properties", {})) != expected_properties:
        raise CheckpointTrajectoryError("invalid_output_schema", stage)
    record: dict[str, Any] = {
        "schema_version": 1,
        "ok": False,
        "protocol": protocol,
        "maximum": maximum if protocol == "primary" else None,
        "model": model,
        "effort": effort,
        "prompt_sha256": prompt_sha256(prompt),
        "output_schema_sha256": schema_sha256(schema),
        "thread_id_sha256": _sha256(thread_id),
        "turn_id_sha256": None,
        "number": None,
    }

    try:
        stage = "turn_start"
        turn_result = await client.request(
            "turn/start",
            {
                "threadId": thread_id,
                "effort": effort,
                "cwd": str(workspace_path),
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
                "runtimeWorkspaceRoots": [str(workspace_path)],
                "outputSchema": schema,
            },
            timeout=timeout,
        )
        initial_turn = turn_result.get("turn")
        if not isinstance(initial_turn, Mapping) or not isinstance(initial_turn.get("id"), str):
            raise CheckpointTrajectoryError("invalid_turn_response", stage)
        turn_id = initial_turn["id"]
        record["turn_id_sha256"] = _sha256(turn_id)

        stage = "turn_completion"
        completed = await client.wait_notification(
            "turn/completed",
            lambda params: (
                params.get("threadId") == thread_id
                and isinstance(params.get("turn"), Mapping)
                and params["turn"].get("id") == turn_id
            ),
            timeout=timeout,
        )
        _require_observable_stream_integrity(client, stage=stage)
        turn = completed.get("turn")
        if not isinstance(turn, Mapping):
            raise CheckpointTrajectoryError("invalid_turn_completion", stage)
        raw_status = turn.get("status")
        record["turn_status"] = raw_status if raw_status in _SAFE_TURN_STATUSES else "unknown"
        duration_ms = turn.get("durationMs")
        if (
            isinstance(duration_ms, (int, float))
            and not isinstance(duration_ms, bool)
            and math.isfinite(duration_ms)
            and duration_ms >= 0
        ):
            record["duration_ms"] = duration_ms
        if raw_status != "completed":
            raw_error = turn.get("error")
            code = (
                _app_server_trajectory_code(classify_app_server_error_payload(raw_error))
                if raw_error is not None
                else "turn_not_completed"
            )
            raise CheckpointTrajectoryError(code, stage)

        items = _completed_items(
            client,
            thread_id=thread_id,
            turn_id=turn_id,
            turn=turn,
            require_canonical_events=True,
        )
        record.update(_safe_item_telemetry(items))

        stage = "usage"
        record["token_usage"] = await _collect_usage(
            client,
            thread_id=thread_id,
            turn_id=turn_id,
            timeout=min(timeout, usage_timeout),
        )

        stage = "final_answer"
        final_item = _final_answer_item(items)
        _require_terminal_final_answer(items, final_item)
        final = _parse_final(final_item, protocol=protocol, maximum=maximum)
        summary = final["summary"]
        record.update(
            {
                "ok": True,
                "number": final.get("number"),
                "summary_sha256": _sha256(summary),
                "summary_char_count": len(summary),
            }
        )
        if stream := _observable_stream_report(client):
            record["observable_stream_integrity"] = stream
        if transport := _transport_telemetry(client):
            record["transport_telemetry"] = transport
        record["wall_s"] = round(time.monotonic() - started, 3)
        return turn_id, record
    except asyncio.CancelledError:
        raise
    except CheckpointTrajectoryError:
        raise
    except _TrajectoryFailure as exc:
        raise CheckpointTrajectoryError(exc.code, exc.stage) from None
    except AppServerError as exc:
        raise CheckpointTrajectoryError(_app_server_trajectory_code(exc.code), stage) from None
    except Exception as exc:
        # Never include upstream exception text: it can contain model/tool data.
        raise CheckpointTrajectoryError("checkpoint_exception", stage) from exc
