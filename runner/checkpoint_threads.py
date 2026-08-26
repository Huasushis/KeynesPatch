"""Validated runtime-temporary thread lineage for checkpoint experiments."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient


class CheckpointThreadError(RuntimeError):
    """The App Server did not prove the requested thread relationship."""


@dataclass(frozen=True, slots=True)
class CheckpointThread:
    """Raw lineage state excluded from public artifacts and managed by the caller."""

    thread_id: str
    last_turn_id: str | None

    @property
    def thread_sha256(self) -> str:
        return hashlib.sha256(self.thread_id.encode()).hexdigest()

    @property
    def last_turn_sha256(self) -> str | None:
        if self.last_turn_id is None:
            return None
        return hashlib.sha256(self.last_turn_id.encode()).hexdigest()


def _thread_from_response(
    response: object,
    *,
    workspace: Path,
    parent: CheckpointThread | None,
    expected_ephemeral: bool,
) -> CheckpointThread:
    if not isinstance(response, Mapping):
        raise CheckpointThreadError("thread RPC returned a malformed response")
    thread = response.get("thread")
    if not isinstance(thread, Mapping) or not isinstance(thread.get("id"), str):
        raise CheckpointThreadError("thread RPC returned no thread id")
    if thread.get("ephemeral") is not expected_ephemeral:
        raise CheckpointThreadError("thread RPC returned the wrong persistence mode")
    try:
        returned_cwd = Path(thread["cwd"]).resolve(strict=True)
    except (KeyError, OSError, TypeError):
        raise CheckpointThreadError("thread RPC returned an invalid workspace") from None
    if returned_cwd != workspace:
        raise CheckpointThreadError("thread RPC did not bind the requested workspace")

    turns = thread.get("turns")
    if parent is not None:
        if thread.get("forkedFromId") != parent.thread_id:
            raise CheckpointThreadError("thread/fork did not bind the requested parent")
        if not isinstance(turns, list):
            raise CheckpointThreadError("thread/fork did not return copied history")
        if parent.last_turn_id is None:
            if turns:
                raise CheckpointThreadError("empty-parent fork unexpectedly copied turns")
        else:
            turn_ids = [turn.get("id") for turn in turns if isinstance(turn, Mapping)]
            if len(turn_ids) != len(turns) or not turn_ids or turn_ids[-1] != parent.last_turn_id:
                raise CheckpointThreadError("thread/fork omitted the selected parent turn")
    return CheckpointThread(thread_id=thread["id"], last_turn_id=None)


async def start_root_thread(
    client: AppServerClient,
    *,
    workspace: str | Path,
    model: str,
    timeout: float,
    dynamic_tools: Sequence[Mapping[str, Any]] | None = None,
    experimental_raw_events: bool = False,
) -> CheckpointThread:
    """Start an empty runtime-temporary parent with no instruction sources."""

    workspace_path = Path(workspace).resolve(strict=True)
    params: dict[str, Any] = {
        "model": model,
        "modelProvider": "openai",
        "cwd": str(workspace_path),
        "approvalPolicy": "never",
        "sandbox": "workspace-write",
        "ephemeral": False,
    }
    if dynamic_tools is not None:
        if not dynamic_tools or any(not isinstance(tool, Mapping) for tool in dynamic_tools):
            raise ValueError("dynamic_tools must be a non-empty sequence of objects")
        params["dynamicTools"] = [dict(tool) for tool in dynamic_tools]
    if not isinstance(experimental_raw_events, bool):
        raise TypeError("experimental_raw_events must be boolean")
    if experimental_raw_events:
        params["experimentalRawEvents"] = True
    response = await client.request("thread/start", params, timeout=timeout)
    if not isinstance(response, Mapping) or response.get("instructionSources") != []:
        raise CheckpointThreadError("root thread instruction sources were not explicitly empty")
    return _thread_from_response(
        response,
        workspace=workspace_path,
        parent=None,
        expected_ephemeral=False,
    )


async def fork_checkpoint_thread(
    client: AppServerClient,
    *,
    parent: CheckpointThread,
    workspace: str | Path,
    model: str,
    timeout: float,
) -> tuple[CheckpointThread, dict[str, Any]]:
    """Fork through the parent's last completed turn and prove the returned lineage."""

    workspace_path = Path(workspace).resolve(strict=True)
    params: dict[str, Any] = {
        "threadId": parent.thread_id,
        "model": model,
        "modelProvider": "openai",
        "cwd": str(workspace_path),
        "approvalPolicy": "never",
        "sandbox": "workspace-write",
        # Codex 0.149 implements thread/fork by loading the parent rollout.
        # The thread must therefore be materialized in the dedicated experiment
        # profile. The owning smoke deletes every raw ID through thread/delete
        # before releasing that profile's exclusive App Server lease.
        "ephemeral": False,
    }
    if parent.last_turn_id is not None:
        params["lastTurnId"] = parent.last_turn_id
    response = await client.request("thread/fork", params, timeout=timeout)
    child = _thread_from_response(
        response,
        workspace=workspace_path,
        parent=parent,
        expected_ephemeral=False,
    )
    copied_turn_count = len(response["thread"]["turns"])
    return child, {
        "parent_thread_sha256": parent.thread_sha256,
        "parent_last_turn_sha256": parent.last_turn_sha256,
        "child_thread_sha256": child.thread_sha256,
        "copied_turn_count": copied_turn_count,
        "forked_through_parent_turn": parent.last_turn_id is not None,
    }
