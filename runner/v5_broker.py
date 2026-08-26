"""Pause V5 dynamic actions, select one proposal, and execute only the winner."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from runner.appserver import AppServerClient
from runner.codex_isolation import CONTROLLED_PERMISSION_PROFILE
from runner.selectors import nested_prefix_telemetry
from runner.v5_protocol import (
    STEP_PROTOCOLS,
    STRATEGIC_LOWER_RULE,
    STRATEGIC_RULES,
    STRATEGIC_UPPER_RULE,
    StepProposal,
    V5ProtocolError,
    parse_step_call,
    protocol_error_code,
)

STEP_POLICIES = ("minimum", "beauty", "self-risk", "random")
MAX_TOOL_OUTPUT_BYTES = 32_768
_RANDOM_NAMESPACE = "keynespatch-v5-action-only-random-v1"


class V5BrokerError(RuntimeError):
    """The proposal barrier or winner action violated a V5 invariant."""


@dataclass(frozen=True, slots=True)
class ActionExecution:
    """Tool response for the model plus a content-safe public record."""

    success: bool
    response_text: str
    public: Mapping[str, Any]


CommandExecutor = Callable[[Sequence[str], Path, float], Awaitable[ActionExecution]]


class StepBroker:
    """One-shot barrier for an independently generated candidate pool."""

    def __init__(
        self,
        *,
        candidates_by_thread: Mapping[str, str],
        protocol: str,
        maximum: int = 1000,
    ) -> None:
        if protocol not in STEP_PROTOCOLS:
            raise ValueError("invalid V5 protocol")
        candidates = dict(candidates_by_thread)
        if not candidates or any(
            not isinstance(thread_id, str)
            or not thread_id
            or not isinstance(candidate_id, str)
            or not candidate_id
            for thread_id, candidate_id in candidates.items()
        ):
            raise ValueError("candidate thread map must be non-empty text pairs")
        if len(set(candidates.values())) != len(candidates):
            raise ValueError("candidate IDs must be unique")
        self.protocol = protocol
        self.maximum = maximum
        self._candidates_by_thread = candidates
        self._candidate_order = tuple(candidates.values())
        loop = asyncio.get_running_loop()
        self._decisions: dict[str, asyncio.Future[Mapping[str, Any]]] = {
            candidate_id: loop.create_future() for candidate_id in self._candidate_order
        }
        self._proposals: dict[str, StepProposal] = {}
        self._proposal_elapsed_ms: dict[str, int] = {}
        self._failures: dict[str, str] = {}
        self._condition = asyncio.Condition()
        self._released = False
        self._started = time.monotonic()

    @property
    def candidate_ids(self) -> tuple[str, ...]:
        return self._candidate_order

    async def handle(self, params: Mapping[str, Any]) -> Mapping[str, Any]:
        """AppServerClient handler for ``item/tool/call`` reverse requests."""

        thread_id = params.get("threadId")
        candidate_id = (
            self._candidates_by_thread.get(thread_id) if isinstance(thread_id, str) else None
        )
        if candidate_id is None:
            raise V5ProtocolError("dynamic call came from an unexpected thread")
        try:
            proposal = parse_step_call(
                params,
                candidate_id=candidate_id,
                expected_thread_id=thread_id,
                protocol=self.protocol,
                maximum=self.maximum,
            )
        except V5ProtocolError as exc:
            await self.mark_failed(
                candidate_id,
                f"invalid_dynamic_call_{protocol_error_code(exc)}",
            )
            raise

        async with self._condition:
            if candidate_id in self._proposals or candidate_id in self._failures:
                self._failures[candidate_id] = "multiple_dynamic_calls"
                self._condition.notify_all()
                raise V5ProtocolError("candidate submitted more than one dynamic call")
            self._proposals[candidate_id] = proposal
            self._proposal_elapsed_ms[candidate_id] = round(
                (time.monotonic() - self._started) * 1000
            )
            self._condition.notify_all()
        return await asyncio.shield(self._decisions[candidate_id])

    async def mark_failed(self, candidate_id: str, code: str) -> None:
        if candidate_id not in self._decisions:
            raise ValueError("unknown candidate ID")
        if not isinstance(code, str) or not code:
            raise ValueError("failure code must be non-empty")
        async with self._condition:
            if candidate_id not in self._proposals:
                self._failures.setdefault(candidate_id, code)
            self._condition.notify_all()

    async def wait_ready(self, *, timeout: float) -> tuple[StepProposal, ...]:
        """Wait until every candidate proposed once or reached a safe failure."""

        await self.wait_candidates_ready(self._candidate_order, timeout=timeout)
        return tuple(
            self._proposals[candidate_id]
            for candidate_id in self._candidate_order
            if candidate_id in self._proposals
        )

    async def wait_candidates_ready(
        self,
        candidate_ids: Sequence[str],
        *,
        timeout: float,
    ) -> None:
        """Wait for a subset, allowing bounded waves without executing actions."""

        if timeout <= 0:
            raise ValueError("timeout must be positive")
        expected = tuple(candidate_ids)
        if (
            not expected
            or len(set(expected)) != len(expected)
            or any(candidate_id not in self._decisions for candidate_id in expected)
        ):
            raise ValueError("candidate subset is invalid")

        async def wait() -> None:
            async with self._condition:
                while any(
                    candidate_id not in self._proposals and candidate_id not in self._failures
                    for candidate_id in expected
                ):
                    await self._condition.wait()

        try:
            await asyncio.wait_for(wait(), timeout=timeout)
        except TimeoutError as exc:
            raise V5BrokerError("candidate proposal barrier timed out") from exc

    def failures(self) -> dict[str, str]:
        return {
            candidate_id: self._failures[candidate_id]
            for candidate_id in self._candidate_order
            if candidate_id in self._failures
        }

    def proposal_records(self) -> list[dict[str, Any]]:
        """Return action-redacted proposals in registered candidate order."""

        records: list[dict[str, Any]] = []
        for candidate_id in self._candidate_order:
            proposal = self._proposals.get(candidate_id)
            if proposal is None:
                records.append(
                    {
                        "candidate_id": candidate_id,
                        "status": "failed",
                        "failure_code": self._failures.get(candidate_id, "missing"),
                    }
                )
                continue
            records.append(
                {
                    **proposal.public_record(),
                    "status": "complete",
                    "proposal_elapsed_ms": self._proposal_elapsed_ms[candidate_id],
                }
            )
        return records

    def release(self, *, winner_id: str, execution: ActionExecution) -> None:
        """Return the action result to the winner and non-execution to every loser."""

        if self._released:
            raise V5BrokerError("proposal barrier was already released")
        if winner_id not in self._proposals:
            raise V5BrokerError("winner did not submit a valid proposal")
        winner_response = {
            "contentItems": [
                {
                    "type": "inputText",
                    "text": (
                        f"{execution.response_text}\n\n"
                        "This selected step is complete. Do not call any tool again in "
                        "this turn; briefly summarize this step and stop."
                    ),
                }
            ],
            "success": execution.success,
        }
        loser_response = {
            "contentItems": [
                {
                    "type": "inputText",
                    "text": "This proposed action was not executed. Stop this turn.",
                }
            ],
            "success": False,
        }
        for candidate_id, future in self._decisions.items():
            if future.done():
                continue
            future.set_result(winner_response if candidate_id == winner_id else loser_response)
        self._released = True

    def cancel(self) -> None:
        """Cancel unresolved handlers during a failed orchestration round."""

        for future in self._decisions.values():
            if not future.done():
                future.cancel()


def _stable_priority(
    candidate_ids: Sequence[str], *, trial_id: str, tie_seed: int
) -> tuple[list[str], str]:
    payload = json.dumps(
        {
            "candidate_count": len(candidate_ids),
            "namespace": _RANDOM_NAMESPACE,
            "tie_seed": tie_seed,
            "trial_id": trial_id,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    round_seed = hashlib.sha256(payload).digest()
    priority = sorted(
        candidate_ids,
        key=lambda candidate_id: (
            hashlib.sha256(round_seed + b"\0" + candidate_id.encode()).digest(),
            candidate_id,
        ),
    )
    return priority, round_seed.hex()


def select_step_winner(
    *,
    candidate_ids: Sequence[str],
    proposals: Sequence[StepProposal],
    policy: str,
    maximum: int,
    trial_id: str,
    tie_seed: int,
    beauty_rule: str = STRATEGIC_LOWER_RULE,
) -> tuple[str, dict[str, Any]]:
    """Select within one arm; candidates are never reused across arm calls."""

    if policy not in STEP_POLICIES:
        raise ValueError("invalid V5 selection policy")
    if beauty_rule not in STRATEGIC_RULES:
        raise ValueError("invalid beauty reference rule")
    stable_ids = list(candidate_ids)
    if len(stable_ids) not in {1, 2, 4, 8} or len(set(stable_ids)) != len(stable_ids):
        raise ValueError("candidate IDs must be a unique V5 width")
    by_id = {proposal.candidate_id: proposal for proposal in proposals}
    if len(by_id) != len(proposals) or any(
        candidate_id not in stable_ids for candidate_id in by_id
    ):
        raise ValueError("proposals did not match the candidate pool")
    if not by_id:
        raise V5BrokerError("no candidate submitted a valid proposal")
    priority, random_seed = _stable_priority(stable_ids, trial_id=trial_id, tie_seed=tie_seed)

    if policy == "random":
        eligible_priority = [candidate_id for candidate_id in priority if candidate_id in by_id]
        winner_id = eligible_priority[0]
        telemetry = {
            "schema_version": 1,
            "policy": "random",
            "trial_id": trial_id,
            "candidate_count": len(stable_ids),
            "complete_count": len(by_id),
            "failed_count": len(stable_ids) - len(by_id),
            "candidate_ids": stable_ids,
            "eligible_candidate_ids": [
                candidate_id for candidate_id in stable_ids if candidate_id in by_id
            ],
            "failed_candidate_ids": [
                candidate_id for candidate_id in stable_ids if candidate_id not in by_id
            ],
            "tie_break_round_seed_sha256": random_seed,
            "stable_candidate_priority": priority,
            "winner": {"candidate_id": winner_id},
        }
        return winner_id, telemetry

    if policy == "self-risk" and any(proposal.number is None for proposal in proposals):
        raise ValueError("self-risk policy requires numbered proposals")
    if policy in {"minimum", "beauty"} and any(proposal.number is None for proposal in proposals):
        raise ValueError("number policies require numbered proposals")
    selector = "minimum" if policy == "self-risk" else policy
    numbers = [
        by_id[candidate_id].number if candidate_id in by_id else None for candidate_id in stable_ids
    ]
    nested = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=stable_ids,
        tie_seed=tie_seed,
    )
    final = nested["prefixes"][-1]
    exact_target_numerator = final["exact_target_numerator"]
    exact_target_denominator = final["exact_target_denominator"]
    beauty_selector = final["selectors"]["beauty"]
    if beauty_rule == STRATEGIC_UPPER_RULE:
        complete_numbers = {
            result["candidate_id"]: result["number"]
            for result in final["candidate_results"]
            if result["status"] == "complete"
        }
        complete_count = len(complete_numbers)
        exact_target_numerator = complete_count * maximum + 2 * final["sum"]
        exact_target_denominator = 3 * complete_count
        distances = {
            candidate_id: abs(number * exact_target_denominator - exact_target_numerator)
            for candidate_id, number in complete_numbers.items()
        }
        minimum_distance = min(distances.values())
        beauty_ties = [
            candidate_id
            for candidate_id in final["stable_candidate_priority"]
            if candidate_id in distances and distances[candidate_id] == minimum_distance
        ]
        beauty_winner_id = beauty_ties[0]
        beauty_selector = {
            "ties": beauty_ties,
            "tie_count": len(beauty_ties),
            "winner": {
                "candidate_id": beauty_winner_id,
                "number": complete_numbers[beauty_winner_id],
            },
            "exact_distance_numerator": minimum_distance,
            "exact_distance_denominator": exact_target_denominator,
        }
    selected_telemetry = beauty_selector if selector == "beauty" else final["selectors"][selector]
    winner = selected_telemetry["winner"]
    if not isinstance(winner, Mapping) or not isinstance(winner.get("candidate_id"), str):
        raise V5BrokerError("selector returned no winner")
    winner_id = winner["candidate_id"]
    telemetry = {
        "schema_version": 1,
        "policy": policy,
        "trial_id": trial_id,
        "candidate_count": len(stable_ids),
        "complete_count": final["complete_count"],
        "failed_count": final["failed_count"],
        "candidate_ids": stable_ids,
        "candidate_results": final["candidate_results"],
        "sum": final["sum"],
        "mean": final["mean"],
        "normalized_mean": final["normalized_mean"],
        "exact_target_numerator": exact_target_numerator,
        "exact_target_denominator": exact_target_denominator,
        "population_variance": final["population_variance"],
        "observed_minimum": final["observed_minimum"],
        "observed_maximum": final["observed_maximum"],
        "unique_count": final["unique_count"],
        "tie_break_round_seed_sha256": final["tie_break_round_seed_sha256"],
        "stable_candidate_priority": final["stable_candidate_priority"],
        "ties": selected_telemetry["ties"],
        "winner": dict(winner),
    }
    if beauty_rule == STRATEGIC_UPPER_RULE:
        telemetry["beauty_reference_rule"] = beauty_rule
    if selector == "beauty":
        telemetry["exact_distance_numerator"] = beauty_selector["exact_distance_numerator"]
        telemetry["exact_distance_denominator"] = beauty_selector["exact_distance_denominator"]
    return winner_id, telemetry


def _bounded_text(value: object, *, maximum_bytes: int = MAX_TOOL_OUTPUT_BYTES) -> str:
    text = value if isinstance(value, str) else ""
    encoded = text.encode(errors="replace")
    if len(encoded) <= maximum_bytes:
        return text
    marker = b"\n[output truncated by KeynesPatch]"
    return (encoded[: maximum_bytes - len(marker)] + marker).decode(errors="replace")


async def _command_action(
    client: AppServerClient,
    *,
    argv: Sequence[str],
    workspace: Path,
    permissions_profile: str,
    timeout: float,
) -> ActionExecution:
    result = await client.request(
        "command/exec",
        {
            "command": list(argv),
            "cwd": str(workspace),
            "timeoutMs": round(timeout * 1000),
            "outputBytesCap": MAX_TOOL_OUTPUT_BYTES,
            "permissionProfile": permissions_profile,
        },
        timeout=timeout + 5,
    )
    exit_code = result.get("exitCode")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise V5BrokerError("command/exec returned no exit code")
    response = json.dumps(
        {
            "exit_code": exit_code,
            "stdout": _bounded_text(result.get("stdout")),
            "stderr": _bounded_text(result.get("stderr")),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    encoded = response.encode()
    return ActionExecution(
        success=True,
        response_text=response,
        public={
            "status": "executed",
            "action_kind": "command",
            "exit_code": exit_code,
            "result_sha256": hashlib.sha256(encoded).hexdigest(),
            "result_bytes": len(encoded),
        },
    )


async def _patch_action(
    client: AppServerClient,
    *,
    proposal: StepProposal,
    workspace: Path,
    permissions_profile: str,
    timeout: float,
) -> ActionExecution:
    name_hash = hashlib.sha256(proposal.call_id.encode()).hexdigest()[:20]
    patch_path = workspace / f".keynespatch-{name_hash}.patch"
    workspace_resolved = workspace.resolve(strict=True)
    if patch_path.parent.resolve(strict=True) != workspace_resolved:
        raise V5BrokerError("temporary patch path escaped the workspace")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(patch_path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(str(proposal.action["patch"]).encode())
            destination.flush()
            os.fsync(destination.fileno())
        common = {
            "cwd": str(workspace_resolved),
            "timeoutMs": round(timeout * 1000),
            "outputBytesCap": MAX_TOOL_OUTPUT_BYTES,
            "permissionProfile": permissions_profile,
        }
        checked = await client.request(
            "command/exec",
            {**common, "command": ["git", "apply", "--check", str(patch_path)]},
            timeout=timeout + 5,
        )
        check_exit = checked.get("exitCode")
        if isinstance(check_exit, bool) or not isinstance(check_exit, int):
            raise V5BrokerError("git apply --check returned no exit code")
        if check_exit != 0:
            response = json.dumps(
                {
                    "applied": False,
                    "stderr": _bounded_text(checked.get("stderr")),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            encoded = response.encode()
            return ActionExecution(
                success=False,
                response_text=response,
                public={
                    "status": "rejected",
                    "action_kind": "patch",
                    "exit_code": check_exit,
                    "result_sha256": hashlib.sha256(encoded).hexdigest(),
                    "result_bytes": len(encoded),
                },
            )
        applied = await client.request(
            "command/exec",
            {**common, "command": ["git", "apply", str(patch_path)]},
            timeout=timeout + 5,
        )
        apply_exit = applied.get("exitCode")
        if isinstance(apply_exit, bool) or not isinstance(apply_exit, int):
            raise V5BrokerError("git apply returned no exit code")
        response = json.dumps(
            {
                "applied": apply_exit == 0,
                "stderr": _bounded_text(applied.get("stderr")),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        encoded = response.encode()
        return ActionExecution(
            success=apply_exit == 0,
            response_text=response,
            public={
                "status": "executed" if apply_exit == 0 else "failed",
                "action_kind": "patch",
                "exit_code": apply_exit,
                "result_sha256": hashlib.sha256(encoded).hexdigest(),
                "result_bytes": len(encoded),
            },
        )
    finally:
        try:
            patch_path.unlink()
        except FileNotFoundError:
            pass


def _workspace_file(workspace: Path, raw_path: object) -> Path:
    if not isinstance(raw_path, str) or not raw_path or "\0" in raw_path or "\\" in raw_path:
        raise V5BrokerError("file action path is invalid")
    relative = PurePosixPath(raw_path)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise V5BrokerError("file action path is invalid")
    if relative.parts[0] == ".git" or any(part.startswith(".env") for part in relative.parts):
        raise V5BrokerError("file action path is denied")
    target = workspace.joinpath(*relative.parts)
    try:
        parent = target.parent.resolve(strict=True)
    except OSError as exc:
        raise V5BrokerError("file action parent does not exist") from exc
    if parent != workspace and workspace not in parent.parents:
        raise V5BrokerError("file action path escaped the workspace")
    if target.is_symlink():
        raise V5BrokerError("file action target must not be a symlink")
    if target.exists():
        try:
            resolved = target.resolve(strict=True)
        except OSError as exc:
            raise V5BrokerError("file action target is unavailable") from exc
        if resolved != workspace and workspace not in resolved.parents:
            raise V5BrokerError("file action target escaped the workspace")
        if not resolved.is_file():
            raise V5BrokerError("file action target must be a regular file")
    return target


def _atomic_write_text(target: Path, content: str, *, call_id: str) -> None:
    mode = target.stat().st_mode & 0o777 if target.exists() else 0o644
    name_hash = hashlib.sha256(call_id.encode()).hexdigest()[:20]
    temporary = target.parent / f".keynespatch-write-{name_hash}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(content.encode())
            destination.flush()
            os.fsync(destination.fileno())
            os.fchmod(destination.fileno(), mode)
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _file_execution_record(
    *,
    action_kind: str,
    status: str,
    response: str,
    success: bool,
    extra: Mapping[str, Any] | None = None,
) -> ActionExecution:
    encoded = response.encode()
    return ActionExecution(
        success=success,
        response_text=response,
        public={
            "status": status,
            "action_kind": action_kind,
            "result_sha256": hashlib.sha256(encoded).hexdigest(),
            "result_bytes": len(encoded),
            **dict(extra or {}),
        },
    )


def _write_file_action(*, proposal: StepProposal, workspace: Path) -> ActionExecution:
    target = _workspace_file(workspace, proposal.action["path"])
    _atomic_write_text(target, str(proposal.action["content"]), call_id=proposal.call_id)
    response = '{"written":true}'
    return _file_execution_record(
        action_kind="write_file",
        status="executed",
        response=response,
        success=True,
    )


def _replace_action(*, proposal: StepProposal, workspace: Path) -> ActionExecution:
    target = _workspace_file(workspace, proposal.action["path"])
    if not target.exists():
        response = '{"replaced":false,"reason":"file_not_found"}'
        return _file_execution_record(
            action_kind="replace",
            status="rejected",
            response=response,
            success=False,
            extra={"match_count": 0},
        )
    try:
        source = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise V5BrokerError("replace target is not readable UTF-8") from exc
    old = str(proposal.action["old"])
    match_count = source.count(old)
    if match_count != 1:
        response = json.dumps(
            {"replaced": False, "reason": "match_count", "match_count": match_count},
            separators=(",", ":"),
        )
        return _file_execution_record(
            action_kind="replace",
            status="rejected",
            response=response,
            success=False,
            extra={"match_count": match_count},
        )
    updated = source.replace(old, str(proposal.action["new"]), 1)
    _atomic_write_text(target, updated, call_id=proposal.call_id)
    response = '{"replaced":true,"match_count":1}'
    return _file_execution_record(
        action_kind="replace",
        status="executed",
        response=response,
        success=True,
        extra={"match_count": 1},
    )


async def execute_step_action(
    client: AppServerClient,
    *,
    proposal: StepProposal,
    workspace: str | Path,
    timeout: float,
    permissions_profile: str = CONTROLLED_PERMISSION_PROFILE,
    command_executor: CommandExecutor | None = None,
) -> ActionExecution:
    """Execute exactly one already-selected action inside its candidate root."""

    if timeout <= 0:
        raise ValueError("timeout must be positive")
    root = Path(workspace).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("workspace must be a directory")
    kind = proposal.action["kind"]
    if kind == "finish":
        response = '{"finished":true}'
        return ActionExecution(
            success=True,
            response_text=response,
            public={
                "status": "finished",
                "action_kind": "finish",
                "result_sha256": hashlib.sha256(response.encode()).hexdigest(),
                "result_bytes": len(response.encode()),
            },
        )
    if kind == "command":
        if command_executor is not None:
            return await command_executor(proposal.action["argv"], root, timeout)
        return await _command_action(
            client,
            argv=proposal.action["argv"],
            workspace=root,
            permissions_profile=permissions_profile,
            timeout=timeout,
        )
    if kind == "patch":
        return await _patch_action(
            client,
            proposal=proposal,
            workspace=root,
            permissions_profile=permissions_profile,
            timeout=timeout,
        )
    if kind == "replace":
        return _replace_action(proposal=proposal, workspace=root)
    if kind == "write_file":
        return _write_file_action(proposal=proposal, workspace=root)
    raise V5BrokerError("validated proposal had an unknown action kind")
