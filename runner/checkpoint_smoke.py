"""Winner-lineage and patch-only runs for the experimental checkpoint design.

The v3 experiment and its frozen artifacts remain untouched.  This module is a
small executable prototype for a shorter multi-turn unit:

1. bootstrap ``n`` equivalent clean threads for round one;
2. run one bounded same-turn primary probe in isolated worktrees;
3. select a winner offline;
4. retain the winning patch and, for lineage runs, its completed thread;
5. continue from either a winner-thread fork or a patch-only fresh thread.

Codex 0.149 cannot fork a thread with no completed rollout.  Independent clean
round-one threads are therefore the only no-extra-generation bootstrap; every
later round has the strict common winner parent requested by the design.

Public JSON contains no model text, reasoning, tool arguments, commands, command
output, credentials, proxy values, or absolute private paths.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from runner.appserver import AppServerClient
from runner.checkpoint_threads import (
    CheckpointThread,
    fork_checkpoint_thread,
    start_root_thread,
)
from runner.checkpoint_trajectory import CheckpointTrajectoryError, run_checkpoint_turn
from runner.checkpoint_worktrees import seed_candidate_from_patch
from runner.codex_isolation import ManagedProjectTrust, isolated_codex_runtime
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    audit_clean_app_server,
    audit_loaded_thread_surface,
)
from runner.oauth_profile import locked_oauth_profile
from runner.quixbugs import (
    GraderRuntime,
    grade_candidate,
    load_frozen_tasks,
    preflight_grader_runtime,
)
from runner.selectors import nested_prefix_telemetry, stable_reference_telemetry
from runner.trajectory import _thread_surface_record
from runner.worktrees import (
    CandidateWorktree,
    FrozenBase,
    PatchArtifact,
    create_detached_worktrees,
    export_candidate_patch,
    freeze_base,
    remove_detached_worktree,
)

SCHEMA_VERSION = 1
_T = TypeVar("_T")
DEFAULT_MODEL = "gpt-5.6-luna"
DEFAULT_EFFORT = "max"
DEFAULT_CODEX_SHA256 = "bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827"
DEFAULT_CODEX_VERSION = "codex-cli 0.149.0"
_FIRST_CHECKPOINT_SUFFIX = (
    "Work on one bounded checkpoint only: perform one coherent inspect-act-verify cycle, "
    "then finish this turn."
)
_CONTINUE_CHECKPOINT_PROMPT = (
    "Continue the same task from the preceding checkpoint. Perform one coherent "
    "inspect-act-verify cycle, then finish this turn."
)


class CheckpointSmokeError(RuntimeError):
    """The smoke could not preserve one of its experimental invariants."""


async def _bounded_call(
    semaphore: asyncio.Semaphore,
    operation: Callable[..., Awaitable[_T]],
    /,
    *args: Any,
    **kwargs: Any,
) -> _T:
    """Run one async operation without exceeding the shared physical limit."""

    async with semaphore:
        return await operation(*args, **kwargs)


@dataclass(slots=True)
class _CandidateOutcome:
    candidate: CandidateWorktree
    thread: CheckpointThread
    lineage: dict[str, Any]
    trajectory: dict[str, Any]
    artifact: PatchArtifact
    grade: dict[str, Any]


@dataclass(slots=True)
class _MaterializedThreadCleanup:
    thread_ids: list[str]
    deleted_count: int = 0
    shell_snapshot_deleted_count: int = 0
    verified: bool = False

    def register(self, thread: CheckpointThread) -> None:
        if thread.thread_id in self.thread_ids:
            raise CheckpointSmokeError("materialized thread was registered twice")
        self.thread_ids.append(thread.thread_id)


@contextlib.asynccontextmanager
async def _delete_materialized_threads_on_exit(
    client: AppServerClient,
    *,
    profile_root: Path,
    timeout: float,
) -> AsyncIterator[_MaterializedThreadCleanup]:
    """Delete only thread IDs created by this smoke, even on ordinary failure."""

    state = _MaterializedThreadCleanup(thread_ids=[])
    try:
        yield state
    finally:
        failed = False
        for thread_id in reversed(state.thread_ids):
            try:
                response = await client.request(
                    "thread/delete",
                    {"threadId": thread_id},
                    timeout=min(timeout, 30.0),
                )
                if not isinstance(response, Mapping):
                    failed = True
                    continue
                await client.wait_notification(
                    "thread/deleted",
                    lambda params, expected=thread_id: params.get("threadId") == expected,
                    timeout=min(timeout, 30.0),
                )
                state.deleted_count += 1
            except Exception:
                failed = True
        snapshot_root = profile_root.resolve(strict=True) / "shell_snapshots"
        try:
            if not snapshot_root.exists():
                pass
            elif snapshot_root.is_symlink() or not snapshot_root.is_dir():
                failed = True
            else:
                expected_ids = set(state.thread_ids)
                for snapshot in snapshot_root.iterdir():
                    if snapshot.is_symlink() or not snapshot.is_file():
                        continue
                    thread_id = snapshot.name.split(".", 1)[0]
                    if thread_id not in expected_ids:
                        continue
                    if snapshot.resolve(strict=True).parent != snapshot_root:
                        failed = True
                        continue
                    snapshot.unlink()
                    state.shell_snapshot_deleted_count += 1
                if any(
                    item.name.split(".", 1)[0] in expected_ids for item in snapshot_root.iterdir()
                ):
                    failed = True
        except OSError:
            failed = True
        state.verified = not failed and state.deleted_count == len(state.thread_ids)
        if not state.verified:
            raise CheckpointSmokeError("materialized experiment thread cleanup failed")


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json_exclusive(path: Path, value: object) -> str:
    content = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(content)
            destination.flush()
            os.fsync(destination.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return hashlib.sha256(content).hexdigest()


def _select_task(document: Mapping[str, Any], task_id: str) -> dict[str, Any]:
    matches = [task for task in document["tasks"] if task["task_id"] == task_id]
    if len(matches) != 1:
        raise CheckpointSmokeError("the requested frozen task was not unique")
    return dict(matches[0])


def _artifact_record(artifact: PatchArtifact, output_root: Path) -> dict[str, Any]:
    return {
        "patch": artifact.patch_path.relative_to(output_root).as_posix(),
        "metadata": artifact.metadata_path.relative_to(output_root).as_posix(),
        "base_commit": artifact.base_commit,
        "head_commit": artifact.head_commit,
        "sha256": artifact.patch_sha256,
        "bytes": artifact.patch_bytes,
    }


def _running_rows(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    number_sum = 0
    number_count = 0
    token_sum = 0
    token_count = 0
    rows: list[dict[str, Any]] = []
    for ordinal, record in enumerate(records, start=1):
        trajectory = record["trajectory"]
        number = trajectory.get("number") if trajectory.get("ok") is True else None
        total_tokens = trajectory.get("turn_total_tokens")
        if isinstance(number, int) and not isinstance(number, bool):
            number_sum += number
            number_count += 1
        if isinstance(total_tokens, int) and not isinstance(total_tokens, bool):
            token_sum += total_tokens
            token_count += 1
        rows.append(
            {
                "ordinal": ordinal,
                "candidate_id": record["candidate_id"],
                "number": number,
                "number_running_count": number_count,
                "number_running_sum": number_sum,
                "number_running_mean": number_sum / number_count if number_count else None,
                "turn_total_tokens": total_tokens,
                "token_running_count": token_count,
                "token_running_sum": token_sum,
                "token_running_mean": token_sum / token_count if token_count else None,
            }
        )
    return rows


def _selection(
    records: Sequence[Mapping[str, Any]],
    *,
    round_index: int,
    maximum: int,
    tie_seed: int,
    selector: str,
    protocol: str,
) -> tuple[dict[str, Any], str]:
    candidate_ids = [record["candidate_id"] for record in records]
    if protocol == "summary-only":
        telemetry = stable_reference_telemetry(
            candidate_ids,
            trial_id=f"checkpoint-smoke-round-{round_index:02d}",
            tie_seed=tie_seed,
        )
        return telemetry, telemetry["winner"]["candidate_id"]
    numbers = [
        record["trajectory"].get("number") if record["trajectory"].get("ok") is True else None
        for record in records
    ]
    telemetry = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=f"checkpoint-smoke-round-{round_index:02d}",
        candidate_ids=candidate_ids,
        tie_seed=tie_seed,
    )
    final_prefix = telemetry["prefixes"][-1]
    winner = final_prefix["selectors"][selector]["winner"]
    if not isinstance(winner, Mapping) or not isinstance(winner.get("candidate_id"), str):
        raise CheckpointSmokeError("no complete candidate was available for selection")
    telemetry["chosen_selector"] = selector
    telemetry["chosen_winner"] = dict(winner)
    return telemetry, winner["candidate_id"]


async def _audit_child(
    client: AppServerClient,
    *,
    child: CheckpointThread,
    workspace: Path,
    system_skills_root: Path,
    trust: ManagedProjectTrust,
    timeout: float,
) -> None:
    surface = await audit_loaded_thread_surface(
        client,
        workspace=workspace,
        thread_id=child.thread_id,
        expected_system_skills_root=system_skills_root,
        managed_project_trust=trust,
        allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
        timeout=min(timeout, 30.0),
    )
    _thread_surface_record(surface)


async def _run_candidate(
    client: AppServerClient,
    *,
    candidate: CandidateWorktree,
    child: CheckpointThread,
    lineage: dict[str, Any],
    prompt: str,
    task: Mapping[str, Any],
    base: FrozenBase,
    output_root: Path,
    round_index: int,
    model: str,
    effort: str,
    protocol: str,
    maximum: int,
    timeout: float,
    usage_timeout: float,
    grade_timeout: float,
    system_skills_root: Path,
    trust: ManagedProjectTrust,
    grader_runtime: GraderRuntime,
    inherited_token_baseline: int,
) -> _CandidateOutcome:
    await _audit_child(
        client,
        child=child,
        workspace=candidate.path,
        system_skills_root=system_skills_root,
        trust=trust,
        timeout=timeout,
    )
    turn_id, trajectory = await run_checkpoint_turn(
        client,
        thread_id=child.thread_id,
        workspace=candidate.path,
        prompt=prompt,
        model=model,
        effort=effort,
        protocol=protocol,
        maximum=maximum,
        timeout=timeout,
        usage_timeout=usage_timeout,
    )
    completed_thread = CheckpointThread(thread_id=child.thread_id, last_turn_id=turn_id)
    observed_thread_total = trajectory["token_usage"]["total"]["totalTokens"]
    if observed_thread_total < inherited_token_baseline:
        raise CheckpointSmokeError("forked thread token total fell below its parent baseline")
    trajectory["inherited_token_baseline"] = inherited_token_baseline
    trajectory["turn_total_tokens"] = observed_thread_total - inherited_token_baseline
    artifact = await asyncio.to_thread(
        export_candidate_patch,
        base,
        candidate,
        output_root / "patches" / f"round-{round_index:02d}",
    )
    grade = await asyncio.to_thread(
        grade_candidate,
        candidate.candidate_id,
        candidate.path,
        task,
        timeout_seconds=grade_timeout,
        _grader_runtime=grader_runtime,
    )
    trajectory["thread_surface_verified"] = True
    trajectory["thread_surface_policy_sha256"] = LOADED_THREAD_SURFACE_POLICY_SHA256
    return _CandidateOutcome(
        candidate=candidate,
        thread=completed_thread,
        lineage=lineage,
        trajectory=trajectory,
        artifact=artifact,
        grade=grade.to_public_dict(),
    )


async def run_checkpoint_smoke(
    *,
    base_repo: str | Path,
    tasks_path: str | Path,
    task_id: str,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    expected_codex_sha256: str = DEFAULT_CODEX_SHA256,
    expected_codex_version: str = DEFAULT_CODEX_VERSION,
    model: str = DEFAULT_MODEL,
    effort: str = DEFAULT_EFFORT,
    rounds: int = 2,
    width: int = 2,
    physical_concurrency: int = 2,
    history_mode: str = "lineage",
    protocol: str = "primary",
    maximum: int = 1000,
    selector: str = "minimum",
    tie_seed: int = 20260823,
    timeout: float = 900.0,
    usage_timeout: float = 30.0,
    grade_timeout: float = 30.0,
) -> dict[str, Any]:
    """Run the real isolated OAuth smoke and persist one sanitized result."""

    if rounds < 1:
        raise ValueError("rounds must be at least one")
    if width not in {1, 2, 4, 8}:
        raise ValueError("width must be one of 1, 2, 4, or 8")
    if not 1 <= physical_concurrency <= width:
        raise ValueError("physical_concurrency must be between one and width")
    if history_mode not in {"lineage", "patch-only"}:
        raise ValueError("history_mode must be lineage or patch-only")
    if protocol not in {"primary", "summary-only"}:
        raise ValueError("protocol must be primary or summary-only")
    if protocol == "primary" and selector not in {"minimum", "beauty"}:
        raise ValueError("primary selector must be minimum or beauty")
    if protocol == "summary-only" and selector != "reference":
        raise ValueError("summary-only selector must be reference")
    # Fail before output creation, worktree creation, OAuth acquisition, or any
    # model call when the process interpreter cannot run the pinned grader.
    grader_runtime = preflight_grader_runtime()
    output_root = Path(output_dir).expanduser().absolute()
    if output_root.exists() and any(output_root.iterdir()):
        raise CheckpointSmokeError("output directory must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)

    tasks_file = Path(tasks_path).resolve(strict=True)
    tasks = load_frozen_tasks(tasks_file)
    task = _select_task(tasks, task_id)
    base = freeze_base(base_repo, task["base_commit"])
    if base.commit != tasks["base_commit"]:
        raise CheckpointSmokeError("benchmark repository and task document disagree")

    first_prompt = f"{task['task_prompt']}\n\n{_FIRST_CHECKPOINT_SUFFIX}"
    prompt_hashes = {
        "first": hashlib.sha256(first_prompt.encode()).hexdigest(),
        "continuation": hashlib.sha256(_CONTINUE_CHECKPOINT_PROMPT.encode()).hexdigest(),
    }
    public_rounds: list[dict[str, Any]] = []
    all_running: list[dict[str, Any]] = []
    winner_outcome: _CandidateOutcome | None = None
    retained_candidate: CandidateWorktree | None = None
    total_fork_count = 0
    candidate_slots = asyncio.Semaphore(physical_concurrency)

    with locked_oauth_profile(oauth_profile, base_env=os.environ) as lease:
        system_skills_root = lease.root / "skills" / ".system"
        with isolated_codex_runtime(
            oauth_profile=lease,
            codex=codex,
            read_only_paths=(base.common_git_dir,),
            expected_codex_sha256=expected_codex_sha256,
            expected_codex_version=expected_codex_version,
            base_env=os.environ,
            project_trust_target=base.checkout,
        ) as runtime:
            controller = runtime.managed_project_trust_controller
            if controller is None:
                raise CheckpointSmokeError("isolated runtime did not create project trust")
            async with AppServerClient(
                argv=runtime.argv,
                env=runtime.env,
                cwd=runtime.home,
                pass_fds=runtime.pass_fds,
                request_timeout=timeout,
            ) as client:
                preflight = await audit_clean_app_server(
                    client,
                    workspace=base.checkout,
                    instruction_sources=(),
                    expected_system_skills_root=system_skills_root,
                    allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
                    refresh_account=False,
                    target_model=model,
                    target_effort=effort,
                    timeout=min(timeout, 30.0),
                )
                async with _delete_materialized_threads_on_exit(
                    client,
                    profile_root=lease.root,
                    timeout=timeout,
                ) as thread_cleanup:
                    with controller.activate() as trust:
                        parent: CheckpointThread | None = None
                        for round_index in range(1, rounds + 1):
                            candidate_ids = tuple(
                                f"r{round_index:02d}-c{position:02d}" for position in range(width)
                            )
                            candidates = create_detached_worktrees(
                                base,
                                output_root / "worktrees",
                                candidate_ids,
                            )
                            seed_records: list[dict[str, Any]] = []
                            if winner_outcome is not None:
                                for candidate in candidates:
                                    propagated = await asyncio.to_thread(
                                        seed_candidate_from_patch,
                                        base,
                                        candidate,
                                        patch_path=winner_outcome.artifact.patch_path,
                                        expected_sha256=winner_outcome.artifact.patch_sha256,
                                        verification_dir=(
                                            output_root
                                            / "seed-verification"
                                            / f"round-{round_index:02d}"
                                        ),
                                    )
                                    seed_records.append(
                                        {
                                            "candidate_id": candidate.candidate_id,
                                            "source_round": round_index - 1,
                                            "source_winner": winner_outcome.candidate.candidate_id,
                                            "source_patch_sha256": (
                                                winner_outcome.artifact.patch_sha256
                                            ),
                                            "verified_patch_sha256": propagated.patch_sha256,
                                            "verified": True,
                                        }
                                    )

                            children: list[
                                tuple[CandidateWorktree, CheckpointThread, dict[str, Any]]
                            ] = []
                            for candidate in candidates:
                                if parent is None:
                                    child = await start_root_thread(
                                        client,
                                        workspace=candidate.path,
                                        model=model,
                                        timeout=timeout,
                                    )
                                    lineage = {
                                        "bootstrap": True,
                                        "parent_thread_sha256": None,
                                        "parent_last_turn_sha256": None,
                                        "child_thread_sha256": child.thread_sha256,
                                        "copied_turn_count": 0,
                                        "forked_through_parent_turn": False,
                                        "history_mode": "independent-root",
                                    }
                                elif history_mode == "lineage":
                                    child, lineage = await fork_checkpoint_thread(
                                        client,
                                        parent=parent,
                                        workspace=candidate.path,
                                        model=model,
                                        timeout=timeout,
                                    )
                                    lineage["bootstrap"] = False
                                    lineage["history_mode"] = "lineage"
                                    total_fork_count += 1
                                else:
                                    child = await start_root_thread(
                                        client,
                                        workspace=candidate.path,
                                        model=model,
                                        timeout=timeout,
                                    )
                                    lineage = {
                                        "bootstrap": False,
                                        "parent_thread_sha256": parent.thread_sha256,
                                        "parent_last_turn_sha256": parent.last_turn_sha256,
                                        "child_thread_sha256": child.thread_sha256,
                                        "copied_turn_count": 0,
                                        "forked_through_parent_turn": False,
                                        "history_mode": "patch-only",
                                    }
                                thread_cleanup.register(child)
                                children.append((candidate, child, lineage))

                            # Once every child has proved both inherited history and a
                            # verified winner patch, the previous winner worktree is
                            # no longer part of the live state.
                            if retained_candidate is not None and winner_outcome is not None:
                                await asyncio.to_thread(
                                    remove_detached_worktree,
                                    base,
                                    candidate_id=retained_candidate.candidate_id,
                                    path=retained_candidate.path,
                                    expected_head_commit=winner_outcome.artifact.head_commit,
                                )
                                retained_candidate = None

                            prompt = (
                                first_prompt if round_index == 1 else _CONTINUE_CHECKPOINT_PROMPT
                            )
                            inherited_token_baseline = (
                                0
                                if winner_outcome is None or history_mode == "patch-only"
                                else winner_outcome.trajectory["token_usage"]["total"][
                                    "totalTokens"
                                ]
                            )
                            try:
                                outcomes = await asyncio.gather(
                                    *(
                                        _bounded_call(
                                            candidate_slots,
                                            _run_candidate,
                                            client,
                                            candidate=candidate,
                                            child=child,
                                            lineage=lineage,
                                            prompt=prompt,
                                            task=task,
                                            base=base,
                                            output_root=output_root,
                                            round_index=round_index,
                                            model=model,
                                            effort=effort,
                                            protocol=protocol,
                                            maximum=maximum,
                                            timeout=timeout,
                                            usage_timeout=usage_timeout,
                                            grade_timeout=grade_timeout,
                                            system_skills_root=system_skills_root,
                                            trust=trust,
                                            grader_runtime=grader_runtime,
                                            inherited_token_baseline=inherited_token_baseline,
                                        )
                                        for candidate, child, lineage in children
                                    )
                                )
                            except CheckpointTrajectoryError as exc:
                                raise CheckpointSmokeError(
                                    f"checkpoint turn failed safely: {exc.code} at {exc.stage}"
                                ) from None

                            candidate_records = [
                                {
                                    "candidate_id": outcome.candidate.candidate_id,
                                    "lineage": outcome.lineage,
                                    "trajectory": outcome.trajectory,
                                    "artifact": _artifact_record(outcome.artifact, output_root),
                                    "grade": outcome.grade,
                                }
                                for outcome in outcomes
                            ]
                            selection, winner_id = _selection(
                                candidate_records,
                                round_index=round_index,
                                maximum=maximum,
                                tie_seed=tie_seed,
                                selector=selector,
                                protocol=protocol,
                            )
                            winner_outcome = next(
                                outcome
                                for outcome in outcomes
                                if outcome.candidate.candidate_id == winner_id
                            )
                            parent = winner_outcome.thread
                            retained_candidate = winner_outcome.candidate

                            for outcome in outcomes:
                                if outcome is winner_outcome:
                                    continue
                                await asyncio.to_thread(
                                    remove_detached_worktree,
                                    base,
                                    candidate_id=outcome.candidate.candidate_id,
                                    path=outcome.candidate.path,
                                    expected_head_commit=outcome.artifact.head_commit,
                                )

                            running = _running_rows(candidate_records)
                            for row in running:
                                all_running.append({"round": round_index, **row})
                            public_rounds.append(
                                {
                                    "round": round_index,
                                    "prompt_kind": "initial"
                                    if round_index == 1
                                    else "continuation",
                                    "prompt_sha256": (
                                        prompt_hashes["first"]
                                        if round_index == 1
                                        else prompt_hashes["continuation"]
                                    ),
                                    "parent_thread_sha256": outcomes[0].lineage[
                                        "parent_thread_sha256"
                                    ],
                                    "parent_last_turn_sha256": outcomes[0].lineage[
                                        "parent_last_turn_sha256"
                                    ],
                                    "seed_propagation": seed_records,
                                    "candidates": candidate_records,
                                    "running": running,
                                    "selection": selection,
                                    "winner_candidate_id": winner_id,
                                    "winner_thread_sha256": winner_outcome.thread.thread_sha256,
                                    "winner_turn_sha256": winner_outcome.thread.last_turn_sha256,
                                }
                            )

    if winner_outcome is None or retained_candidate is None:
        raise CheckpointSmokeError("smoke ended without a retained winner")

    number_sum = 0
    number_count = 0
    token_sum = 0
    token_count = 0
    cumulative: list[dict[str, Any]] = []
    for row in all_running:
        number = row["number"]
        tokens = row["turn_total_tokens"]
        if isinstance(number, int) and not isinstance(number, bool):
            number_sum += number
            number_count += 1
        if isinstance(tokens, int) and not isinstance(tokens, bool):
            token_sum += tokens
            token_count += 1
        cumulative.append(
            {
                "round": row["round"],
                "ordinal": row["ordinal"],
                "candidate_id": row["candidate_id"],
                "number": number,
                "number_cumulative_mean": number_sum / number_count if number_count else None,
                "turn_total_tokens": tokens,
                "token_cumulative_mean": token_sum / token_count if token_count else None,
            }
        )

    result = {
        "schema_version": SCHEMA_VERSION,
        "experiment": "keynespatch-v4-checkpoint-smoke",
        "status": "completed",
        "experimental": True,
        "benchmark": "QuixBugs",
        "task_id": task_id,
        "base_commit": base.commit,
        "task_prompt_sha256": task["task_prompt_sha256"],
        "model": model,
        "effort": effort,
        "round_count": rounds,
        "width": width,
        "physical_concurrency": physical_concurrency,
        "history_mode": history_mode,
        "turn_count": rounds * width,
        "protocol": protocol,
        "maximum": maximum,
        "selector": selector,
        "tie_policy": "sha256-seeded-stable-random-priority",
        "tie_seed": tie_seed,
        "checkpoint_prompts": prompt_hashes,
        "thread_fork_rpc_count": total_fork_count,
        "materialized_thread_cleanup": {
            "created_count": len(thread_cleanup.thread_ids),
            "deleted_count": thread_cleanup.deleted_count,
            "shell_snapshot_deleted_count": thread_cleanup.shell_snapshot_deleted_count,
            "verified": thread_cleanup.verified,
            "method": "thread/delete-notification-plus-exact-shell-snapshot-unlink",
        },
        "bootstrap": {
            "round_one": "independent-equivalent-clean-threads",
            "reason": "codex-0.149-cannot-fork-a-thread-without-a-completed-turn",
            "extra_generation_turns": 0,
            "subsequent_history": (
                "forked-through-common-winner-turn"
                if history_mode == "lineage"
                else "fresh-thread-with-verified-winner-patch"
            ),
            "strict_common_winner_parent_from_round": (2 if history_mode == "lineage" else None),
        },
        "preflight": preflight,
        "rounds": public_rounds,
        "cumulative": cumulative,
        "number_observations": number_count,
        "number_mean": number_sum / number_count if number_count else None,
        "turn_token_observations": token_count,
        "turn_token_mean": token_sum / token_count if token_count else None,
        "continuity": {
            "thread_history_verified": all(
                row["lineage"]["forked_through_parent_turn"]
                is (history_mode == "lineage" and round_record["round"] > 1)
                for round_record in public_rounds
                for row in round_record["candidates"]
            ),
            "thread_history_reset_verified": (
                history_mode == "patch-only"
                and all(
                    row["lineage"]["copied_turn_count"] == 0
                    and row["lineage"]["forked_through_parent_turn"] is False
                    for round_record in public_rounds[1:]
                    for row in round_record["candidates"]
                )
            ),
            "winner_patch_verified": all(
                seed["verified"] is True
                and seed["source_patch_sha256"] == seed["verified_patch_sha256"]
                for round_record in public_rounds[1:]
                for seed in round_record["seed_propagation"]
            ),
            "final_winner_candidate_id": winner_outcome.candidate.candidate_id,
            "final_winner_patch_sha256": winner_outcome.artifact.patch_sha256,
            "final_winner_worktree_retained": True,
        },
        "privacy": {
            "model_text_persisted": False,
            "reasoning_persisted": False,
            "tool_arguments_or_output_persisted": False,
            "raw_thread_or_turn_ids_persisted": False,
            "credentials_or_proxy_values_persisted": False,
        },
        "runtime": {
            "codex_version": expected_codex_version,
            "codex_sha256": expected_codex_sha256,
            "isolated_oauth_profile": True,
            "lowercase_transport_proxy_required": True,
            "grader": grader_runtime.to_public_dict(),
        },
    }
    result_sha256 = _write_json_exclusive(output_root / "checkpoint-smoke.json", result)
    return {**result, "artifact_sha256": result_sha256}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-repo", required=True)
    parser.add_argument("--tasks", required=True)
    parser.add_argument("--task-id", default="LEVENSHTEIN")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--effort", default=DEFAULT_EFFORT)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--width", type=int, default=2)
    parser.add_argument("--physical-concurrency", type=int, default=2)
    parser.add_argument("--history-mode", choices=("lineage", "patch-only"), default="lineage")
    parser.add_argument("--protocol", choices=("primary", "summary-only"), default="primary")
    parser.add_argument("--maximum", type=int, default=1000)
    parser.add_argument("--selector", choices=("minimum", "beauty", "reference"), default="minimum")
    parser.add_argument("--tie-seed", type=int, default=20260823)
    parser.add_argument("--timeout", type=float, default=900.0)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = asyncio.run(
        run_checkpoint_smoke(
            base_repo=args.base_repo,
            tasks_path=args.tasks,
            task_id=args.task_id,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            model=args.model,
            effort=args.effort,
            rounds=args.rounds,
            width=args.width,
            physical_concurrency=args.physical_concurrency,
            history_mode=args.history_mode,
            protocol=args.protocol,
            maximum=args.maximum,
            selector=args.selector,
            tie_seed=args.tie_seed,
            timeout=args.timeout,
        )
    )
    print(
        json.dumps(
            {
                "status": result["status"],
                "turn_count": result["turn_count"],
                "number_mean": result["number_mean"],
                "artifact_sha256": result["artifact_sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
