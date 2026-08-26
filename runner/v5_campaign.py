"""Run one independent V5 action-boundary arm on a frozen benchmark task."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import stat
import time
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient
from runner.checkpoint_smoke import (
    DEFAULT_CODEX_SHA256,
    DEFAULT_CODEX_VERSION,
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    _artifact_record,
    _delete_materialized_threads_on_exit,
    _select_task,
    _write_json_exclusive,
)
from runner.checkpoint_threads import (
    CheckpointThread,
    fork_checkpoint_thread,
    start_root_thread,
)
from runner.checkpoint_worktrees import seed_candidate_from_patch
from runner.codex_isolation import isolated_codex_runtime
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    audit_clean_app_server,
    audit_loaded_thread_surface,
)
from runner.oauth_profile import locked_oauth_profile
from runner.quixbugs import (
    grade_candidate,
    load_frozen_tasks,
    preflight_grader_runtime,
)
from runner.trajectory import _thread_surface_record
from runner.v5_broker import (
    CommandExecutor,
    StepBroker,
    execute_step_action,
    select_step_winner,
)
from runner.v5_protocol import (
    STEP_PROTOCOLS,
    STEP_WIRE_FORMAT,
    STRATEGIC_LOWER_RULE,
    STRATEGIC_RULE_SCHEDULES,
    schema_sha256,
    step_input_schema,
    step_prompt,
    step_tool_spec,
    strategic_rule_for_step,
)
from runner.v5_trajectory import (
    StartedStepTurn,
    V5TrajectoryError,
    audit_pre_release_items,
    audit_raw_step_argument_order,
    collect_probe_usage,
    finish_step_turn,
    interrupt_failed_step_turn,
    start_step_turn,
)
from runner.worktrees import (
    CandidateWorktree,
    PatchArtifact,
    create_detached_worktrees,
    export_candidate_patch,
    freeze_base,
    remove_detached_worktree,
)

SCHEMA_VERSION = 1
MAX_CONTEXT_ARGUMENT_CHARS = 4_000
MAX_CONTEXT_STREAM_CHARS = 8_000
MAX_SELECTED_HISTORY_CHARS = 40_000


class V5CampaignError(RuntimeError):
    """One V5 arm could not preserve its registered experimental invariants."""


def _design_name(protocol: str) -> str:
    return (
        "v6-strategic-routing-action-boundary"
        if protocol == "strategic"
        else "v5-dynamic-tool-action-boundary"
    )


def _number_prompt_role(protocol: str) -> str | None:
    return {
        "primary": "undefined-legacy-control",
        "strategic": "p-beauty-game",
        "self-risk": "predicted-grader-failure",
        "action-only": None,
    }[protocol]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _tie_block_id(*, task_id: str, width: int, step: int) -> str:
    """Return an arm-independent randomization block for selector ties."""

    if not task_id or width not in {1, 2, 4, 8} or step < 1:
        raise ValueError("invalid tie randomization block")
    return f"{task_id}-n{width}-step-{step:02d}"


def _clip_context(value: object, maximum: int) -> str:
    text = value if isinstance(value, str) else ""
    if len(text) <= maximum:
        return text
    return f"{text[: maximum - 24]}[context truncated]"


def _selected_observation(
    *,
    action: Mapping[str, Any],
    action_result: str,
    grade_status: str,
) -> dict[str, Any]:
    """Build number-free working memory; this value is never an artifact."""

    kind = action.get("kind")
    if kind == "command":
        remaining = MAX_CONTEXT_ARGUMENT_CHARS
        argv: list[str] = []
        for raw in action.get("argv", []):
            argument = _clip_context(raw, remaining) if remaining > 24 else "[truncated]"
            argv.append(argument)
            remaining -= len(argument)
            if remaining <= 24:
                break
        action_record: dict[str, Any] = {"kind": "command", "argv": argv}
    elif kind == "replace":
        action_record = {"kind": "replace", "path": action.get("path")}
    else:
        action_record = {"kind": kind}
    try:
        parsed_result = json.loads(action_result)
    except json.JSONDecodeError as exc:
        raise V5CampaignError("selected action returned invalid JSON") from exc
    if not isinstance(parsed_result, dict):
        raise V5CampaignError("selected action result must be a JSON object")
    for stream_name in ("stdout", "stderr"):
        if stream_name in parsed_result:
            parsed_result[stream_name] = _clip_context(
                parsed_result[stream_name], MAX_CONTEXT_STREAM_CHARS
            )
    return {
        "action": action_record,
        "result": parsed_result,
        "frozen_grader_status": grade_status,
    }


def _render_selected_history(
    observations: Sequence[Mapping[str, Any]],
) -> tuple[str, int]:
    rendered = [
        json.dumps(item, ensure_ascii=False, separators=(",", ":")) for item in observations
    ]
    selected: list[str] = []
    character_count = 0
    for item in reversed(rendered):
        additional = len(item) + (1 if selected else 0)
        if selected and character_count + additional > MAX_SELECTED_HISTORY_CHARS:
            break
        if not selected and additional > MAX_SELECTED_HISTORY_CHARS:
            item = item[: MAX_SELECTED_HISTORY_CHARS - 24] + "[context truncated]"
            additional = len(item)
        selected.append(item)
        character_count += additional
    selected.reverse()
    return "\n".join(selected), len(selected)


def _append_private_action_trace(
    root: Path,
    *,
    step_index: int,
    candidate_id: str,
    action: Mapping[str, Any],
    action_result: str,
    patch_sha256: str,
    grade_status: str,
) -> None:
    """Retain executed actions for local debugging, never in the public run."""

    path = root / "selected-actions.jsonl"
    payload = {
        "schema_version": 1,
        "step": step_index,
        "candidate_id": candidate_id,
        "action": dict(action),
        "action_result": json.loads(action_result),
        "patch_sha256": patch_sha256,
        "grade_status": grade_status,
    }
    content = _canonical_trace_json(payload) + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise V5CampaignError("private action trace identity is unsafe")
        os.write(descriptor, content)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _canonical_trace_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


async def _audit_candidate_thread(
    client: AppServerClient,
    *,
    thread: CheckpointThread,
    workspace: Path,
    system_skills_root: Path,
    trust: Any,
    timeout: float,
) -> dict[str, Any]:
    surface = await audit_loaded_thread_surface(
        client,
        workspace=workspace,
        thread_id=thread.thread_id,
        expected_system_skills_root=system_skills_root,
        managed_project_trust=trust,
        allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
        timeout=min(timeout, 30.0),
    )
    record = _thread_surface_record(surface)
    return {
        **record,
        "policy_sha256": LOADED_THREAD_SURFACE_POLICY_SHA256,
    }


async def _mark_if_turn_ends_before_proposal(
    client: AppServerClient,
    *,
    started: StartedStepTurn,
    broker: StepBroker,
    timeout: float,
) -> None:
    try:
        await client.wait_notification(
            "turn/completed",
            lambda params: (
                params.get("threadId") == started.thread_id
                and isinstance(params.get("turn"), Mapping)
                and params["turn"].get("id") == started.turn_id
            ),
            timeout=timeout,
        )
        await broker.mark_failed(started.candidate_id, "turn_ended_before_dynamic_call")
    except asyncio.CancelledError:
        raise
    except Exception:
        await broker.mark_failed(started.candidate_id, "turn_monitor_failed")


async def _start_wave(
    client: AppServerClient,
    *,
    broker: StepBroker,
    wave: Sequence[tuple[CandidateWorktree, CheckpointThread]],
    prompt: str,
    model: str,
    effort: str,
    timeout: float,
) -> list[StartedStepTurn]:
    started = await asyncio.gather(
        *(
            start_step_turn(
                client,
                candidate_id=candidate.candidate_id,
                thread_id=thread.thread_id,
                workspace=candidate.path,
                prompt=prompt,
                model=model,
                effort=effort,
                timeout=timeout,
            )
            for candidate, thread in wave
        )
    )
    monitors = [
        asyncio.create_task(
            _mark_if_turn_ends_before_proposal(
                client,
                started=item,
                broker=broker,
                timeout=timeout,
            )
        )
        for item in started
    ]
    try:
        await broker.wait_candidates_ready(
            [item.candidate_id for item in started],
            timeout=timeout,
        )
    finally:
        for monitor in monitors:
            if not monitor.done():
                monitor.cancel()
        await asyncio.gather(*monitors, return_exceptions=True)
    return list(started)


def _running_record(
    *,
    all_numbers: Sequence[int],
    selected_numbers: Sequence[int],
    all_probe_tokens: Sequence[int],
) -> dict[str, Any]:
    return {
        "number_count": len(all_numbers),
        "number_sum": sum(all_numbers),
        "number_mean": sum(all_numbers) / len(all_numbers) if all_numbers else None,
        "selected_number_count": len(selected_numbers),
        "selected_number_sum": sum(selected_numbers),
        "selected_number_mean": (
            sum(selected_numbers) / len(selected_numbers) if selected_numbers else None
        ),
        "probe_total_token_count": len(all_probe_tokens),
        "probe_total_token_sum": sum(all_probe_tokens),
        "probe_total_token_mean": (
            sum(all_probe_tokens) / len(all_probe_tokens) if all_probe_tokens else None
        ),
    }


async def run_v5_campaign(
    *,
    base_repo: str | Path,
    tasks_path: str | Path,
    task_id: str,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    benchmark: str = "quixbugs",
    policy: str,
    protocol: str,
    width: int,
    maximum: int = 1000,
    max_steps: int = 8,
    physical_concurrency: int = 2,
    history_mode: str = "fresh-step",
    strategic_rule_schedule: str = "lower-only",
    tie_seed: int = 20260824,
    expected_codex_sha256: str = DEFAULT_CODEX_SHA256,
    expected_codex_version: str = DEFAULT_CODEX_VERSION,
    model: str = DEFAULT_MODEL,
    effort: str = DEFAULT_EFFORT,
    timeout: float = 900.0,
    usage_timeout: float = 30.0,
    action_timeout: float = 120.0,
    grade_timeout: float = 30.0,
) -> dict[str, Any]:
    """Run a single policy arm; separate calls never share candidate pools."""

    if protocol not in STEP_PROTOCOLS:
        raise ValueError("invalid V5 protocol")
    if benchmark not in {"quixbugs", "swebench-lite"}:
        raise ValueError("benchmark must be quixbugs or swebench-lite")
    valid_pair = {
        "primary": {"minimum", "beauty"},
        "strategic": {"minimum", "beauty"},
        "self-risk": {"self-risk"},
        "action-only": {"random"},
    }
    if policy not in valid_pair[protocol]:
        raise ValueError("policy and protocol are incompatible")
    if width not in {1, 2, 4, 8}:
        raise ValueError("width must be one of 1, 2, 4, or 8")
    if not 1 <= physical_concurrency <= width:
        raise ValueError("physical_concurrency must be between one and width")
    if max_steps < 1:
        raise ValueError("max_steps must be positive")
    if history_mode not in {"fresh-step", "lineage"}:
        raise ValueError("history_mode must be fresh-step or lineage")
    if strategic_rule_schedule not in STRATEGIC_RULE_SCHEDULES:
        raise ValueError("invalid strategic rule schedule")
    if protocol != "strategic" and strategic_rule_schedule != "lower-only":
        raise ValueError("strategic rule schedules require the strategic protocol")
    if any(value <= 0 for value in (timeout, usage_timeout, action_timeout, grade_timeout)):
        raise ValueError("timeouts must be positive")
    artifact_prefix = "v6" if protocol == "strategic" else "v5"

    output_root = Path(output_dir).expanduser().absolute()
    if output_root.exists() and any(output_root.iterdir()):
        raise V5CampaignError("output directory must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)
    campaign_started_monotonic = time.monotonic()
    tasks_file = Path(tasks_path).resolve(strict=True)
    command_executor: CommandExecutor | None = None
    private_grader_root: Path | None = None
    if benchmark == "quixbugs":
        grader_runtime = preflight_grader_runtime()
        tasks = load_frozen_tasks(tasks_file)
        benchmark_record = {
            "name": "QuixBugs",
            "private_grader_material_in_candidate": False,
        }
    else:
        from runner.swebench import (
            load_frozen_swebench_tasks,
            preflight_swebench_grader,
            swebench_command_executor,
        )

        tasks = load_frozen_swebench_tasks(tasks_file)
        grader_runtime = preflight_swebench_grader(tasks)
        command_executor = swebench_command_executor(grader_runtime)
        private_grader_root = output_root.parent / (f".{output_root.name}.swebench-grader-private")
        if private_grader_root.exists() and any(private_grader_root.iterdir()):
            raise V5CampaignError("private grader directory must be absent or empty")
        private_grader_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        benchmark_record = {
            "name": "SWE-bench Lite",
            "dataset": tasks["dataset"],
            "split": tasks["split"],
            "image_id": grader_runtime.image_id,
            "image_head": grader_runtime.image_head,
            "fail_to_pass_count": grader_runtime.fail_to_pass_count,
            "pass_to_pass_count": grader_runtime.pass_to_pass_count,
            "private_grader_material_in_candidate": False,
            "commands_use_official_image": True,
            "command_network_enabled": False,
        }
    task = _select_task(tasks, task_id)
    base = freeze_base(base_repo, task["base_commit"])
    if base.commit != tasks["base_commit"]:
        raise V5CampaignError("benchmark repository and task document disagree")

    active_broker: StepBroker | None = None
    live_candidates: dict[str, CandidateWorktree] = {}
    retained_winner: CandidateWorktree | None = None
    winner_artifact: PatchArtifact | None = None
    parent: CheckpointThread | None = None
    parent_usage: dict[str, int] | None = None
    steps: list[dict[str, Any]] = []
    all_numbers: list[int] = []
    selected_numbers: list[int] = []
    all_probe_tokens: list[int] = []
    selected_observations: list[dict[str, Any]] = []
    working_summary: str | None = None
    grade_cache: dict[str, tuple[int, dict[str, Any]]] = {}
    cleanup_tracker: Any | None = None

    model_facing_selection_rule = None
    if protocol == "strategic":
        model_facing_selection_rule = (
            STRATEGIC_LOWER_RULE
            if strategic_rule_schedule == "lower-only"
            else "alternating-two-thirds-mean-and-mirrored-two-thirds-mean"
        )

    def failure_context() -> dict[str, Any]:
        return {
            "design": _design_name(protocol),
            "step_wire_format": STEP_WIRE_FORMAT,
            "dynamic_tool_schema_sha256": schema_sha256(
                step_input_schema(protocol, maximum=maximum)
            ),
            "benchmark": benchmark_record,
            "task_id": task_id,
            "task_prompt_sha256": hashlib.sha256(task["task_prompt"].encode()).hexdigest(),
            "base_commit": base.commit,
            "policy": policy,
            "protocol": protocol,
            "number_prompt_role": _number_prompt_role(protocol),
            "selection_rule_disclosed_to_model": protocol == "strategic",
            "model_facing_selection_rule": model_facing_selection_rule,
            **(
                {"strategic_rule_schedule": strategic_rule_schedule}
                if protocol == "strategic" and strategic_rule_schedule != "lower-only"
                else {}
            ),
            "external_selection_policy_disclosed_to_model": (
                protocol == "strategic" and policy == "beauty"
            ),
            "width": width,
            "maximum": maximum,
            "max_steps": max_steps,
            "history_mode": history_mode,
            "campaign_elapsed_ms_at_failure": round(
                (time.monotonic() - campaign_started_monotonic) * 1000
            ),
            "completed_steps": len(steps),
            "completed_step_records": steps,
            "running": _running_record(
                all_numbers=all_numbers,
                selected_numbers=selected_numbers,
                all_probe_tokens=all_probe_tokens,
            ),
            "state_summary_content_persisted": False,
        }

    async def route_dynamic_tool(params: Mapping[str, Any]) -> Mapping[str, Any]:
        broker = active_broker
        if broker is None:
            raise V5CampaignError("dynamic tool arrived outside an active step")
        return await broker.handle(params)

    result: dict[str, Any] | None = None
    try:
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
                    raise V5CampaignError("isolated runtime did not create project trust")
                async with AppServerClient(
                    argv=runtime.argv,
                    env=runtime.env,
                    cwd=runtime.home,
                    pass_fds=runtime.pass_fds,
                    request_timeout=timeout,
                    server_request_handlers={"item/tool/call": route_dynamic_tool},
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
                    ) as cleanup:
                        cleanup_tracker = cleanup
                        with controller.activate() as trust:
                            for step_index in range(1, max_steps + 1):
                                step_started_monotonic = time.monotonic()
                                pre_number_summary_injected = (
                                    history_mode == "fresh-step" and working_summary is not None
                                )
                                candidate_ids = tuple(
                                    f"s{step_index:02d}-c{index:02d}"
                                    for index in range(1, width + 1)
                                )
                                candidates = create_detached_worktrees(
                                    base,
                                    output_root / "worktrees",
                                    candidate_ids,
                                )
                                live_candidates.update(
                                    (candidate.candidate_id, candidate) for candidate in candidates
                                )
                                seed_records: list[dict[str, Any]] = []
                                if winner_artifact is not None:
                                    for candidate in candidates:
                                        seeded = await asyncio.to_thread(
                                            seed_candidate_from_patch,
                                            base,
                                            candidate,
                                            patch_path=winner_artifact.patch_path,
                                            expected_sha256=winner_artifact.patch_sha256,
                                            verification_dir=(
                                                output_root
                                                / "seed-verification"
                                                / f"step-{step_index:02d}"
                                            ),
                                        )
                                        seed_records.append(
                                            {
                                                "candidate_id": candidate.candidate_id,
                                                "source_patch_sha256": (
                                                    winner_artifact.patch_sha256
                                                ),
                                                "verified_patch_sha256": seeded.patch_sha256,
                                                "verified": True,
                                            }
                                        )
                                if retained_winner is not None:
                                    await asyncio.to_thread(
                                        remove_detached_worktree,
                                        base,
                                        candidate_id=retained_winner.candidate_id,
                                        path=retained_winner.path,
                                    )
                                    live_candidates.pop(retained_winner.candidate_id, None)
                                    retained_winner = None

                                children: list[
                                    tuple[
                                        CandidateWorktree,
                                        CheckpointThread,
                                        dict[str, Any],
                                    ]
                                ] = []
                                for candidate in candidates:
                                    if parent is None or history_mode == "fresh-step":
                                        child = await start_root_thread(
                                            client,
                                            workspace=candidate.path,
                                            model=model,
                                            timeout=timeout,
                                            dynamic_tools=[
                                                step_tool_spec(
                                                    protocol,
                                                    maximum=maximum,
                                                )
                                            ],
                                            experimental_raw_events=True,
                                        )
                                        lineage = {
                                            "bootstrap": parent is None,
                                            "history_mode": history_mode,
                                            "number_history_visible": False,
                                            "parent_thread_sha256": (
                                                parent.thread_sha256 if parent is not None else None
                                            ),
                                            "parent_last_turn_sha256": (
                                                parent.last_turn_sha256
                                                if parent is not None
                                                else None
                                            ),
                                            "child_thread_sha256": child.thread_sha256,
                                            "copied_turn_count": 0,
                                            "forked_through_parent_turn": False,
                                        }
                                    else:
                                        child, lineage = await fork_checkpoint_thread(
                                            client,
                                            parent=parent,
                                            workspace=candidate.path,
                                            model=model,
                                            timeout=timeout,
                                        )
                                        lineage["bootstrap"] = False
                                        lineage["history_mode"] = history_mode
                                        lineage["number_history_visible"] = True
                                    cleanup.register(child)
                                    children.append((candidate, child, lineage))

                                surfaces = await asyncio.gather(
                                    *(
                                        _audit_candidate_thread(
                                            client,
                                            thread=child,
                                            workspace=candidate.path,
                                            system_skills_root=system_skills_root,
                                            trust=trust,
                                            timeout=timeout,
                                        )
                                        for candidate, child, _lineage in children
                                    )
                                )
                                if any(
                                    surface.get("policy_sha256")
                                    != LOADED_THREAD_SURFACE_POLICY_SHA256
                                    for surface in surfaces
                                ):
                                    raise V5CampaignError("loaded thread surface policy mismatch")
                                active_broker = StepBroker(
                                    candidates_by_thread={
                                        child.thread_id: candidate.candidate_id
                                        for candidate, child, _lineage in children
                                    },
                                    protocol=protocol,
                                    maximum=maximum,
                                )
                                if history_mode == "fresh-step":
                                    task_context = task["task_prompt"]
                                    if working_summary is not None:
                                        task_context = (
                                            f"{task_context}\n\nCurrent repository-task state:\n"
                                            f"{working_summary}"
                                        )
                                    selected_history, injected_history_count = (
                                        _render_selected_history(selected_observations)
                                    )
                                    if selected_history:
                                        task_context = (
                                            f"{task_context}\n\n"
                                            "Selected repository action history:\n"
                                            f"{selected_history}"
                                        )
                                else:
                                    selected_history = ""
                                    injected_history_count = 0
                                    task_context = task["task_prompt"] if step_index == 1 else None
                                prompt_options: dict[str, Any] = {}
                                step_strategic_rule: str | None = None
                                if protocol == "strategic":
                                    step_strategic_rule = strategic_rule_for_step(
                                        step_index,
                                        schedule=strategic_rule_schedule,
                                    )
                                    prompt_options = {
                                        "candidate_count": width,
                                        "strategic_rule": step_strategic_rule,
                                    }
                                prompt = step_prompt(
                                    protocol=protocol,
                                    maximum=maximum,
                                    first_task_prompt=task_context,
                                    **prompt_options,
                                )
                                started_by_id: dict[str, StartedStepTurn] = {}
                                for wave_start in range(0, width, physical_concurrency):
                                    wave_children = children[
                                        wave_start : wave_start + physical_concurrency
                                    ]
                                    wave_started = await _start_wave(
                                        client,
                                        broker=active_broker,
                                        wave=[
                                            (candidate, child)
                                            for candidate, child, _lineage in wave_children
                                        ],
                                        prompt=prompt,
                                        model=model,
                                        effort=effort,
                                        timeout=timeout,
                                    )
                                    started_by_id.update(
                                        (started.candidate_id, started) for started in wave_started
                                    )

                                proposals = await active_broker.wait_ready(timeout=timeout)
                                pre_release = audit_pre_release_items(
                                    client,
                                    proposals=proposals,
                                )
                                raw_argument_order_at_barrier = audit_raw_step_argument_order(
                                    client,
                                    proposals=proposals,
                                )
                                eligible = [
                                    proposal
                                    for proposal in proposals
                                    if pre_release[proposal.candidate_id]["ok"] is True
                                ]
                                inherited_usage = (
                                    parent_usage if history_mode == "lineage" else None
                                )
                                inherited_by_candidate = {
                                    candidate_id: inherited_usage or {}
                                    for candidate_id in candidate_ids
                                }
                                barrier_usage = await collect_probe_usage(
                                    client,
                                    proposals=proposals,
                                    inherited_usage_by_candidate=(inherited_by_candidate),
                                )
                                proposal_ids = {proposal.candidate_id for proposal in proposals}
                                failed_candidate_ids = [
                                    candidate_id
                                    for candidate_id in candidate_ids
                                    if candidate_id not in proposal_ids
                                ]

                                async def stop_failed_candidate(
                                    candidate_id: str,
                                    started_map: Mapping[str, StartedStepTurn] = started_by_id,
                                    inherited: Mapping[str, Any] | None = inherited_usage,
                                ) -> tuple[str, dict[str, Any]]:
                                    try:
                                        record = await interrupt_failed_step_turn(
                                            client,
                                            started=started_map[candidate_id],
                                            inherited_usage=inherited,
                                            timeout=timeout,
                                            usage_timeout=usage_timeout,
                                        )
                                        return candidate_id, record
                                    except V5TrajectoryError as exc:
                                        return candidate_id, {
                                            "schema_version": 1,
                                            "ok": False,
                                            "candidate_id": candidate_id,
                                            "failure_code": exc.code,
                                            "failure_stage": exc.stage,
                                        }

                                failed_candidate_trajectories = dict(
                                    await asyncio.gather(
                                        *(
                                            stop_failed_candidate(candidate_id)
                                            for candidate_id in failed_candidate_ids
                                        )
                                    )
                                )
                                if any(
                                    record.get("ok") is not True
                                    for record in failed_candidate_trajectories.values()
                                ):
                                    _write_json_exclusive(
                                        output_root / f"{artifact_prefix}-failure.json",
                                        {
                                            "schema_version": 1,
                                            **failure_context(),
                                            "status": "failed_before_selection",
                                            "failure_code": ("failed_proposal_turn_not_terminated"),
                                            "step": step_index,
                                            "proposals": active_broker.proposal_records(),
                                            "broker_failures": active_broker.failures(),
                                            "failed_candidate_trajectories": (
                                                failed_candidate_trajectories
                                            ),
                                        },
                                    )
                                    raise V5CampaignError(
                                        "a failed proposal turn could not be terminated"
                                    )
                                if not eligible:
                                    _write_json_exclusive(
                                        output_root / f"{artifact_prefix}-failure.json",
                                        {
                                            "schema_version": 1,
                                            **failure_context(),
                                            "status": "failed_before_selection",
                                            "failure_code": "no_pre_release_eligible_candidate",
                                            "step": step_index,
                                            "proposals": active_broker.proposal_records(),
                                            "broker_failures": active_broker.failures(),
                                            "pre_release_items": pre_release,
                                            "raw_argument_order_at_barrier": (
                                                raw_argument_order_at_barrier
                                            ),
                                            "barrier_token_usage": barrier_usage,
                                            "failed_candidate_trajectories": (
                                                failed_candidate_trajectories
                                            ),
                                        },
                                    )
                                    raise V5CampaignError(
                                        "no candidate produced a valid pre-release proposal"
                                    )
                                winner_id, selection = select_step_winner(
                                    candidate_ids=candidate_ids,
                                    proposals=eligible,
                                    policy=policy,
                                    maximum=maximum,
                                    trial_id=_tie_block_id(
                                        task_id=task_id,
                                        width=width,
                                        step=step_index,
                                    ),
                                    tie_seed=tie_seed,
                                    beauty_rule=(step_strategic_rule or STRATEGIC_LOWER_RULE),
                                )
                                proposal_by_id = {
                                    proposal.candidate_id: proposal for proposal in proposals
                                }
                                winner_proposal = proposal_by_id[winner_id]
                                candidate_by_id = {
                                    candidate.candidate_id: candidate for candidate in candidates
                                }
                                execution = await execute_step_action(
                                    client,
                                    proposal=winner_proposal,
                                    workspace=candidate_by_id[winner_id].path,
                                    timeout=action_timeout,
                                    command_executor=command_executor,
                                )
                                active_broker.release(
                                    winner_id=winner_id,
                                    execution=execution,
                                )

                                trajectory_records: dict[str, Any] = dict(
                                    failed_candidate_trajectories
                                )

                                async def finish_one(
                                    proposal: Any,
                                    started_map: Mapping[str, StartedStepTurn] = started_by_id,
                                    inherited: Mapping[str, Any] | None = inherited_usage,
                                    selected: str = winner_id,
                                ) -> tuple[str, dict[str, Any]]:
                                    try:
                                        record = await finish_step_turn(
                                            client,
                                            started=started_map[proposal.candidate_id],
                                            proposal=proposal,
                                            inherited_usage=inherited,
                                            timeout=timeout,
                                            usage_timeout=usage_timeout,
                                            require_completed=(proposal.candidate_id == selected),
                                        )
                                        return proposal.candidate_id, record
                                    except V5TrajectoryError as exc:
                                        return proposal.candidate_id, {
                                            "schema_version": 1,
                                            "ok": False,
                                            "candidate_id": proposal.candidate_id,
                                            "failure_code": exc.code,
                                            "failure_stage": exc.stage,
                                        }

                                finished = await asyncio.gather(
                                    *(finish_one(proposal) for proposal in proposals)
                                )
                                trajectory_records.update(finished)
                                raw_argument_order_after_turn = audit_raw_step_argument_order(
                                    client,
                                    proposals=proposals,
                                )
                                for candidate_id, failure_code in active_broker.failures().items():
                                    trajectory_records.setdefault(
                                        candidate_id,
                                        {
                                            "schema_version": 1,
                                            "ok": False,
                                            "candidate_id": candidate_id,
                                            "failure_code": failure_code,
                                            "failure_stage": "proposal",
                                        },
                                    )
                                winner_trajectory = trajectory_records[winner_id]
                                if winner_trajectory.get("ok") is not True:
                                    _write_json_exclusive(
                                        output_root / f"{artifact_prefix}-failure.json",
                                        {
                                            "schema_version": 1,
                                            **failure_context(),
                                            "status": "failed_after_selection",
                                            "failure_code": ("winner_turn_did_not_complete"),
                                            "step": step_index,
                                            "winner_candidate_id": winner_id,
                                            "winner_trajectory": winner_trajectory,
                                            "proposals": (active_broker.proposal_records()),
                                            "broker_failures": active_broker.failures(),
                                            "pre_release_items": pre_release,
                                            "raw_argument_order_at_barrier": (
                                                raw_argument_order_at_barrier
                                            ),
                                            "raw_argument_order_after_turn": (
                                                raw_argument_order_after_turn
                                            ),
                                            "action_execution": dict(execution.public),
                                        },
                                    )
                                    raise V5CampaignError(
                                        "selected winner turn did not complete cleanly"
                                    )
                                parent = CheckpointThread(
                                    thread_id=winner_proposal.thread_id,
                                    last_turn_id=winner_proposal.turn_id,
                                )
                                parent_usage = dict(winner_trajectory["token_usage"]["total"])
                                winner_candidate = candidate_by_id[winner_id]
                                winner_artifact = await asyncio.to_thread(
                                    export_candidate_patch,
                                    base,
                                    winner_candidate,
                                    output_root / "patches" / f"step-{step_index:02d}",
                                )
                                cached_grade = grade_cache.get(winner_artifact.patch_sha256)
                                if cached_grade is not None:
                                    cached_step, cached_record = cached_grade
                                    grade_record = deepcopy(cached_record)
                                    grade_record.update(
                                        {
                                            "candidate_id": winner_id,
                                            "duration_seconds": 0.0,
                                            "evaluation_mode": ("reused_identical_patch"),
                                            "cached_from_step": cached_step,
                                        }
                                    )
                                elif benchmark == "quixbugs":
                                    grade = await asyncio.to_thread(
                                        grade_candidate,
                                        winner_id,
                                        winner_candidate.path,
                                        task,
                                        timeout_seconds=grade_timeout,
                                        _grader_runtime=grader_runtime,
                                    )
                                    grade_record = {
                                        **grade.to_public_dict(),
                                        "evaluation_mode": "executed",
                                        "cached_from_step": None,
                                    }
                                else:
                                    from runner.swebench import grade_swebench_patch

                                    if private_grader_root is None:
                                        raise V5CampaignError(
                                            "SWE-bench private grader root is missing"
                                        )
                                    grade = await asyncio.to_thread(
                                        grade_swebench_patch,
                                        candidate_id=winner_id,
                                        patch_path=winner_artifact.patch_path,
                                        runtime=grader_runtime,
                                        private_log_root=private_grader_root,
                                        timeout_seconds=grade_timeout,
                                    )
                                    grade_record = {
                                        **grade.to_public_dict(),
                                        "evaluation_mode": "executed",
                                        "cached_from_step": None,
                                    }
                                if cached_grade is None:
                                    grade_cache[winner_artifact.patch_sha256] = (
                                        step_index,
                                        deepcopy(grade_record),
                                    )
                                if private_grader_root is not None:
                                    _append_private_action_trace(
                                        private_grader_root,
                                        step_index=step_index,
                                        candidate_id=winner_id,
                                        action=winner_proposal.action,
                                        action_result=execution.response_text,
                                        patch_sha256=winner_artifact.patch_sha256,
                                        grade_status=grade_record["status"],
                                    )
                                if history_mode == "fresh-step":
                                    selected_observations[:] = [
                                        _selected_observation(
                                            action=winner_proposal.action,
                                            action_result=execution.response_text,
                                            grade_status=grade_record["status"],
                                        )
                                    ]
                                    working_summary = winner_proposal.state_summary

                                for proposal in proposals:
                                    if isinstance(proposal.number, int):
                                        all_numbers.append(proposal.number)
                                for candidate_id in candidate_ids:
                                    trajectory = trajectory_records.get(candidate_id, {})
                                    probe_call = trajectory.get("probe_model_call_usage")
                                    if isinstance(probe_call, Mapping) and isinstance(
                                        probe_call.get("totalTokens"), int
                                    ):
                                        all_probe_tokens.append(probe_call["totalTokens"])
                                if isinstance(winner_proposal.number, int):
                                    selected_numbers.append(winner_proposal.number)

                                candidate_records: list[dict[str, Any]] = []
                                lineage_by_id = {
                                    candidate.candidate_id: lineage
                                    for candidate, _child, lineage in children
                                }
                                for candidate_id in candidate_ids:
                                    candidate_records.append(
                                        {
                                            "candidate_id": candidate_id,
                                            "lineage": lineage_by_id[candidate_id],
                                            "thread_surface_verified": True,
                                            "pre_release_items": pre_release.get(candidate_id),
                                            "raw_argument_order_at_barrier": (
                                                raw_argument_order_at_barrier.get(candidate_id)
                                            ),
                                            "raw_argument_order_after_turn": (
                                                raw_argument_order_after_turn.get(candidate_id)
                                            ),
                                            "barrier_token_usage": barrier_usage.get(candidate_id),
                                            "trajectory": trajectory_records.get(candidate_id),
                                        }
                                    )
                                steps.append(
                                    {
                                        "step": step_index,
                                        "step_elapsed_ms": round(
                                            (time.monotonic() - step_started_monotonic) * 1000
                                        ),
                                        "candidate_count": width,
                                        "physical_concurrency": physical_concurrency,
                                        "prompt_sha256": hashlib.sha256(
                                            prompt.encode()
                                        ).hexdigest(),
                                        "previous_action_result_injected": (
                                            history_mode == "fresh-step" and step_index > 1
                                        ),
                                        "selected_action_history_injected_count": (
                                            injected_history_count
                                        ),
                                        "selected_action_history_injected_chars": len(
                                            selected_history
                                        ),
                                        "number_history_injected": False,
                                        **(
                                            {"model_facing_selection_rule": (step_strategic_rule)}
                                            if strategic_rule_schedule != "lower-only"
                                            else {}
                                        ),
                                        "pre_number_state_summary_injected": (
                                            pre_number_summary_injected
                                        ),
                                        "seed_propagation": seed_records,
                                        "proposals": active_broker.proposal_records(),
                                        "selection": selection,
                                        "winner_candidate_id": winner_id,
                                        "winner_action": winner_proposal.public_record(),
                                        "action_execution": dict(execution.public),
                                        "candidates": candidate_records,
                                        "winner_patch": _artifact_record(
                                            winner_artifact, output_root
                                        ),
                                        "winner_grade": grade_record,
                                        "running": _running_record(
                                            all_numbers=all_numbers,
                                            selected_numbers=selected_numbers,
                                            all_probe_tokens=all_probe_tokens,
                                        ),
                                    }
                                )

                                for candidate in candidates:
                                    if candidate.candidate_id == winner_id:
                                        continue
                                    await asyncio.to_thread(
                                        remove_detached_worktree,
                                        base,
                                        candidate_id=candidate.candidate_id,
                                        path=candidate.path,
                                    )
                                    live_candidates.pop(candidate.candidate_id, None)
                                retained_winner = winner_candidate
                                active_broker = None
                                if (
                                    winner_proposal.action.get("kind") == "finish"
                                    or grade_record["status"] == "pass"
                                ):
                                    break

                            if retained_winner is None or winner_artifact is None:
                                raise V5CampaignError("campaign produced no winner")
                            await asyncio.to_thread(
                                remove_detached_worktree,
                                base,
                                candidate_id=retained_winner.candidate_id,
                                path=retained_winner.path,
                            )
                            live_candidates.pop(retained_winner.candidate_id, None)
                            retained_winner = None
                            final_grade = steps[-1]["winner_grade"]
                            result = {
                                "schema_version": SCHEMA_VERSION,
                                "status": (
                                    "pass" if final_grade["status"] == "pass" else "completed_fail"
                                ),
                                "design": _design_name(protocol),
                                "step_wire_format": STEP_WIRE_FORMAT,
                                "dynamic_tool_schema_sha256": schema_sha256(
                                    step_input_schema(protocol, maximum=maximum)
                                ),
                                "benchmark": benchmark_record,
                                "task_id": task_id,
                                "task_prompt_sha256": hashlib.sha256(
                                    task["task_prompt"].encode()
                                ).hexdigest(),
                                "base_commit": base.commit,
                                "policy": policy,
                                "protocol": protocol,
                                "number_prompt_role": _number_prompt_role(protocol),
                                "selection_rule_disclosed_to_model": protocol == "strategic",
                                "model_facing_selection_rule": model_facing_selection_rule,
                                **(
                                    {"strategic_rule_schedule": strategic_rule_schedule}
                                    if protocol == "strategic"
                                    and strategic_rule_schedule != "lower-only"
                                    else {}
                                ),
                                "external_selection_policy_disclosed_to_model": (
                                    protocol == "strategic" and policy == "beauty"
                                ),
                                "width": width,
                                "maximum": maximum,
                                "max_steps": max_steps,
                                "completed_steps": len(steps),
                                "physical_concurrency": physical_concurrency,
                                "history_mode": history_mode,
                                "number_history_visible_to_next_step": (history_mode == "lineage"),
                                "fresh_step_memory": (
                                    "pre-number-summary-plus-latest-action-result"
                                    if history_mode == "fresh-step"
                                    else None
                                ),
                                "fresh_step_memory_contains_number": False,
                                "fresh_step_memory_contains_model_summary": (
                                    history_mode == "fresh-step"
                                ),
                                "fresh_step_memory_uses_pre_number_state_summary": (
                                    history_mode == "fresh-step"
                                ),
                                "state_summary_content_persisted": False,
                                "task_prompt_repeated_each_step": (history_mode == "fresh-step"),
                                "tie_seed": tie_seed,
                                "tie_priority_blocked_across_arms": True,
                                "model": model,
                                "effort": effort,
                                "candidate_pool_sharing": False,
                                "grader_cache_key": "winner_patch_sha256",
                                "selector_applied_before_winner_action": True,
                                "loser_actions_executed": False,
                                "runtime_manifest_sha256": runtime.manifest_sha256,
                                "preflight": {
                                    "ok": preflight.get("ok"),
                                    "system_skill_count": preflight.get("skills", {}).get("count"),
                                    "hook_count": preflight.get("hooks", {}).get("count"),
                                    "app_count": preflight.get("apps", {}).get("count"),
                                    "plugin_count": preflight.get("plugins", {}).get("count"),
                                    "mcp_server_count": preflight.get("mcp_servers", {}).get(
                                        "count"
                                    ),
                                },
                                "steps": steps,
                                "running": _running_record(
                                    all_numbers=all_numbers,
                                    selected_numbers=selected_numbers,
                                    all_probe_tokens=all_probe_tokens,
                                ),
                                "final_grade": final_grade,
                                "thread_cleanup": {"registered_count": len(cleanup.thread_ids)},
                                "private_grader_logs_retained_outside_public_run": (
                                    benchmark == "swebench-lite"
                                ),
                                "private_selected_action_trace_contains_reasoning": False,
                            }
                    if result is None:
                        raise V5CampaignError("campaign produced no result")
                    result["thread_cleanup"].update(
                        {
                            "deleted_count": cleanup.deleted_count,
                            "shell_snapshot_deleted_count": (cleanup.shell_snapshot_deleted_count),
                            "verified": cleanup.verified,
                        }
                    )
                    if cleanup.verified is not True:
                        raise V5CampaignError("thread cleanup was not verified")
        result["worktrees_removed"] = len(live_candidates) == 0
        if result["worktrees_removed"] is not True:
            raise V5CampaignError("campaign retained a candidate worktree")
        result["campaign_elapsed_ms"] = round(
            (time.monotonic() - campaign_started_monotonic) * 1000
        )
        result_sha256 = _write_json_exclusive(
            output_root / f"{artifact_prefix}-campaign.json", result
        )
        return {**result, "result_sha256": result_sha256}
    finally:
        if active_broker is not None:
            active_broker.cancel()
        for candidate in tuple(live_candidates.values()):
            if candidate.path.exists():
                remove_detached_worktree(
                    base,
                    candidate_id=candidate.candidate_id,
                    path=candidate.path,
                )
            live_candidates.pop(candidate.candidate_id, None)
        failure_path = output_root / f"{artifact_prefix}-failure.json"
        cleanup_path = output_root / f"{artifact_prefix}-failure-cleanup.json"
        if failure_path.is_file() and not cleanup_path.exists():
            cleanup_record = {
                "schema_version": 1,
                "design": f"{artifact_prefix}-failure-cleanup-attestation",
                "failure_artifact_sha256": _sha256_file(failure_path),
                "thread_cleanup": {
                    "registered_count": (
                        len(cleanup_tracker.thread_ids) if cleanup_tracker is not None else None
                    ),
                    "deleted_count": (
                        cleanup_tracker.deleted_count if cleanup_tracker is not None else None
                    ),
                    "shell_snapshot_deleted_count": (
                        cleanup_tracker.shell_snapshot_deleted_count
                        if cleanup_tracker is not None
                        else None
                    ),
                    "verified": (
                        cleanup_tracker.verified if cleanup_tracker is not None else False
                    ),
                },
                "worktrees_removed": len(live_candidates) == 0,
                "campaign_elapsed_ms_at_cleanup": round(
                    (time.monotonic() - campaign_started_monotonic) * 1000
                ),
            }
            _write_json_exclusive(cleanup_path, cleanup_record)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-repo", required=True)
    parser.add_argument("--tasks", required=True)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument(
        "--benchmark",
        choices=("quixbugs", "swebench-lite"),
        default="quixbugs",
    )
    parser.add_argument(
        "--policy",
        choices=("minimum", "beauty", "self-risk", "random"),
        required=True,
    )
    parser.add_argument("--protocol", choices=STEP_PROTOCOLS, required=True)
    parser.add_argument("--width", type=int, choices=(1, 2, 4, 8), required=True)
    parser.add_argument("--maximum", type=int, choices=(100, 1000, 10000), default=1000)
    parser.add_argument("--max-steps", type=int, default=8)
    parser.add_argument("--physical-concurrency", type=int, default=2)
    parser.add_argument(
        "--history-mode",
        choices=("fresh-step", "lineage"),
        default="fresh-step",
    )
    parser.add_argument(
        "--strategic-rule-schedule",
        choices=STRATEGIC_RULE_SCHEDULES,
        default="lower-only",
    )
    parser.add_argument("--timeout", type=float, default=900.0)
    parser.add_argument("--usage-timeout", type=float, default=30.0)
    parser.add_argument("--action-timeout", type=float, default=120.0)
    parser.add_argument("--grade-timeout", type=float, default=30.0)
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = asyncio.run(
        run_v5_campaign(
            base_repo=args.base_repo,
            tasks_path=args.tasks,
            task_id=args.task_id,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            benchmark=args.benchmark,
            policy=args.policy,
            protocol=args.protocol,
            width=args.width,
            maximum=args.maximum,
            max_steps=args.max_steps,
            physical_concurrency=args.physical_concurrency,
            history_mode=args.history_mode,
            strategic_rule_schedule=args.strategic_rule_schedule,
            timeout=args.timeout,
            usage_timeout=args.usage_timeout,
            action_timeout=args.action_timeout,
            grade_timeout=args.grade_timeout,
        )
    )
    print(
        json.dumps(
            {
                "status": result["status"],
                "task_id": result["task_id"],
                "policy": result["policy"],
                "width": result["width"],
                "completed_steps": result["completed_steps"],
                "numbers": [
                    [
                        proposal.get("number")
                        for proposal in step["proposals"]
                        if proposal["status"] == "complete"
                    ]
                    for step in result["steps"]
                ],
                "action_kinds": [step["winner_action"]["action_kind"] for step in result["steps"]],
                "final_grade": result["final_grade"]["status"],
                "result_sha256": result["result_sha256"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
