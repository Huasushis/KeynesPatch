"""One real, side-effect-free OAuth smoke for the V5 dynamic-tool boundary."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from runner.appserver import AppServerClient
from runner.checkpoint_smoke import (
    DEFAULT_CODEX_SHA256,
    DEFAULT_CODEX_VERSION,
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    _delete_materialized_threads_on_exit,
    _write_json_exclusive,
)
from runner.checkpoint_threads import start_root_thread
from runner.codex_isolation import isolated_codex_runtime
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    audit_clean_app_server,
    audit_loaded_thread_surface,
)
from runner.oauth_profile import locked_oauth_profile
from runner.trajectory import _thread_surface_record
from runner.v5_broker import (
    ActionExecution,
    StepBroker,
    execute_step_action,
    select_step_winner,
)
from runner.v5_protocol import (
    STEP_WIRE_FORMAT,
    schema_sha256,
    step_input_schema,
    step_prompt,
    step_tool_spec,
)
from runner.v5_trajectory import (
    audit_raw_step_argument_order,
    collect_probe_usage,
    finish_step_turn,
    start_step_turn,
)
from runner.worktrees import create_detached_worktrees, freeze_base, remove_detached_worktree

SCHEMA_VERSION = 1
CAPABILITY_TASK = (
    "This is a transport capability check. The repository task is already complete. "
    "Do not inspect or modify any file; submit the finish action."
)


class V5CapabilityError(RuntimeError):
    """The live App Server did not prove the no-side-effect V5 boundary."""


def _preflight_summary(preflight: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": preflight.get("schema_version"),
        "ok": preflight.get("ok"),
        "config_allowlist_sha256": preflight.get("config", {}).get("allowlist_sha256"),
        "system_skill_count": preflight.get("skills", {}).get("count"),
        "hook_count": preflight.get("hooks", {}).get("count"),
        "app_count": preflight.get("apps", {}).get("count"),
        "plugin_count": preflight.get("plugins", {}).get("count"),
        "mcp_server_count": preflight.get("mcp_servers", {}).get("count"),
        "target_model_verified": preflight.get("models", {}).get("target_model_verified"),
        "target_effort_verified": preflight.get("models", {}).get("target_effort_verified"),
    }


async def run_v5_capability_smoke(
    *,
    base_repo: str | Path,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    expected_codex_sha256: str = DEFAULT_CODEX_SHA256,
    expected_codex_version: str = DEFAULT_CODEX_VERSION,
    model: str = DEFAULT_MODEL,
    effort: str = DEFAULT_EFFORT,
    timeout: float = 300.0,
    usage_timeout: float = 30.0,
) -> dict[str, Any]:
    """Run one dynamic ``finish`` call and persist content-safe evidence."""

    if timeout <= 0 or usage_timeout <= 0:
        raise ValueError("timeouts must be positive")
    output_root = Path(output_dir).expanduser().absolute()
    if output_root.exists() and any(output_root.iterdir()):
        raise V5CapabilityError("output directory must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)
    base = freeze_base(base_repo)
    candidate = create_detached_worktrees(
        base,
        output_root / "worktrees",
        ("capability-candidate",),
    )[0]
    candidate_removed = False
    active_broker: StepBroker | None = None

    async def route_dynamic_tool(params: Mapping[str, Any]) -> Mapping[str, Any]:
        broker = active_broker
        if broker is None:
            raise V5CapabilityError("dynamic tool arrived outside the active barrier")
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
                    raise V5CapabilityError("isolated runtime did not create project trust")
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
                        with controller.activate() as trust:
                            thread = await start_root_thread(
                                client,
                                workspace=candidate.path,
                                model=model,
                                timeout=timeout,
                                dynamic_tools=[step_tool_spec("primary", maximum=1000)],
                                experimental_raw_events=True,
                            )
                            cleanup.register(thread)
                            loaded = await audit_loaded_thread_surface(
                                client,
                                workspace=candidate.path,
                                thread_id=thread.thread_id,
                                expected_system_skills_root=system_skills_root,
                                managed_project_trust=trust,
                                allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
                                timeout=min(timeout, 30.0),
                            )
                            loaded_record = _thread_surface_record(loaded)
                            active_broker = StepBroker(
                                candidates_by_thread={thread.thread_id: candidate.candidate_id},
                                protocol="primary",
                                maximum=1000,
                            )
                            started = await start_step_turn(
                                client,
                                candidate_id=candidate.candidate_id,
                                thread_id=thread.thread_id,
                                workspace=candidate.path,
                                prompt=step_prompt(
                                    protocol="primary",
                                    maximum=1000,
                                    first_task_prompt=CAPABILITY_TASK,
                                ),
                                model=model,
                                effort=effort,
                                timeout=timeout,
                            )
                            proposals = await active_broker.wait_ready(timeout=timeout)
                            if not proposals:
                                _write_json_exclusive(
                                    output_root / "v5-failure.json",
                                    {
                                        "schema_version": SCHEMA_VERSION,
                                        "status": "failed_before_selection",
                                        "step_wire_format": STEP_WIRE_FORMAT,
                                        "dynamic_tool_schema_sha256": schema_sha256(
                                            step_input_schema("primary", maximum=1000)
                                        ),
                                        "failure_code": "no_valid_dynamic_proposal",
                                        "broker_failures": active_broker.failures(),
                                        "proposals": active_broker.proposal_records(),
                                        "prompt_sha256": started.prompt_sha256,
                                        "output_schema_sha256": (started.output_schema_sha256),
                                        "preflight": _preflight_summary(preflight),
                                        "loaded_thread_surface": loaded_record,
                                    },
                                )
                                raise V5CapabilityError(
                                    "candidate did not submit a valid dynamic proposal"
                                )
                            raw_argument_order_at_barrier = audit_raw_step_argument_order(
                                client,
                                proposals=proposals,
                            )
                            probe_usage = await collect_probe_usage(
                                client,
                                proposals=proposals,
                            )
                            winner_id, selection = select_step_winner(
                                candidate_ids=active_broker.candidate_ids,
                                proposals=proposals,
                                policy="minimum",
                                maximum=1000,
                                trial_id="v5-dynamic-capability",
                                tie_seed=20260824,
                            )
                            proposal = proposals[0]
                            if proposal.action.get("kind") != "finish":
                                execution = ActionExecution(
                                    success=False,
                                    response_text=(
                                        "Capability smoke rejected a non-finish action without "
                                        "executing it."
                                    ),
                                    public={
                                        "status": "rejected_without_execution",
                                        "action_kind": proposal.action.get("kind"),
                                    },
                                )
                            else:
                                execution = await execute_step_action(
                                    client,
                                    proposal=proposal,
                                    workspace=candidate.path,
                                    timeout=min(timeout, 30.0),
                                )
                            active_broker.release(
                                winner_id=winner_id,
                                execution=execution,
                            )
                            trajectory = await finish_step_turn(
                                client,
                                started=started,
                                proposal=proposal,
                                inherited_usage=None,
                                timeout=timeout,
                                usage_timeout=usage_timeout,
                                require_completed=True,
                            )
                            raw_argument_order_after_turn = audit_raw_step_argument_order(
                                client,
                                proposals=proposals,
                            )
                            if proposal.action.get("kind") != "finish":
                                raise V5CapabilityError(
                                    "model proposed a non-finish action; nothing was executed"
                                )
                            if trajectory["item_type_counts"].get("dynamicToolCall") != 1:
                                raise V5CapabilityError("turn did not contain one dynamic call")
                            if any(
                                trajectory["item_type_counts"].get(item_type, 0)
                                for item_type in ("commandExecution", "fileChange")
                            ):
                                raise V5CapabilityError("a built-in side-effect tool was used")
                            result = {
                                "schema_version": SCHEMA_VERSION,
                                "status": "pass",
                                "capability": "dynamic-tool-pause-before-client-execution",
                                "step_wire_format": STEP_WIRE_FORMAT,
                                "dynamic_tool_schema_sha256": schema_sha256(
                                    step_input_schema("primary", maximum=1000)
                                ),
                                "model": model,
                                "effort": effort,
                                "protocol": "primary",
                                "maximum": 1000,
                                "candidate_count": 1,
                                "side_effect_policy": "finish-only-fail-closed",
                                "dynamic_call_paused_before_execution": True,
                                "winner_action_executed_after_selection": True,
                                "runtime_manifest_sha256": runtime.manifest_sha256,
                                "preflight": _preflight_summary(preflight),
                                "loaded_thread_surface": loaded_record,
                                "proposals": active_broker.proposal_records(),
                                "raw_argument_order_at_barrier": (raw_argument_order_at_barrier),
                                "raw_argument_order_after_turn": (raw_argument_order_after_turn),
                                "probe_token_usage": probe_usage,
                                "selection": selection,
                                "action_execution": dict(execution.public),
                                "trajectory": trajectory,
                                "thread_cleanup": {
                                    "registered_count": len(cleanup.thread_ids),
                                },
                            }
                    if result is None:
                        raise V5CapabilityError("capability smoke produced no result")
                    result["thread_cleanup"].update(
                        {
                            "deleted_count": cleanup.deleted_count,
                            "shell_snapshot_deleted_count": (cleanup.shell_snapshot_deleted_count),
                            "verified": cleanup.verified,
                        }
                    )
                    if cleanup.verified is not True:
                        raise V5CapabilityError("thread cleanup was not verified")
        remove_detached_worktree(
            base,
            candidate_id=candidate.candidate_id,
            path=candidate.path,
            expected_head_commit=base.commit,
        )
        candidate_removed = True
        result["worktree_removed"] = True
        result_sha256 = _write_json_exclusive(output_root / "v5-capability.json", result)
        return {**result, "result_sha256": result_sha256}
    finally:
        if active_broker is not None:
            active_broker.cancel()
        if not candidate_removed and candidate.path.exists():
            remove_detached_worktree(
                base,
                candidate_id=candidate.candidate_id,
                path=candidate.path,
                expected_head_commit=base.commit,
            )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-repo", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--usage-timeout", type=float, default=30.0)
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = asyncio.run(
        run_v5_capability_smoke(
            base_repo=args.base_repo,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            timeout=args.timeout,
            usage_timeout=args.usage_timeout,
        )
    )
    barrier_usage = result["probe_token_usage"]["capability-candidate"]
    probe_usage = (
        barrier_usage["step_delta"]
        if barrier_usage["captured"] is True
        else result["trajectory"]["probe_model_call_usage"]
    )
    print(
        json.dumps(
            {
                "status": result["status"],
                "result_sha256": result["result_sha256"],
                "number": result["proposals"][0]["number"],
                "probe_total_tokens": probe_usage["totalTokens"],
                "probe_usage_observed_at_barrier": barrier_usage["captured"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
