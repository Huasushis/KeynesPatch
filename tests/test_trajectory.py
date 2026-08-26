import asyncio
import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from runner.appserver import AppServerError
from runner.codex_isolation import (
    ManagedProjectTrust,
    _install_managed_project_trust,
    _remove_managed_project_trust,
)
from runner.codex_preflight import (
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
    SCHEMA_VERSION,
)
from runner.trajectory import ThreadSurfaceAuditError, run_trajectory


def _usage(total: int, last: int) -> dict:
    return {
        "threadId": "thread-1",
        "turnId": "turn-1",
        "tokenUsage": {
            "total": {
                "cachedInputTokens": 1,
                "inputTokens": max(total - 1, 0),
                "outputTokens": 2,
                "reasoningOutputTokens": 1,
                "totalTokens": total,
            },
            "last": {
                "cachedInputTokens": 0,
                "inputTokens": max(last - 2, 0),
                "outputTokens": 1,
                "reasoningOutputTokens": 1,
                "totalTokens": last,
            },
        },
    }


class FakeClient:
    def __init__(
        self,
        items: list[dict],
        *,
        usage_events: list[dict] | None = None,
        instruction_sources: list[str] | None = None,
        turn_items: list[dict] | None = None,
        items_view: str | None = None,
        turn_status: str = "completed",
        duration_ms: object = 12,
        stream_integrity: dict | None = None,
    ) -> None:
        self.items = items
        self.turn_items = items if turn_items is None else turn_items
        self.usage_events = [_usage(20, 10)] if usage_events is None else usage_events
        self.instruction_sources = instruction_sources or []
        self.items_view = items_view
        self.turn_status = turn_status
        self.duration_ms = duration_ms
        self.stream_integrity = stream_integrity or {
            "ok": True,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": False,
            "notification_dropped_count": 0,
        }
        self.requests: list[tuple[str, dict, float]] = []
        self.usage_waited = False

    async def request(self, method, params, *, timeout):
        self.requests.append((method, params, timeout))
        if method == "thread/start":
            return {
                "thread": {"id": "thread-1", "ephemeral": True},
                "instructionSources": self.instruction_sources,
            }
        if method == "turn/start":
            return {"turn": {"id": "turn-1", "status": "inProgress"}}
        raise AssertionError(f"unexpected request: {method}")

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "turn/completed":
            turn = {
                "id": "turn-1",
                "status": self.turn_status,
                "durationMs": self.duration_ms,
                "items": self.turn_items,
            }
            if self.items_view is not None:
                turn["itemsView"] = self.items_view
            params = {
                "threadId": "thread-1",
                "turn": turn,
            }
            assert predicate(params)
            return params
        if method == "thread/tokenUsage/updated":
            self.usage_waited = True
            for event in reversed(self.usage_events):
                if predicate(event):
                    return event
            raise AppServerError("usage unavailable", code="timeout")
        raise AssertionError(f"unexpected notification: {method}")

    def find_notifications(self, method, predicate):
        if method == "item/completed":
            return [
                {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": item,
                }
                for item in self.items
                if predicate(
                    {
                        "threadId": "thread-1",
                        "turnId": "turn-1",
                        "item": item,
                    }
                )
            ]
        if method == "thread/tokenUsage/updated":
            return [event for event in self.usage_events if predicate(event)]
        raise AssertionError(f"unexpected notifications query: {method}")

    def protocol_telemetry(self):
        return {
            "client_requests": {"thread/start": 1, "turn/start": 1},
            "notifications": {"turn/completed": 1},
        }

    def observable_stream_integrity(self):
        return dict(self.stream_integrity)


class DelayedUsageClient(FakeClient):
    def __init__(self, items: list[dict]) -> None:
        super().__init__(items, usage_events=[_usage(10, 10)])
        self._delivery_started = False

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "thread/tokenUsage/updated" and not self._delivery_started:
            self._delivery_started = True

            async def deliver_final_usage():
                await asyncio.sleep(0.1)
                self.usage_events.append(_usage(22, 12))

            asyncio.create_task(deliver_final_usage())
        return await super().wait_notification(method, predicate, timeout=timeout)


class FailedTurnClient(FakeClient):
    def __init__(self, items: list[dict], error_payload: object) -> None:
        super().__init__(items)
        self.error_payload = error_payload

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "turn/completed":
            params = {
                "threadId": "thread-1",
                "turn": {
                    "id": "turn-1",
                    "status": "failed",
                    "error": self.error_payload,
                    "items": self.items,
                },
            }
            assert predicate(params)
            return params
        return await super().wait_notification(method, predicate, timeout=timeout)


class AppServerFailureClient(FakeClient):
    def __init__(self, items: list[dict], *, code: str) -> None:
        super().__init__(items)
        self.code = code

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "turn/completed":
            raise AppServerError(
                "raw upstream secret /private/path account@example.invalid",
                code=self.code,
            )
        return await super().wait_notification(method, predicate, timeout=timeout)


class UsageAppServerFailureClient(FakeClient):
    def __init__(self, items: list[dict], *, code: str) -> None:
        super().__init__(items)
        self.code = code

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "thread/tokenUsage/updated":
            raise AppServerError(
                "raw usage secret /private/path account@example.invalid",
                code=self.code,
            )
        return await super().wait_notification(method, predicate, timeout=timeout)


class UsageRuntimeFailureClient(FakeClient):
    async def wait_notification(self, method, predicate, *, timeout):
        if method == "thread/tokenUsage/updated":
            raise RuntimeError("raw usage secret /private/path account@example.invalid")
        return await super().wait_notification(method, predicate, timeout=timeout)


class PrivateAccountPathError(Exception):
    pass


class UsageUnknownFailureClient(FakeClient):
    async def wait_notification(self, method, predicate, *, timeout):
        if method == "thread/tokenUsage/updated":
            raise PrivateAccountPathError("raw usage secret /private/path account@example.invalid")
        return await super().wait_notification(method, predicate, timeout=timeout)


class HostileTelemetryClient(FakeClient):
    def protocol_telemetry(self):
        secret = "private/account@example.invalid//absolute/private/path"
        return {
            "client_requests": {"thread/start": 1, secret: 2},
            secret: {secret: 3},
        }


def _structured_items(number: int = 37) -> list[dict]:
    return [
        {"type": "reasoning", "content": ["private thought"]},
        {
            "type": "commandExecution",
            "status": "completed",
            "command": "secret raw command",
            "aggregatedOutput": "secret raw output",
        },
        {"type": "reasoning", "summary": ["more private thought"]},
        {
            "type": "agentMessage",
            "phase": "final_answer",
            "text": f'{{"summary":"done","number":{number}}}',
        },
    ]


@contextmanager
def _active_project_trust(
    tmp_path: Path,
) -> Iterator[tuple[Path, ManagedProjectTrust]]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    profile = tmp_path / "managed-trust-profile"
    profile.mkdir(mode=0o700)
    trust = _install_managed_project_trust(
        profile.resolve(strict=True),
        (workspace.resolve(strict=True),),
    )
    try:
        yield workspace, trust
    finally:
        _remove_managed_project_trust(trust)


def _clean_thread_surface() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "thread_scoped": True,
        "workspace_rechecked": True,
        "policy_sha256": LOADED_THREAD_SURFACE_POLICY_SHA256,
        "config": {
            "allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
            "layer_count": 4,
            "layer_scope_counts": {
                "packagedDefaults": 1,
                "sessionFlags": 1,
                "system": 1,
                "user": 1,
            },
            "managed_project_paths_recorded": False,
            "managed_project_trust_count": 1,
            "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
            "managed_project_trust_verified": True,
            "origin_count": 3,
            "origin_scope_counts": {
                "packagedDefaults": 1,
                "sessionFlags": 1,
                "user": 1,
            },
        },
        "skills": {"count": 6, "scope_counts": {"system": 6}, "name_sha256": "b" * 64},
        "hooks": {"count": 0, "scope_counts": {}, "name_sha256": "c" * 64},
        "apps": {
            "count": 0,
            "enabled_count": 0,
            "callable_count": 0,
            "scope_counts": {"thread": 0},
            "name_sha256": "d" * 64,
        },
        "plugins": {"count": 0, "scope_counts": {}, "name_sha256": "e" * 64},
        "mcp_servers": {"count": 0, "scope_counts": {}, "name_sha256": "f" * 64},
    }


def test_same_turn_records_safe_item_sequence_and_usage(tmp_path: Path):
    client = FakeClient(_structured_items(), usage_events=[_usage(22, 12), _usage(10, 10)])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["number"] == 37
    assert result["summary"] == "done"
    assert result["item_type_sequence"] == [
        "reasoning",
        "commandExecution",
        "reasoning",
        "agentMessage",
    ]
    assert result["tool_status_counts"] == {"commandExecution": {"completed": 1}}
    assert result["token_usage"]["total"]["totalTokens"] == 22
    assert result["token_usage"]["last"]["totalTokens"] == 12
    assert [event["sequence"] for event in result["token_usage"]["events"]] == [0, 1]
    assert result["token_usage"]["selected_event_sequence"] == 0
    assert client.usage_waited is True
    assert result["transport_telemetry"]["notifications"] == {"turn/completed": 1}
    serialized = repr(result)
    assert "private thought" not in serialized
    assert "secret raw command" not in serialized
    assert "secret raw output" not in serialized
    assert "thread-1" not in serialized
    assert "turn-1" not in serialized


def test_direct_trajectory_telemetry_closes_untrusted_item_and_method_names(
    tmp_path: Path,
) -> None:
    secret = "private/account@example.invalid//absolute/private/path"
    items = [
        {"type": "commandExecution", "status": secret},
        {"type": secret, "status": secret},
        _structured_items()[-1],
    ]
    client = HostileTelemetryClient(items)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["item_type_sequence"] == [
        "commandExecution",
        "unknown",
        "agentMessage",
    ]
    assert result["tool_status_counts"] == {"commandExecution": {"unknown": 1}}
    assert result["transport_telemetry"] == {"client_requests": {"thread/start": 1, "unknown": 2}}
    assert "account@example.invalid" not in repr(result)
    assert "/absolute/private/path" not in repr(result)


def test_vanilla_final_answer_must_be_unique(tmp_path: Path):
    items = [
        {"type": "agentMessage", "phase": "commentary", "text": "private progress"},
        {"type": "agentMessage", "phase": "final_answer", "text": "first final"},
        {"type": "agentMessage", "phase": "final_answer", "text": "last final"},
    ]
    client = FakeClient(items)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="vanilla",
        )
    )

    assert result["ok"] is False
    assert result["error"]["code"] == "final_answer_not_unique"
    assert result["number"] is None
    assert "private progress" not in repr(result)


def test_exactly_one_turn_and_schema_is_on_coding_turn(tmp_path: Path):
    client = FakeClient(_structured_items())

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
            permissions_profile="keynespatch_restricted",
        )
    )

    assert result["ok"] is True
    assert [method for method, _params, _timeout in client.requests] == [
        "thread/start",
        "turn/start",
    ]
    thread_params = client.requests[0][1]
    turn_params = client.requests[1][1]
    assert thread_params["ephemeral"] is True
    assert "baseInstructions" not in thread_params
    assert thread_params["permissions"] == "keynespatch_restricted"
    assert "sandbox" not in thread_params
    assert turn_params["permissions"] == "keynespatch_restricted"
    assert "sandboxPolicy" not in turn_params
    assert turn_params["runtimeWorkspaceRoots"] == [str(tmp_path.resolve())]
    assert turn_params["collaborationMode"] == {
        "mode": "default",
        "settings": {
            "model": "gpt-5.6-luna",
            "reasoning_effort": "max",
            "developer_instructions": None,
        },
    }
    assert list(turn_params["outputSchema"]["properties"]) == ["summary", "number"]
    assert turn_params["input"] == [{"type": "text", "text": "Fix the issue."}]
    assert result["protocol_prompt_sha256"] is None


def test_loaded_thread_surface_gate_runs_between_thread_and_turn(tmp_path: Path) -> None:
    client = FakeClient(_structured_items())
    audit_calls: list[dict] = []

    async def audit_runner(audit_client, **kwargs):
        assert audit_client is client
        assert [method for method, _params, _timeout in client.requests] == ["thread/start"]
        assert type(kwargs["managed_project_trust"]) is ManagedProjectTrust
        kwargs["managed_project_trust"].assert_active()
        audit_calls.append(kwargs)
        return _clean_thread_surface()

    with _active_project_trust(tmp_path) as (workspace, trust):
        system_skills_root = workspace / "skills" / ".system"
        system_skills_root.mkdir(parents=True)
        result = asyncio.run(
            run_trajectory(
                client,
                workspace=workspace,
                task="Fix the issue.",
                model="gpt-5.6-luna",
                effort="max",
                protocol="primary",
                require_thread_surface_audit=True,
                thread_surface_runner=audit_runner,
                expected_system_skills_root=system_skills_root,
                managed_project_trust=trust,
            )
        )

    assert result["ok"] is True
    assert result["thread_surface_verified"] is True
    assert result["thread_surface_policy_sha256"] == LOADED_THREAD_SURFACE_POLICY_SHA256
    assert result["thread_surface"]["apps"]["enabled_count"] == 0
    assert audit_calls[0]["thread_id"] == "thread-1"
    assert audit_calls[0]["expected_system_skills_root"] == system_skills_root
    assert "thread-1" not in repr(result)
    assert str(system_skills_root) not in repr(result)
    assert [method for method, _params, _timeout in client.requests] == [
        "thread/start",
        "turn/start",
    ]


def test_loaded_thread_surface_failure_escapes_candidate_failure_and_blocks_turn(
    tmp_path: Path,
) -> None:
    client = FakeClient(_structured_items())

    async def rejected_audit(_client, **_kwargs):
        raise RuntimeError("private audit payload /private/path")

    with _active_project_trust(tmp_path) as (workspace, trust):
        system_skills_root = workspace / "skills" / ".system"
        system_skills_root.mkdir(parents=True)
        with pytest.raises(ThreadSurfaceAuditError) as caught:
            asyncio.run(
                run_trajectory(
                    client,
                    workspace=workspace,
                    task="Fix the issue.",
                    model="gpt-5.6-luna",
                    effort="max",
                    protocol="primary",
                    require_thread_surface_audit=True,
                    thread_surface_runner=rejected_audit,
                    expected_system_skills_root=system_skills_root,
                    managed_project_trust=trust,
                )
            )

    assert [method for method, _params, _timeout in client.requests] == ["thread/start"]
    assert "private" not in repr(caught.value)


def test_loaded_thread_surface_rejects_unverified_trust_projection_before_turn(
    tmp_path: Path,
) -> None:
    client = FakeClient(_structured_items())

    async def audit_runner(_client, **_kwargs):
        surface = _clean_thread_surface()
        surface["config"]["managed_project_trust_verified"] = False
        return surface

    with _active_project_trust(tmp_path) as (workspace, trust):
        system_skills_root = workspace / "skills" / ".system"
        system_skills_root.mkdir(parents=True)
        with pytest.raises(ThreadSurfaceAuditError):
            asyncio.run(
                run_trajectory(
                    client,
                    workspace=workspace,
                    task="Fix the issue.",
                    model="gpt-5.6-luna",
                    effort="max",
                    protocol="primary",
                    require_thread_surface_audit=True,
                    thread_surface_runner=audit_runner,
                    expected_system_skills_root=system_skills_root,
                    managed_project_trust=trust,
                )
            )

    assert [method for method, _params, _timeout in client.requests] == ["thread/start"]


def test_required_loaded_thread_surface_fails_closed_without_a_bound_skill_root(
    tmp_path: Path,
) -> None:
    client = FakeClient(_structured_items())

    async def audit_runner(_client, **_kwargs):
        raise AssertionError("audit must not run without its private root")

    with _active_project_trust(tmp_path) as (workspace, trust):
        with pytest.raises(ThreadSurfaceAuditError):
            asyncio.run(
                run_trajectory(
                    client,
                    workspace=workspace,
                    task="Fix the issue.",
                    model="gpt-5.6-luna",
                    effort="max",
                    protocol="primary",
                    require_thread_surface_audit=True,
                    thread_surface_runner=audit_runner,
                    managed_project_trust=trust,
                )
            )

    assert client.requests == []


def test_required_loaded_thread_surface_rejects_missing_or_stale_trust(
    tmp_path: Path,
) -> None:
    async def audit_runner(_client, **_kwargs):
        raise AssertionError("audit must not run without active project trust")

    missing_client = FakeClient(_structured_items())
    workspace = tmp_path / "missing-workspace"
    workspace.mkdir()
    system_skills_root = workspace / "skills" / ".system"
    system_skills_root.mkdir(parents=True)
    with pytest.raises(ThreadSurfaceAuditError):
        asyncio.run(
            run_trajectory(
                missing_client,
                workspace=workspace,
                task="Fix the issue.",
                model="gpt-5.6-luna",
                effort="max",
                protocol="primary",
                require_thread_surface_audit=True,
                thread_surface_runner=audit_runner,
                expected_system_skills_root=system_skills_root,
            )
        )
    assert missing_client.requests == []

    stale_client = FakeClient(_structured_items())
    with _active_project_trust(tmp_path / "stale") as (stale_workspace, stale_trust):
        stale_system_skills_root = stale_workspace / "skills" / ".system"
        stale_system_skills_root.mkdir(parents=True)
    with pytest.raises(ThreadSurfaceAuditError):
        asyncio.run(
            run_trajectory(
                stale_client,
                workspace=stale_workspace,
                task="Fix the issue.",
                model="gpt-5.6-luna",
                effort="max",
                protocol="primary",
                require_thread_surface_audit=True,
                thread_surface_runner=audit_runner,
                expected_system_skills_root=stale_system_skills_root,
                managed_project_trust=stale_trust,
            )
        )
    assert stale_client.requests == []


def test_usage_projection_drops_untrusted_counter_names_and_event_content(
    tmp_path: Path,
) -> None:
    secret = "private/account@example.invalid//absolute/private/path"
    event = _usage(22, 12)
    event["tokenUsage"]["total"][secret] = 99
    event["tokenUsage"]["last"][secret] = 98
    event[secret] = {"nested": 97}
    client = FakeClient(_structured_items(), usage_events=[event])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["token_usage"]["total"] == {
        "cachedInputTokens": 1,
        "inputTokens": 21,
        "outputTokens": 2,
        "reasoningOutputTokens": 1,
        "totalTokens": 22,
    }
    assert result["token_usage"]["last"] == {
        "cachedInputTokens": 0,
        "inputTokens": 10,
        "outputTokens": 1,
        "reasoningOutputTokens": 1,
        "totalTokens": 12,
    }
    assert "account@example.invalid" not in repr(result)
    assert "/absolute/private/path" not in repr(result)


@pytest.mark.parametrize("side", ["total", "last"])
@pytest.mark.parametrize(
    ("mutation", "value"),
    [("missing", None), ("boolean", True), ("negative", -1)],
)
def test_token_usage_breakdowns_require_all_five_nonnegative_integer_fields(
    tmp_path: Path,
    side: str,
    mutation: str,
    value: object,
) -> None:
    event = _usage(22, 12)
    counters = event["tokenUsage"][side]
    if mutation == "missing":
        del counters["cachedInputTokens"]
    else:
        counters["cachedInputTokens"] = value
    client = FakeClient(_structured_items(), usage_events=[event])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"]["code"] == "token_usage_missing"


@pytest.mark.parametrize(
    "integrity",
    [
        {
            "ok": False,
            "invalid_json_lines": 1,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": False,
            "notification_dropped_count": 0,
        },
        {
            "ok": False,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": True,
            "notification_dropped_count": 1,
        },
    ],
    ids=["invalid-json", "notification-buffer-truncated"],
)
def test_observable_stream_loss_fails_canonical_items_closed(
    tmp_path: Path,
    integrity: dict,
) -> None:
    client = FakeClient(_structured_items(), stream_integrity=integrity)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["error"] == {
        "code": "observable_stream_lost",
        "stage": "turn_completion",
        "message": "the canonical App Server event stream was incomplete",
    }
    assert result["observable_stream_integrity"] == integrity


@pytest.mark.parametrize(
    "late_item",
    [
        {"type": "reasoning", "content": ["late private thought"]},
        {
            "type": "commandExecution",
            "status": "completed",
            "command": "late secret command",
            "aggregatedOutput": "late secret output",
        },
        {"type": "fileChange", "status": "completed", "changes": ["late secret change"]},
        {"type": "agentMessage", "phase": "commentary", "text": "late private message"},
        {"type": "futureObservableItem", "payload": "late private future output"},
    ],
    ids=["reasoning", "tool", "file-change", "agent-message", "unknown-future-item"],
)
def test_structured_final_answer_must_be_the_terminal_turn_item(
    tmp_path: Path,
    late_item: dict,
) -> None:
    client = FakeClient([*_structured_items(), late_item])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "final_answer_not_terminal",
        "stage": "final_answer",
        "message": "the structured final answer was not the turn's terminal output item",
    }
    assert "late private" not in repr(result)
    assert "late secret" not in repr(result)


def test_structured_final_answer_must_be_unique(tmp_path: Path) -> None:
    first = {
        "type": "agentMessage",
        "phase": "final_answer",
        "text": '{"summary":"first","number":1}',
    }
    second = {
        "type": "agentMessage",
        "phase": "final_answer",
        "text": '{"summary":"second","number":2}',
    }
    client = FakeClient([first, second])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "final_answer_not_unique",
        "stage": "final_answer",
        "message": "the structured turn emitted more than one final answer",
    }
    assert "first" not in repr(result)
    assert "second" not in repr(result)


def test_vanilla_final_answer_rejects_late_observable_work(tmp_path: Path) -> None:
    client = FakeClient(
        [
            {"type": "agentMessage", "phase": "final_answer", "text": "done"},
            {
                "type": "commandExecution",
                "status": "completed",
                "command": "late private command",
            },
        ]
    )

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="vanilla",
        )
    )

    assert result["ok"] is False
    assert result["error"]["code"] == "final_answer_not_terminal"
    assert "late private" not in repr(result)


def test_full_completed_item_views_must_agree(tmp_path: Path) -> None:
    final = _structured_items()[-1]
    late = {
        "type": "fileChange",
        "status": "completed",
        "changes": ["late secret divergent change"],
    }
    client = FakeClient([final], turn_items=[final, late], items_view="full")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "completed_items_inconsistent",
        "stage": "turn_completion",
        "message": "the observable item views disagreed across App Server events",
    }
    assert "late secret" not in repr(result)


def test_summary_turn_view_uses_canonical_item_events(tmp_path: Path) -> None:
    items = _structured_items()
    client = FakeClient(items, turn_items=[items[-1]], items_view="summary")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["number"] == 37
    assert result["item_type_sequence"] == [
        "reasoning",
        "commandExecution",
        "reasoning",
        "agentMessage",
    ]


def test_summary_view_cannot_hide_a_late_canonical_item(tmp_path: Path) -> None:
    final = _structured_items()[-1]
    late = {"type": "fileChange", "status": "completed", "changes": ["late secret"]}
    client = FakeClient([final, late], turn_items=[final], items_view="summary")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"]["code"] == "final_answer_not_terminal"
    assert "late secret" not in repr(result)


def test_structured_summary_without_canonical_item_events_fails_closed(tmp_path: Path) -> None:
    final = _structured_items()[-1]
    client = FakeClient([], turn_items=[final], items_view="summary")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "completed_items_inconsistent",
        "stage": "turn_completion",
        "message": "the structured turn lacked a canonical completed-item sequence",
    }


def test_explicit_full_turn_view_can_backstop_missing_item_events(tmp_path: Path) -> None:
    items = _structured_items()
    client = FakeClient([], turn_items=items, items_view="full")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["number"] == 37


def test_summary_view_must_match_last_canonical_agent_message(tmp_path: Path) -> None:
    final = _structured_items()[-1]
    different = {**final, "text": '{"summary":"secret mismatch","number":4}'}
    client = FakeClient([final], turn_items=[different], items_view="summary")

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"]["code"] == "completed_items_inconsistent"
    assert "secret mismatch" not in repr(result)


def test_vanilla_has_no_schema_or_number_suffix(tmp_path: Path):
    client = FakeClient([{"type": "agentMessage", "phase": "final_answer", "text": "done"}])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Exact task text",
            model="gpt-5.6-luna",
            effort="max",
            protocol="vanilla",
        )
    )

    assert result["ok"] is True
    thread_params = client.requests[0][1]
    turn_params = client.requests[1][1]
    assert thread_params["sandbox"] == "workspace-write"
    assert "permissions" not in thread_params
    assert turn_params["sandboxPolicy"] == {
        "type": "workspaceWrite",
        "writableRoots": [str(tmp_path.resolve())],
        "networkAccess": False,
    }
    assert "permissions" not in turn_params
    assert turn_params["collaborationMode"]["mode"] == "default"
    assert "outputSchema" not in turn_params
    assert turn_params["input"] == [{"type": "text", "text": "Exact task text"}]


def test_unphased_agent_message_compatibility_uses_the_last_message(tmp_path: Path):
    client = FakeClient(
        [
            {"type": "agentMessage", "text": "intermediate"},
            {"type": "agentMessage", "text": "completed"},
        ]
    )

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="vanilla",
        )
    )

    assert result["ok"] is True
    assert result["summary"] == "completed"


def test_mixed_explicit_phase_does_not_use_unphased_fallback(tmp_path: Path):
    client = FakeClient(
        [
            {"type": "agentMessage", "phase": "commentary", "text": "progress"},
            {"type": "agentMessage", "text": "ambiguous"},
        ]
    )

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="vanilla",
        )
    )

    assert result["ok"] is False
    assert result["error"]["code"] == "final_answer_missing"
    assert "progress" not in repr(result)
    assert "ambiguous" not in repr(result)


def test_dynamic_number_range_is_applied_and_validated(tmp_path: Path):
    accepted_client = FakeClient(_structured_items(10000))
    accepted = asyncio.run(
        run_trajectory(
            accepted_client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="self-risk",
            maximum=10000,
        )
    )
    assert accepted["ok"] is True
    assert (
        accepted_client.requests[1][1]["outputSchema"]["properties"]["number"]["maximum"] == 10000
    )

    rejected_client = FakeClient(_structured_items(101))
    rejected = asyncio.run(
        run_trajectory(
            rejected_client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
            maximum=100,
        )
    )
    assert rejected["ok"] is False
    assert rejected["error"]["code"] == "number_out_of_range"


@pytest.mark.parametrize(
    "text",
    [
        '{"summary":"first","summary":"second","number":7}',
        '{"summary":"done","number":7,"number":8}',
    ],
    ids=["duplicate-summary", "duplicate-number"],
)
def test_structured_output_rejects_duplicate_json_keys(tmp_path: Path, text: str) -> None:
    items = [{"type": "agentMessage", "phase": "final_answer", "text": text}]
    client = FakeClient(items)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"]["code"] == "invalid_structured_output"


def test_missing_usage_is_a_structured_candidate_failure(tmp_path: Path):
    client = FakeClient(_structured_items(), usage_events=[])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["error"] == {
        "code": "token_usage_missing",
        "stage": "usage",
        "message": "the completed turn did not emit total and last token usage",
    }
    assert result["item_type_sequence"][0] == "reasoning"


def test_non_app_server_usage_exception_is_not_disguised_as_missing_usage(
    tmp_path: Path,
) -> None:
    client = UsageRuntimeFailureClient(_structured_items())

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "candidate_exception",
        "stage": "usage",
        "exception_type": "RuntimeError",
    }
    assert "raw usage" not in repr(result)
    assert "/private/path" not in repr(result)
    assert "account@example.invalid" not in repr(result)


def test_unknown_exception_type_is_not_persisted(tmp_path: Path) -> None:
    client = UsageUnknownFailureClient(_structured_items())

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": "candidate_exception",
        "stage": "usage",
        "exception_type": "Exception",
    }
    assert "PrivateAccountPathError" not in repr(result)
    assert "account@example.invalid" not in repr(result)
    assert "/private/path" not in repr(result)


def test_malformed_turn_status_and_duration_are_content_safe(tmp_path: Path) -> None:
    secret = "failed account@example.invalid /absolute/private/path"
    client = FakeClient(
        _structured_items(),
        turn_status=secret,
        duration_ms=float("nan"),
    )

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["turn_status"] == "unknown"
    assert "duration_ms" not in result
    assert result["error"]["code"] == "turn_not_completed"
    assert "account@example.invalid" not in repr(result)
    assert "/absolute/private/path" not in repr(result)


@pytest.mark.parametrize(
    ("app_server_code", "candidate_code"),
    [
        ("auth_unauthorized", "app_server_auth_unauthorized"),
        ("rate_limit", "app_server_rate_limit"),
        ("transport", "app_server_transport"),
        ("child_exit", "app_server_child_exit"),
        ("rpc_rejected", "app_server_rpc_rejected"),
        ("lifecycle", "app_server_lifecycle"),
    ],
)
def test_usage_failures_preserve_content_safe_app_server_taxonomy(
    tmp_path: Path,
    app_server_code: str,
    candidate_code: str,
) -> None:
    client = UsageAppServerFailureClient(_structured_items(), code=app_server_code)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": candidate_code,
        "stage": "usage",
        "connection_state": (
            "rpc_response_observed"
            if app_server_code in {"auth_unauthorized", "rate_limit", "rpc_rejected"}
            else "connection_uncertain"
        ),
    }
    assert "raw usage" not in repr(result)
    assert "/private/path" not in repr(result)
    assert "account@example.invalid" not in repr(result)


@pytest.mark.parametrize(
    ("app_server_code", "candidate_code"),
    [
        ("timeout", "app_server_timeout"),
        ("auth_unauthorized", "app_server_auth_unauthorized"),
        ("rate_limit", "app_server_rate_limit"),
        ("transport", "app_server_transport"),
        ("child_exit", "app_server_child_exit"),
        ("rpc_rejected", "app_server_rpc_rejected"),
        ("lifecycle", "app_server_lifecycle"),
    ],
)
def test_app_server_failures_use_content_safe_candidate_taxonomy(
    tmp_path: Path,
    app_server_code: str,
    candidate_code: str,
) -> None:
    client = AppServerFailureClient(_structured_items(), code=app_server_code)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"] == {
        "code": candidate_code,
        "stage": "turn_completion",
        "connection_state": (
            "rpc_response_observed"
            if app_server_code in {"auth_unauthorized", "rate_limit", "rpc_rejected"}
            else "connection_uncertain"
        ),
    }
    assert "raw upstream" not in repr(result)
    assert "/private/path" not in repr(result)
    assert "account@example.invalid" not in repr(result)


@pytest.mark.parametrize(
    ("payload", "candidate_code"),
    [
        (
            {"status": 401, "code": "token_revoked", "detail": "private secret"},
            "app_server_auth_unauthorized",
        ),
        ({"status": 429, "message": "rate limit private secret"}, "app_server_rate_limit"),
        ({"code": -32000, "message": "private secret"}, "app_server_rpc_rejected"),
    ],
)
def test_failed_turn_payload_is_classified_without_persisting_raw_error(
    tmp_path: Path,
    payload: object,
    candidate_code: str,
) -> None:
    client = FailedTurnClient(_structured_items(), payload)

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["number"] is None
    assert result["error"]["code"] == candidate_code
    assert result["error"]["stage"] == "turn_completion"
    assert result["error"]["connection_state"] == "terminal_observed"
    assert "private secret" not in repr(result)


def test_usage_grace_captures_a_late_final_update(tmp_path: Path):
    client = DelayedUsageClient(_structured_items())

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["token_usage"]["total"]["totalTokens"] == 22
    assert result["token_usage"]["last"]["totalTokens"] == 12
    assert len(result["token_usage"]["events"]) == 2


def test_instruction_sources_default_to_workspace_only_and_are_sanitized(tmp_path: Path):
    instruction = tmp_path / "AGENTS.md"
    instruction.write_text("workspace rules\n", encoding="utf-8")
    client = FakeClient(_structured_items(), instruction_sources=[str(instruction)])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is True
    assert result["instruction_sources"] == [
        {
            "scope": "workspace",
            "relative_path": "AGENTS.md",
            "sha256": hashlib.sha256(b"workspace rules\n").hexdigest(),
        }
    ]
    assert str(tmp_path) not in repr(result["instruction_sources"])


def test_external_instruction_source_fails_before_coding_turn(tmp_path: Path):
    external = tmp_path.parent / "external-agents.md"
    external.write_text("outside rules\n", encoding="utf-8")
    client = FakeClient(_structured_items(), instruction_sources=[str(external)])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
        )
    )

    assert result["ok"] is False
    assert result["error"]["code"] == "instruction_source_not_allowed"
    assert [method for method, _params, _timeout in client.requests] == ["thread/start"]
    assert str(external) not in repr(result)


def test_required_empty_instruction_sources_fail_before_coding_turn(tmp_path: Path):
    instruction = tmp_path / "AGENTS.override.md"
    instruction.write_text("unexpected workspace rules\n", encoding="utf-8")
    client = FakeClient(_structured_items(), instruction_sources=[str(instruction)])

    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
            require_empty_instruction_sources=True,
        )
    )

    assert result["ok"] is False
    assert result["error"] == {
        "code": "instruction_sources_not_empty",
        "stage": "thread_start",
        "message": "the controlled experiment requires an empty instruction source set",
    }
    assert [method for method, _params, _timeout in client.requests] == ["thread/start"]


def test_required_empty_instruction_sources_rejects_missing_rpc_field(tmp_path: Path):
    class MissingInstructionSourcesClient(FakeClient):
        async def request(self, method, params, *, timeout):
            result = await super().request(method, params, timeout=timeout)
            if method == "thread/start":
                result.pop("instructionSources")
            return result

    client = MissingInstructionSourcesClient(_structured_items())
    result = asyncio.run(
        run_trajectory(
            client,
            workspace=tmp_path,
            task="Fix the issue.",
            model="gpt-5.6-luna",
            effort="max",
            protocol="primary",
            require_empty_instruction_sources=True,
        )
    )

    assert result["ok"] is False
    assert result["error"]["code"] == "invalid_instruction_sources"
    assert [method for method, _params, _timeout in client.requests] == ["thread/start"]
