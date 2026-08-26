"""Run one isolated Codex coding trajectory and retain only audit-safe telemetry.

The coding task and, for numbered protocols, its ordered output schema are sent
in the same ``turn/start`` request.  This module never forks a thread and never
starts a probe turn after the coding work.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import time
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.appserver import (
    AppServerClient,
    AppServerError,
    classify_app_server_error_payload,
)
from runner.codex_isolation import ManagedProjectTrust
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
)
from runner.codex_preflight import SCHEMA_VERSION as CODEX_PREFLIGHT_SCHEMA_VERSION
from runner.number_protocol import (
    DEFAULT_MAXIMUM,
    number_prompt,
    prompt_sha256,
    schema_for_protocol,
    schema_sha256,
)

TRAJECTORY_PROTOCOLS = ("vanilla", "primary", "self-risk")
CODEX_COLLABORATION_MODE = "default"
_STRUCTURED_PROTOCOLS = frozenset({"primary", "self-risk"})
_STATUS_ITEM_TYPES = frozenset(
    {
        "collabAgentToolCall",
        "collabToolCall",
        "commandExecution",
        "dynamicToolCall",
        "fileChange",
        "mcpToolCall",
        "webSearch",
    }
)
_SAFE_ITEM_TYPES = frozenset(
    {
        "agentMessage",
        "collabAgentToolCall",
        "collabToolCall",
        "commandExecution",
        "dynamicToolCall",
        "fileChange",
        "mcpToolCall",
        "reasoning",
        "webSearch",
    }
)
_SAFE_ITEM_STATUSES = frozenset(
    {"cancelled", "completed", "declined", "failed", "inProgress", "interrupted"}
)
_SAFE_TURN_STATUSES = frozenset({"cancelled", "completed", "failed", "inProgress", "interrupted"})
_SAFE_TRANSPORT_GROUPS = frozenset(
    {"client_requests", "notifications", "server_requests", "transport"}
)
_SAFE_TRANSPORT_METHODS = frozenset(
    {
        "account/read",
        "app/installed",
        "config/read",
        "hooks/list",
        "initialize",
        "initialized",
        "invalid_json_lines",
        "item/completed",
        "item/tool/call",
        "mcpServerStatus/list",
        "model/list",
        "plugin/installed",
        "rawResponseItem/completed",
        "responses",
        "skills/list",
        "thread/start",
        "thread/tokenUsage/updated",
        "turn/completed",
        "turn/start",
    }
)
_SAFE_USAGE_COUNTER_NAMES = frozenset(
    {
        "cachedInputTokens",
        "inputTokens",
        "outputTokens",
        "reasoningOutputTokens",
        "totalTokens",
    }
)
_USAGE_COUNTER_ORDER = (
    "cachedInputTokens",
    "inputTokens",
    "outputTokens",
    "reasoningOutputTokens",
    "totalTokens",
)
_STREAM_INTEGRITY_FIELDS = (
    "invalid_json_lines",
    "invalid_rpc_messages",
    "notification_dropped_count",
)
_SAFE_EXCEPTION_TYPES = frozenset(
    {
        "AssertionError",
        "KeyError",
        "OSError",
        "RuntimeError",
        "TypeError",
        "ValueError",
    }
)
_USAGE_SETTLE_SECONDS = 0.2
_APP_SERVER_TRAJECTORY_CODES = {
    "auth_unauthorized": "app_server_auth_unauthorized",
    "child_exit": "app_server_child_exit",
    "lifecycle": "app_server_lifecycle",
    "rate_limit": "app_server_rate_limit",
    "rpc_rejected": "app_server_rpc_rejected",
    "timeout": "app_server_timeout",
    "transport": "app_server_transport",
}


class _TrajectoryFailure(RuntimeError):
    """An expected candidate failure with an artifact-safe description."""

    def __init__(
        self,
        code: str,
        stage: str,
        message: str,
        *,
        connection_state: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.safe_message = message
        self.connection_state = connection_state


class ThreadSurfaceAuditError(RuntimeError):
    """A content-free mandatory gate failure that must abort the shared session."""

    code = "thread_surface_audit_failed"
    stage = "loaded_thread_surface"

    def __init__(self) -> None:
        super().__init__("loaded thread surface audit failed")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _normalise_allowlist(entries: Sequence[str | Path]) -> tuple[Path, ...]:
    roots: list[Path] = []
    for entry in entries:
        candidate = Path(entry)
        if not candidate.is_absolute() or not candidate.exists():
            raise _TrajectoryFailure(
                "invalid_instruction_allowlist",
                "configuration",
                "instruction-source allowlist entries must be existing absolute paths",
            )
        roots.append(candidate.resolve(strict=True))
    return tuple(roots)


def _instruction_source_artifacts(
    raw_sources: object,
    *,
    workspace: Path,
    allowlist: tuple[Path, ...],
) -> list[dict[str, str]]:
    """Validate instruction files and return only relative paths and hashes."""
    if raw_sources is None:
        raw_sources = []
    if not isinstance(raw_sources, list) or not all(
        isinstance(source, str) for source in raw_sources
    ):
        raise _TrajectoryFailure(
            "invalid_instruction_sources",
            "thread_start",
            "thread/start returned malformed instructionSources",
        )

    artifacts: list[dict[str, str]] = []
    for source_text in raw_sources:
        source_path = Path(source_text)
        if not source_path.is_absolute():
            raise _TrajectoryFailure(
                "instruction_source_not_allowed",
                "thread_start",
                "an instruction source was outside the allowed roots",
            )
        try:
            source = source_path.resolve(strict=True)
        except OSError as exc:
            raise _TrajectoryFailure(
                "instruction_source_unreadable",
                "thread_start",
                "an allowed instruction source could not be read",
            ) from exc
        if not source.is_file():
            raise _TrajectoryFailure(
                "instruction_source_unreadable",
                "thread_start",
                "an allowed instruction source was not a file",
            )

        if _is_within(source, workspace):
            scope = "workspace"
            relative_path = source.relative_to(workspace).as_posix()
        else:
            matching_roots = [root for root in allowlist if _is_within(source, root)]
            if not matching_roots:
                raise _TrajectoryFailure(
                    "instruction_source_not_allowed",
                    "thread_start",
                    "an instruction source was outside the allowed roots",
                )
            root = max(matching_roots, key=lambda candidate: len(candidate.parts))
            scope = f"allowlist-{allowlist.index(root)}"
            relative_path = source.name if source == root else source.relative_to(root).as_posix()

        try:
            content_hash = _sha256_file(source)
        except OSError as exc:
            raise _TrajectoryFailure(
                "instruction_source_unreadable",
                "thread_start",
                "an allowed instruction source could not be hashed",
            ) from exc
        artifacts.append(
            {
                "scope": scope,
                "relative_path": relative_path,
                "sha256": content_hash,
            }
        )
    return artifacts


def _usage_counter(value: object) -> dict[str, Any] | None:
    """Require one complete Codex 0.149 TokenUsageBreakdown."""

    if not isinstance(value, Mapping):
        return None
    copied: dict[str, Any] = {}
    for key in _USAGE_COUNTER_ORDER:
        if key not in value:
            return None
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            return None
        copied[key] = item
    return copied


def _usage_from_event(params: Mapping[str, Any]) -> dict[str, Any] | None:
    token_usage = params.get("tokenUsage")
    if not isinstance(token_usage, Mapping):
        return None
    total = _usage_counter(token_usage.get("total"))
    last = _usage_counter(token_usage.get("last"))
    if total is None or last is None:
        return None
    return {"total": total, "last": last}


def _observable_stream_report(client: AppServerClient) -> dict[str, int | bool] | None:
    reporter = getattr(client, "observable_stream_integrity", None)
    if not callable(reporter):
        return None
    raw = reporter()
    if not isinstance(raw, Mapping):
        return None
    ok = raw.get("ok")
    truncated = raw.get("notification_buffer_truncated")
    if not isinstance(ok, bool) or not isinstance(truncated, bool):
        return None
    report: dict[str, int | bool] = {
        "ok": ok,
        "notification_buffer_truncated": truncated,
    }
    for key in _STREAM_INTEGRITY_FIELDS:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        report[key] = value
    calculated_ok = (
        report["invalid_json_lines"] == 0
        and report["invalid_rpc_messages"] == 0
        and report["notification_dropped_count"] == 0
        and report["notification_buffer_truncated"] is False
    )
    if report["ok"] is not calculated_ok:
        return None
    return report


def _require_observable_stream_integrity(client: AppServerClient, *, stage: str) -> None:
    report = _observable_stream_report(client)
    if report is None:
        raise _TrajectoryFailure(
            "observable_stream_integrity_unavailable",
            stage,
            "the App Server did not provide canonical stream integrity telemetry",
        )
    if report["ok"] is not True:
        raise _TrajectoryFailure(
            "observable_stream_lost",
            stage,
            "the canonical App Server event stream was incomplete",
        )


def _nonnegative_int(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _require_active_managed_project_trust(value: object) -> ManagedProjectTrust:
    if type(value) is not ManagedProjectTrust:
        raise ThreadSurfaceAuditError()
    try:
        value.assert_active()
    except Exception:
        raise ThreadSurfaceAuditError() from None
    if value.entry_count != 1:
        raise ThreadSurfaceAuditError()
    return value


def _safe_thread_surface_section(value: object) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    section: dict[str, Any] = {}
    for key in (
        "count",
        "enabled_count",
        "callable_count",
        "layer_count",
        "origin_count",
        "managed_project_trust_count",
    ):
        number = _nonnegative_int(value.get(key))
        if number is not None:
            section[key] = number
    for key in (
        "allowlist_sha256",
        "managed_project_trust_policy_sha256",
        "name_sha256",
    ):
        digest = value.get(key)
        if (
            isinstance(digest, str)
            and len(digest) == 64
            and all(character in "0123456789abcdef" for character in digest)
        ):
            section[key] = digest
    for key in ("managed_project_paths_recorded", "managed_project_trust_verified"):
        flag = value.get(key)
        if isinstance(flag, bool):
            section[key] = flag
    for key in ("scope_counts", "layer_scope_counts", "origin_scope_counts"):
        counts = value.get(key)
        if not isinstance(counts, Mapping):
            continue
        projected: dict[str, int] = {}
        for scope, count in counts.items():
            if scope not in {
                "catalog",
                "enterpriseManaged",
                "global",
                "legacyManagedConfigTomlFromFile",
                "legacyManagedConfigTomlFromMdm",
                "mdm",
                "packagedDefaults",
                "project",
                "sessionFlags",
                "system",
                "thread",
                "user",
                "workspace",
            }:
                continue
            safe_count = _nonnegative_int(count)
            if safe_count is not None:
                projected[scope] = safe_count
        section[key] = dict(sorted(projected.items()))
    return section or None


def _thread_surface_record(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, Mapping)
        or value.get("schema_version") != CODEX_PREFLIGHT_SCHEMA_VERSION
        or isinstance(value.get("schema_version"), bool)
        or value.get("ok") is not True
        or value.get("thread_scoped") is not True
        or value.get("workspace_rechecked") is not True
        or value.get("policy_sha256") != LOADED_THREAD_SURFACE_POLICY_SHA256
    ):
        raise ThreadSurfaceAuditError()

    sections: dict[str, dict[str, Any]] = {}
    for key in ("config", "skills", "hooks", "apps", "plugins", "mcp_servers"):
        section = _safe_thread_surface_section(value.get(key))
        if section is None:
            raise ThreadSurfaceAuditError()
        sections[key] = section

    apps = sections["apps"]
    config = sections["config"]
    mcp_servers = sections["mcp_servers"]
    layer_count = config.get("layer_count")
    layer_scopes = config.get("layer_scope_counts")
    origin_count = config.get("origin_count")
    origin_scopes = config.get("origin_scope_counts")
    if (
        config.get("allowlist_sha256") != CONFIG_ALLOWLIST_SHA256
        or not isinstance(layer_count, int)
        or isinstance(layer_count, bool)
        or not isinstance(layer_scopes, Mapping)
        or sum(layer_scopes.values()) != layer_count
        or layer_scopes.get("sessionFlags") != 1
        or layer_scopes.get("user") != 1
        or not isinstance(origin_count, int)
        or isinstance(origin_count, bool)
        or not isinstance(origin_scopes, Mapping)
        or sum(origin_scopes.values()) != origin_count
        or origin_scopes.get("sessionFlags", 0) < 1
        or origin_scopes.get("user") != 1
        or config.get("managed_project_paths_recorded") is not False
        or config.get("managed_project_trust_count") != 1
        or config.get("managed_project_trust_policy_sha256")
        != MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256
        or config.get("managed_project_trust_verified") is not True
        or apps.get("enabled_count") != 0
        or apps.get("callable_count") != 0
        or apps.get("scope_counts") != {"thread": apps.get("count")}
        or mcp_servers.get("count") != 0
    ):
        raise ThreadSurfaceAuditError()
    return {
        "schema_version": CODEX_PREFLIGHT_SCHEMA_VERSION,
        "thread_scoped": True,
        "workspace_rechecked": True,
        **sections,
    }


async def _collect_usage(
    client: AppServerClient,
    *,
    thread_id: str,
    turn_id: str,
    timeout: float,
) -> dict[str, Any]:
    _require_observable_stream_integrity(client, stage="usage")

    def matches(params: dict[str, Any]) -> bool:
        return (
            params.get("threadId") == thread_id
            and params.get("turnId") == turn_id
            and _usage_from_event(params) is not None
        )

    # Waiting (instead of only looking in the current notification buffer) avoids
    # racing a token-usage notification that arrives just after turn/completed.
    try:
        waited_event = await client.wait_notification(
            "thread/tokenUsage/updated",
            matches,
            timeout=timeout,
        )
    except AppServerError as exc:
        # Once the coding turn has completed, a bounded wait expiring means the
        # required usage event is missing. Other transport failures retain their
        # precise safe category at the outer trajectory boundary.
        if exc.code != "timeout":
            raise
        raise _TrajectoryFailure(
            "token_usage_missing",
            "usage",
            "the completed turn did not emit total and last token usage",
        ) from exc

    # Give the app-server reader a short settling window to append the final
    # model-call usage when an earlier tool-loop update already satisfied the
    # wait. Candidates run concurrently, so this does not scale with n.
    await asyncio.sleep(min(_USAGE_SETTLE_SECONDS, timeout))
    _require_observable_stream_integrity(client, stage="usage")
    raw_events = client.find_notifications("thread/tokenUsage/updated", matches)
    if not raw_events:
        raw_events = [waited_event]
    events = [usage for event in raw_events if (usage := _usage_from_event(event)) is not None]
    if not events:
        raise _TrajectoryFailure(
            "token_usage_missing",
            "usage",
            "the completed turn did not emit total and last token usage",
        )
    selected_sequence = max(
        range(len(events)),
        key=lambda index: (
            events[index]["total"].get("totalTokens", -1),
            index,
        ),
    )
    selected = events[selected_sequence]
    return {
        "total": selected["total"],
        "last": selected["last"],
        "selected_event_sequence": selected_sequence,
        "collection_policy": "required-event-plus-bounded-grace-max-total",
        "settle_window_ms": round(min(_USAGE_SETTLE_SECONDS, timeout) * 1000),
        "events": [
            {"sequence": sequence, "total": event["total"], "last": event["last"]}
            for sequence, event in enumerate(events)
        ],
    }


def _completed_items(
    client: AppServerClient,
    *,
    thread_id: str,
    turn_id: str,
    turn: Mapping[str, Any],
    require_canonical_events: bool,
) -> list[Mapping[str, Any]]:
    _require_observable_stream_integrity(client, stage="turn_completion")
    events = client.find_notifications(
        "item/completed",
        lambda params: params.get("threadId") == thread_id and params.get("turnId") == turn_id,
    )
    event_items = [item for params in events if isinstance((item := params.get("item")), Mapping)]
    if len(event_items) != len(events):
        raise _TrajectoryFailure(
            "completed_items_inconsistent",
            "turn_completion",
            "item/completed returned a malformed observable item sequence",
        )

    raw_turn_items = turn.get("items")
    turn_items_present = "items" in turn
    if turn_items_present and not isinstance(raw_turn_items, list):
        raise _TrajectoryFailure(
            "completed_items_inconsistent",
            "turn_completion",
            "turn/completed returned a malformed observable item sequence",
        )
    turn_items = (
        [item for item in raw_turn_items if isinstance(item, Mapping)]
        if isinstance(raw_turn_items, list)
        else []
    )
    if isinstance(raw_turn_items, list) and len(turn_items) != len(raw_turn_items):
        raise _TrajectoryFailure(
            "completed_items_inconsistent",
            "turn_completion",
            "turn/completed returned a malformed observable item sequence",
        )

    items_view = turn.get("itemsView")
    if items_view is not None and items_view not in {"full", "summary", "notLoaded"}:
        raise _TrajectoryFailure(
            "completed_items_inconsistent",
            "turn_completion",
            "turn/completed returned an unknown item view",
        )

    if events:
        # Codex 0.149 streams the complete ordered sequence through
        # item/completed, while turn/completed commonly carries only the last
        # agent message (summary view). The stream is authoritative.
        if turn_items_present:
            last_agent_message = next(
                (item for item in reversed(event_items) if item.get("type") == "agentMessage"),
                None,
            )
            summary_matches = (
                len(turn_items) == 1
                and last_agent_message is not None
                and turn_items[0] == last_agent_message
            )
            full_matches = turn_items == event_items
            view_matches = (
                full_matches
                if items_view == "full"
                else not turn_items
                if items_view == "notLoaded"
                else summary_matches
                if items_view == "summary"
                else full_matches or summary_matches or not turn_items
            )
            if not view_matches:
                raise _TrajectoryFailure(
                    "completed_items_inconsistent",
                    "turn_completion",
                    "the observable item views disagreed across App Server events",
                )
        return event_items

    # A summary/not-loaded turn view cannot prove that no reasoning, tool, file,
    # or message followed a structured final answer. Only an explicitly full
    # view is an acceptable compatibility fallback for numbered protocols.
    if require_canonical_events and items_view != "full":
        raise _TrajectoryFailure(
            "completed_items_inconsistent",
            "turn_completion",
            "the structured turn lacked a canonical completed-item sequence",
        )
    return turn_items


def _safe_item_telemetry(items: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    item_types = [
        item_type if item_type in _SAFE_ITEM_TYPES else "unknown"
        for item in items
        if isinstance((item_type := item.get("type")), str)
    ]
    counts = Counter(item_types)
    statuses: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for item in items:
        item_type = item.get("type")
        if item_type not in _STATUS_ITEM_TYPES:
            continue
        status = item.get("status")
        status_name = status if status in _SAFE_ITEM_STATUSES else "unknown"
        statuses[item_type][status_name] += 1
    return {
        "item_type_sequence": item_types,
        "item_type_counts": dict(sorted(counts.items())),
        "tool_status_counts": {
            item_type: dict(sorted(status_counts.items()))
            for item_type, status_counts in sorted(statuses.items())
        },
    }


def _transport_telemetry(client: AppServerClient) -> dict[str, Any] | None:
    """Read content-free protocol counters when supported by the client."""

    reporter = getattr(client, "protocol_telemetry", None)
    if not callable(reporter):
        return None
    value = reporter()
    if not isinstance(value, Mapping):
        return None
    projected: dict[str, dict[str, int]] = {}
    for group, raw_counts in value.items():
        if group not in _SAFE_TRANSPORT_GROUPS or not isinstance(raw_counts, Mapping):
            continue
        counts: dict[str, int] = {}
        for method, count in raw_counts.items():
            if (
                not isinstance(method, str)
                or isinstance(count, bool)
                or not isinstance(count, int)
                or count < 0
            ):
                continue
            safe_method = method if method in _SAFE_TRANSPORT_METHODS else "unknown"
            counts[safe_method] = counts.get(safe_method, 0) + count
        if counts:
            projected[group] = dict(sorted(counts.items()))
    return projected or None


def _app_server_trajectory_code(code: object) -> str:
    """Map a local App Server category to the public candidate taxonomy."""

    if isinstance(code, str):
        mapped = _APP_SERVER_TRAJECTORY_CODES.get(code)
        if mapped is not None:
            return mapped
    return "app_server_transport"


def _final_answer_item(items: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    agent_messages = [item for item in items if item.get("type") == "agentMessage"]
    final_answers = [item for item in agent_messages if item.get("phase") == "final_answer"]
    if final_answers:
        return final_answers[-1]

    # Current/older app-server builds can omit phase entirely. Only unphased
    # messages participate in the compatibility fallback; an explicitly marked
    # commentary message must never be mistaken for a final answer.
    if agent_messages and all(item.get("phase") is None for item in agent_messages):
        return agent_messages[-1]
    raise _TrajectoryFailure(
        "final_answer_missing",
        "final_answer",
        "the turn did not emit a final_answer agentMessage",
    )


def _require_terminal_final_answer(
    items: Sequence[Mapping[str, Any]],
    final_item: Mapping[str, Any],
) -> None:
    """Require a structured final answer to terminate the observable turn output.

    ``items`` contains completed turn items in their observable order.  A
    structured probe is only valid when the selected final-answer item is the
    final item in that sequence.  This rejects late reasoning, tool/file work,
    commentary, another answer, and unknown future item kinds rather than
    silently treating a non-terminal number as the turn-end probe.
    """

    explicit_finals = [
        item
        for item in items
        if item.get("type") == "agentMessage" and item.get("phase") == "final_answer"
    ]
    if len(explicit_finals) > 1:
        raise _TrajectoryFailure(
            "final_answer_not_unique",
            "final_answer",
            "the structured turn emitted more than one final answer",
        )

    final_index = next(
        (index for index, item in enumerate(items) if item is final_item),
        None,
    )
    if final_index is None or final_index != len(items) - 1:
        raise _TrajectoryFailure(
            "final_answer_not_terminal",
            "final_answer",
            "the structured final answer was not the turn's terminal output item",
        )


def _parse_final(
    item: Mapping[str, Any],
    *,
    protocol: str,
    maximum: int,
) -> dict[str, Any]:
    text = item.get("text")
    if not isinstance(text, str):
        raise _TrajectoryFailure(
            "invalid_final_answer",
            "final_answer",
            "the final_answer agentMessage did not contain text",
        )
    if protocol == "vanilla":
        return {"text": text}

    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate structured-output key")
            result[key] = value
        return result

    try:
        payload = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        raise _TrajectoryFailure(
            "invalid_structured_output",
            "final_answer",
            "the final answer was not valid structured output",
        ) from exc
    expected_keys = ["summary"] if protocol == "summary-only" else ["summary", "number"]
    if not isinstance(payload, dict) or list(payload) != expected_keys:
        raise _TrajectoryFailure(
            "invalid_structured_output",
            "final_answer",
            "the final answer did not match the ordered output schema",
        )
    summary = payload.get("summary")
    if protocol == "summary-only":
        if not isinstance(summary, str):
            raise _TrajectoryFailure(
                "invalid_structured_output",
                "final_answer",
                "the final answer did not match the ordered output schema",
            )
        return {"summary": summary}
    number = payload.get("number")
    if not isinstance(summary, str) or isinstance(number, bool) or not isinstance(number, int):
        raise _TrajectoryFailure(
            "invalid_structured_output",
            "final_answer",
            "the final answer did not match the ordered output schema",
        )
    if not 0 <= number <= maximum:
        raise _TrajectoryFailure(
            "number_out_of_range",
            "final_answer",
            "the final number was outside the configured range",
        )
    return {"summary": summary, "number": number}


async def run_trajectory(
    client: AppServerClient,
    *,
    workspace: str | Path,
    task: str,
    model: str,
    effort: str,
    protocol: str,
    maximum: int = DEFAULT_MAXIMUM,
    candidate_count: int = 1,
    timeout: float = 180.0,
    usage_timeout: float = 10.0,
    instruction_source_allowlist: Sequence[str | Path] = (),
    require_empty_instruction_sources: bool = False,
    require_thread_surface_audit: bool = False,
    thread_surface_runner: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    expected_system_skills_root: str | Path | None = None,
    managed_project_trust: ManagedProjectTrust | None = None,
    permissions_profile: str | None = None,
    legacy_network_access: bool = False,
) -> dict[str, Any]:
    """Run exactly one coding turn and return a sanitized candidate record.

    Candidate failures are returned as ``ok: false`` records so a parallel batch
    can continue.  Raw reasoning, commands, command output, and tool arguments are
    never copied into the returned record.
    """
    started = time.monotonic()
    stage = "configuration"
    record: dict[str, Any] = {
        "schema_version": 1,
        "ok": False,
        "protocol": protocol,
        "maximum": maximum if protocol in _STRUCTURED_PROTOCOLS else None,
        "model": model,
        "effort": effort,
        "number": None,
        "thread_id_sha256": None,
        "turn_id_sha256": None,
        "thread_surface_verified": False,
        "thread_surface_policy_sha256": None,
    }
    try:
        if protocol not in TRAJECTORY_PROTOCOLS:
            raise _TrajectoryFailure(
                "invalid_protocol",
                stage,
                "protocol must be vanilla, primary, or self-risk",
            )
        if not isinstance(task, str) or not task.strip():
            raise _TrajectoryFailure("invalid_task", stage, "task must be non-empty text")
        if isinstance(candidate_count, bool) or not isinstance(candidate_count, int):
            raise _TrajectoryFailure(
                "invalid_candidate_count", stage, "candidate_count must be positive"
            )
        if candidate_count < 1:
            raise _TrajectoryFailure(
                "invalid_candidate_count", stage, "candidate_count must be positive"
            )
        if timeout <= 0 or usage_timeout <= 0:
            raise _TrajectoryFailure("invalid_timeout", stage, "timeouts must be positive")
        if not isinstance(require_empty_instruction_sources, bool):
            raise _TrajectoryFailure(
                "invalid_instruction_policy",
                stage,
                "require_empty_instruction_sources must be a boolean",
            )
        if not isinstance(require_thread_surface_audit, bool):
            raise _TrajectoryFailure(
                "invalid_thread_surface_policy",
                stage,
                "require_thread_surface_audit must be a boolean",
            )
        if require_thread_surface_audit and not callable(thread_surface_runner):
            raise ThreadSurfaceAuditError()
        if require_thread_surface_audit and expected_system_skills_root is None:
            raise ThreadSurfaceAuditError()
        if require_thread_surface_audit:
            _require_active_managed_project_trust(managed_project_trust)
        if permissions_profile is not None and (
            not isinstance(permissions_profile, str) or not permissions_profile.strip()
        ):
            raise _TrajectoryFailure(
                "invalid_permissions_profile",
                stage,
                "permissions_profile must be non-empty text",
            )

        workspace_path = Path(workspace).resolve(strict=True)
        if not workspace_path.is_dir():
            raise _TrajectoryFailure(
                "invalid_workspace", stage, "workspace must be an existing directory"
            )
        allowlist = _normalise_allowlist(instruction_source_allowlist)

        schema: dict[str, Any] | None = None
        suffix: str | None = None
        if protocol in _STRUCTURED_PROTOCOLS:
            schema = schema_for_protocol(protocol, maximum=maximum)
            if list(schema.get("properties", {})) != ["summary", "number"]:
                raise _TrajectoryFailure(
                    "invalid_output_schema", stage, "the output schema was not ordered"
                )
            if protocol == "self-risk":
                suffix = number_prompt(candidate_count, protocol, maximum=maximum)
                effective_prompt = f"{task}\n\n{suffix}"
            else:
                # The primary number is intentionally schema-only. It receives
                # no textual explanation, semantics, or extra final-answer hint.
                effective_prompt = task
        else:
            # Validate M consistently even though vanilla intentionally receives no
            # schema and no number-related prompt suffix.
            schema_for_protocol("primary", maximum=maximum)
            effective_prompt = task

        record.update(
            {
                "task_sha256": prompt_sha256(task),
                "effective_prompt_sha256": prompt_sha256(effective_prompt),
                "protocol_prompt_sha256": prompt_sha256(suffix) if suffix is not None else None,
                "output_schema_sha256": schema_sha256(schema) if schema is not None else None,
            }
        )

        stage = "thread_start"
        if require_thread_surface_audit:
            _require_active_managed_project_trust(managed_project_trust)
        thread_params: dict[str, Any] = {
            "model": model,
            "modelProvider": "openai",
            "cwd": str(workspace_path),
            "approvalPolicy": "never",
            "ephemeral": True,
        }
        if permissions_profile is None:
            thread_params["sandbox"] = "workspace-write"
        else:
            thread_params["permissions"] = permissions_profile
            thread_params["runtimeWorkspaceRoots"] = [str(workspace_path)]
        thread_result = await client.request("thread/start", thread_params, timeout=timeout)
        thread = thread_result.get("thread")
        if not isinstance(thread, Mapping) or not isinstance(thread.get("id"), str):
            raise _TrajectoryFailure(
                "invalid_thread_response", stage, "thread/start did not return a thread id"
            )
        if thread.get("ephemeral") is not True:
            raise _TrajectoryFailure(
                "thread_not_ephemeral", stage, "thread/start did not create an ephemeral thread"
            )
        thread_id = thread["id"]
        record["thread_id_sha256"] = hashlib.sha256(thread_id.encode()).hexdigest()
        raw_instruction_sources = thread_result.get("instructionSources")
        if require_empty_instruction_sources and not isinstance(raw_instruction_sources, list):
            raise _TrajectoryFailure(
                "invalid_instruction_sources",
                stage,
                "thread/start did not return an explicit instruction source list",
            )
        if require_empty_instruction_sources and raw_instruction_sources:
            raise _TrajectoryFailure(
                "instruction_sources_not_empty",
                stage,
                "the controlled experiment requires an empty instruction source set",
            )
        record["instruction_sources"] = _instruction_source_artifacts(
            raw_instruction_sources,
            workspace=workspace_path,
            allowlist=allowlist,
        )

        if require_thread_surface_audit:
            stage = "loaded_thread_surface"
            active_project_trust = _require_active_managed_project_trust(managed_project_trust)
            _require_observable_stream_integrity(client, stage=stage)
            assert thread_surface_runner is not None
            try:
                raw_thread_surface = await thread_surface_runner(
                    client,
                    workspace=workspace_path,
                    thread_id=thread_id,
                    expected_system_skills_root=expected_system_skills_root,
                    managed_project_trust=active_project_trust,
                    allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
                    timeout=min(timeout, 30.0),
                )
                _require_active_managed_project_trust(active_project_trust)
                thread_surface = _thread_surface_record(raw_thread_surface)
            except asyncio.CancelledError:
                raise
            except ThreadSurfaceAuditError:
                raise
            except BaseException:
                raise ThreadSurfaceAuditError() from None
            record["thread_surface_verified"] = True
            record["thread_surface_policy_sha256"] = LOADED_THREAD_SURFACE_POLICY_SHA256
            record["thread_surface"] = thread_surface

        stage = "turn_start"
        turn_params: dict[str, Any] = {
            "threadId": thread_id,
            "effort": effort,
            "cwd": str(workspace_path),
            "approvalPolicy": "never",
            "input": [{"type": "text", "text": effective_prompt}],
            # Standalone App Server does not implicitly select the Codex
            # UI/CLI's built-in coding mode. Bind it for every arm so this is an
            # ordinary Codex turn rather than a bare model turn. ``None`` asks
            # the pinned Codex build for its built-in Default instructions; the
            # harness supplies and stores no custom developer prompt.
            "collaborationMode": {
                "mode": CODEX_COLLABORATION_MODE,
                "settings": {
                    "model": model,
                    "reasoning_effort": effort,
                    "developer_instructions": None,
                },
            },
        }
        if permissions_profile is None:
            turn_params["sandboxPolicy"] = {
                "type": "workspaceWrite",
                "writableRoots": [str(workspace_path)],
                "networkAccess": legacy_network_access,
            }
        else:
            turn_params["permissions"] = permissions_profile
            turn_params["runtimeWorkspaceRoots"] = [str(workspace_path)]
        if schema is not None:
            turn_params["outputSchema"] = schema

        turn_result = await client.request("turn/start", turn_params, timeout=timeout)
        initial_turn = turn_result.get("turn")
        if not isinstance(initial_turn, Mapping) or not isinstance(initial_turn.get("id"), str):
            raise _TrajectoryFailure(
                "invalid_turn_response", stage, "turn/start did not return a turn id"
            )
        turn_id = initial_turn["id"]
        record["turn_id_sha256"] = hashlib.sha256(turn_id.encode()).hexdigest()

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
            raise _TrajectoryFailure(
                "invalid_turn_completion", stage, "turn/completed did not contain a turn"
            )
        raw_turn_status = turn.get("status")
        record["turn_status"] = (
            raw_turn_status if raw_turn_status in _SAFE_TURN_STATUSES else "unknown"
        )
        duration_ms = turn.get("durationMs")
        if (
            isinstance(duration_ms, (int, float))
            and not isinstance(duration_ms, bool)
            and math.isfinite(duration_ms)
            and duration_ms >= 0
        ):
            record["duration_ms"] = duration_ms
        if turn.get("status") != "completed":
            raw_turn_error = turn.get("error")
            if raw_turn_error is not None:
                app_server_code = classify_app_server_error_payload(raw_turn_error)
                raise _TrajectoryFailure(
                    _app_server_trajectory_code(app_server_code),
                    stage,
                    "the coding turn failed with a classified App Server error",
                    connection_state="terminal_observed",
                )
            raise _TrajectoryFailure(
                "turn_not_completed", stage, "the coding turn did not complete successfully"
            )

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
        final = _parse_final(
            final_item,
            protocol=protocol,
            maximum=maximum,
        )
        record["final"] = final
        if protocol == "vanilla":
            record["summary"] = final["text"]
            record["number"] = None
        else:
            record["summary"] = final["summary"]
            record["number"] = final["number"]
        record["ok"] = True
        if stream_integrity := _observable_stream_report(client):
            record["observable_stream_integrity"] = stream_integrity
        if transport := _transport_telemetry(client):
            record["transport_telemetry"] = transport
        record["wall_s"] = round(time.monotonic() - started, 3)
        return record
    except ThreadSurfaceAuditError:
        raise
    except _TrajectoryFailure as exc:
        record["error"] = {
            "code": exc.code,
            "stage": exc.stage,
            "message": exc.safe_message,
        }
        if exc.connection_state is not None:
            record["error"]["connection_state"] = exc.connection_state
    except AppServerError as exc:
        # The exception message can originate in an upstream RPC or stderr and is
        # never persisted. Only the closed, stable category crosses this boundary.
        record["error"] = {
            "code": _app_server_trajectory_code(exc.code),
            "stage": stage,
            "connection_state": (
                "rpc_response_observed"
                if exc.code in {"auth_unauthorized", "rate_limit", "rpc_rejected"}
                else "connection_uncertain"
            ),
        }
    except Exception as exc:
        # Do not serialize exception text: an app-server exception can contain a
        # command, command output, tool arguments, or an absolute user path.
        record["error"] = {
            "code": "candidate_exception",
            "stage": stage,
            "exception_type": (
                type(exc).__name__ if type(exc).__name__ in _SAFE_EXCEPTION_TYPES else "Exception"
            ),
        }
    if stream_integrity := _observable_stream_report(client):
        record["observable_stream_integrity"] = stream_integrity
    if transport := _transport_telemetry(client):
        record["transport_telemetry"] = transport
    record["wall_s"] = round(time.monotonic() - started, 3)
    return record
