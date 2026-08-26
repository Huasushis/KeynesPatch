import asyncio
import hashlib
import json
import subprocess
from pathlib import Path

from runner.checkpoint_analysis import consolidate_checkpoint
from runner.checkpoint_smoke import (
    _bounded_call,
    _delete_materialized_threads_on_exit,
    _running_rows,
    _selection,
)
from runner.checkpoint_threads import (
    CheckpointThread,
    CheckpointThreadError,
    fork_checkpoint_thread,
    start_root_thread,
)
from runner.checkpoint_trajectory import run_checkpoint_turn
from runner.checkpoint_worktrees import seed_candidate_from_patch
from runner.selectors import stable_reference_telemetry
from runner.worktrees import create_detached_worktrees, export_candidate_patch, freeze_base


def _git(path: Path, *args: str) -> str:
    completed = subprocess.run(
        ("git", *args),
        cwd=path,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def test_bounded_call_forwards_arguments_and_caps_concurrency() -> None:
    async def exercise() -> tuple[list[int], int]:
        active = 0
        maximum_active = 0

        async def operation(value: int, *, offset: int) -> int:
            nonlocal active, maximum_active
            active += 1
            maximum_active = max(maximum_active, active)
            await asyncio.sleep(0)
            active -= 1
            return value + offset

        semaphore = asyncio.Semaphore(2)
        values = await asyncio.gather(
            *(_bounded_call(semaphore, operation, value, offset=10) for value in range(4))
        )
        return values, maximum_active

    values, maximum_active = asyncio.run(exercise())
    assert values == [10, 11, 12, 13]
    assert maximum_active == 2


class ThreadClient:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.requests: list[tuple[str, dict]] = []

    async def request(self, method, params, *, timeout):
        self.requests.append((method, params))
        if method == "thread/start":
            return {
                "thread": {
                    "id": "root-thread",
                    "cwd": str(self.root),
                    "ephemeral": False,
                },
                "instructionSources": [],
            }
        if method == "thread/fork":
            turns = []
            if params.get("lastTurnId") is not None:
                turns = [{"id": params["lastTurnId"], "status": "completed"}]
            return {
                "thread": {
                    "id": f"child-{len(self.requests)}",
                    "cwd": params["cwd"],
                    "ephemeral": False,
                    "forkedFromId": params["threadId"],
                    "turns": turns,
                }
            }
        raise AssertionError(method)


def test_thread_fork_binds_empty_root_and_selected_parent_turn(tmp_path: Path) -> None:
    client = ThreadClient(tmp_path)
    root = asyncio.run(start_root_thread(client, workspace=tmp_path, model="gpt-test", timeout=1))
    child, empty_lineage = asyncio.run(
        fork_checkpoint_thread(
            client,
            parent=root,
            workspace=tmp_path,
            model="gpt-test",
            timeout=1,
        )
    )
    assert empty_lineage["copied_turn_count"] == 0
    assert empty_lineage["forked_through_parent_turn"] is False

    completed = CheckpointThread(child.thread_id, "winner-turn")
    grandchild, lineage = asyncio.run(
        fork_checkpoint_thread(
            client,
            parent=completed,
            workspace=tmp_path,
            model="gpt-test",
            timeout=1,
        )
    )
    assert grandchild.thread_id != child.thread_id
    assert lineage["copied_turn_count"] == 1
    assert lineage["forked_through_parent_turn"] is True
    assert lineage["parent_last_turn_sha256"] == hashlib.sha256(b"winner-turn").hexdigest()


def test_root_thread_registers_dynamic_tools_without_changing_default(tmp_path: Path) -> None:
    client = ThreadClient(tmp_path)
    tool = {
        "type": "function",
        "name": "step",
        "description": "one step",
        "inputSchema": {"type": "object"},
    }

    asyncio.run(
        start_root_thread(
            client,
            workspace=tmp_path,
            model="gpt-test",
            timeout=1,
            dynamic_tools=[tool],
        )
    )

    assert client.requests[0][1]["dynamicTools"] == [tool]
    assert client.requests[0][1]["dynamicTools"] is not tool


def test_thread_fork_rejects_wrong_parent(tmp_path: Path) -> None:
    class WrongParentClient(ThreadClient):
        async def request(self, method, params, *, timeout):
            response = await super().request(method, params, timeout=timeout)
            if method == "thread/fork":
                response["thread"]["forkedFromId"] = "wrong"
            return response

    client = WrongParentClient(tmp_path)
    parent = CheckpointThread("parent", None)
    try:
        asyncio.run(
            fork_checkpoint_thread(
                client,
                parent=parent,
                workspace=tmp_path,
                model="gpt-test",
                timeout=1,
            )
        )
    except CheckpointThreadError:
        pass
    else:
        raise AssertionError("wrong fork parent was accepted")


def _usage(thread_id: str, turn_id: str) -> dict:
    counter = {
        "cachedInputTokens": 1,
        "inputTokens": 10,
        "outputTokens": 3,
        "reasoningOutputTokens": 2,
        "totalTokens": 16,
    }
    return {
        "threadId": thread_id,
        "turnId": turn_id,
        "tokenUsage": {"total": counter, "last": counter},
    }


class TurnClient:
    def __init__(self) -> None:
        self.thread_id = "thread-1"
        self.turn_id = "turn-1"
        self.final = {
            "type": "agentMessage",
            "phase": "final_answer",
            "text": json.dumps({"summary": "private model text", "number": 7}),
        }
        self.requests: list[tuple[str, dict]] = []

    async def request(self, method, params, *, timeout):
        self.requests.append((method, params))
        assert method == "turn/start"
        return {"turn": {"id": self.turn_id, "status": "inProgress"}}

    async def wait_notification(self, method, predicate, *, timeout):
        if method == "turn/completed":
            value = {
                "threadId": self.thread_id,
                "turn": {
                    "id": self.turn_id,
                    "status": "completed",
                    "durationMs": 4,
                    "items": [self.final],
                    "itemsView": "full",
                },
            }
        elif method == "thread/tokenUsage/updated":
            value = _usage(self.thread_id, self.turn_id)
        else:
            raise AssertionError(method)
        assert predicate(value)
        return value

    def find_notifications(self, method, predicate):
        if method == "item/completed":
            value = {
                "threadId": self.thread_id,
                "turnId": self.turn_id,
                "item": self.final,
            }
            return [value] if predicate(value) else []
        if method == "thread/tokenUsage/updated":
            value = _usage(self.thread_id, self.turn_id)
            return [value] if predicate(value) else []
        raise AssertionError(method)

    def protocol_telemetry(self):
        return {"client_requests": {"turn/start": 1}}

    def observable_stream_integrity(self):
        return {
            "ok": True,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": False,
            "notification_dropped_count": 0,
        }


def test_checkpoint_turn_keeps_probe_last_and_drops_model_text(tmp_path: Path) -> None:
    client = TurnClient()
    turn_id, record = asyncio.run(
        run_checkpoint_turn(
            client,
            thread_id=client.thread_id,
            workspace=tmp_path,
            prompt="Do one checkpoint.",
            model="gpt-test",
            effort="max",
            timeout=1,
            usage_timeout=1,
        )
    )
    assert turn_id == client.turn_id
    assert record["ok"] is True
    assert record["number"] == 7
    assert record["summary_char_count"] == len("private model text")
    assert "summary" not in record
    assert "private model text" not in json.dumps(record)
    turn_params = client.requests[0][1]
    assert turn_params["input"] == [{"type": "text", "text": "Do one checkpoint."}]
    assert list(turn_params["outputSchema"]["properties"]) == ["summary", "number"]


def test_checkpoint_summary_only_control_has_no_number_field(tmp_path: Path) -> None:
    client = TurnClient()
    client.final["text"] = json.dumps({"summary": "private model text"})
    _, record = asyncio.run(
        run_checkpoint_turn(
            client,
            thread_id=client.thread_id,
            workspace=tmp_path,
            prompt="Do one checkpoint.",
            model="gpt-test",
            effort="max",
            protocol="summary-only",
            timeout=1,
            usage_timeout=1,
        )
    )
    assert record["ok"] is True
    assert record["protocol"] == "summary-only"
    assert record["number"] is None
    assert "private model text" not in json.dumps(record)
    assert list(client.requests[0][1]["outputSchema"]["properties"]) == ["summary"]


def test_winner_patch_seeds_an_identical_fresh_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "value.txt").write_text("before\n")
    _git(repo, "add", "value.txt")
    _git(repo, "commit", "-qm", "base")
    base = freeze_base(repo)
    candidates = create_detached_worktrees(base, tmp_path / "worktrees", ("winner", "child"))
    (candidates[0].path / "value.txt").write_text("after\n")
    winner = export_candidate_patch(base, candidates[0], tmp_path / "winner-artifact")

    propagated = seed_candidate_from_patch(
        base,
        candidates[1],
        patch_path=winner.patch_path,
        expected_sha256=winner.patch_sha256,
        verification_dir=tmp_path / "verification",
    )
    assert propagated.patch_sha256 == winner.patch_sha256
    assert (candidates[1].path / "value.txt").read_text() == "after\n"


def test_running_means_and_selector_are_recorded() -> None:
    records = [
        {
            "candidate_id": "a",
            "trajectory": {
                "ok": True,
                "number": 9,
                "token_usage": {"total": {"totalTokens": 20}},
                "turn_total_tokens": 20,
            },
        },
        {
            "candidate_id": "b",
            "trajectory": {
                "ok": True,
                "number": 3,
                "token_usage": {"total": {"totalTokens": 40}},
                "turn_total_tokens": 40,
            },
        },
    ]
    rows = _running_rows(records)
    assert rows[-1]["number_running_mean"] == 6
    assert rows[-1]["token_running_mean"] == 30
    selection, winner = _selection(
        records,
        round_index=1,
        maximum=1000,
        tie_seed=7,
        selector="minimum",
        protocol="primary",
    )
    assert winner == "b"
    assert selection["prefixes"][-1]["selectors_equivalent"] is True


def test_checkpoint_analysis_subtracts_the_winner_thread_baseline() -> None:
    def candidate(candidate_id: str, number: int, total: int, copied: int) -> dict:
        counter = {
            "cachedInputTokens": total // 2,
            "inputTokens": total - 10,
            "outputTokens": 10,
            "reasoningOutputTokens": 4,
            "totalTokens": total,
        }
        return {
            "candidate_id": candidate_id,
            "trajectory": {
                "ok": True,
                "number": number,
                "token_usage": {
                    "total": counter,
                    "last": {**counter, "totalTokens": 5},
                },
                "duration_ms": 4,
                "item_type_counts": {"commandExecution": 1},
                "summary_char_count": 7,
            },
            "lineage": {"copied_turn_count": copied},
            "grade": {"status": "pass"},
            "artifact": {"bytes": 3},
        }

    selector = {
        "prefixes": [
            {
                "selectors": {
                    "minimum": {"winner": {"candidate_id": "a", "number": 1}},
                    "beauty": {"winner": {"candidate_id": "a", "number": 1}},
                },
                "selectors_equivalent": True,
            }
        ]
    }
    document = {
        "schema_version": 1,
        "experiment": "keynespatch-v4-checkpoint-smoke",
        "status": "completed",
        "maximum": 1000,
        "rounds": [
            {
                "round": 1,
                "prompt_kind": "initial",
                "winner_candidate_id": "a",
                "selection": selector,
                "candidates": [candidate("a", 1, 100, 0)],
            },
            {
                "round": 2,
                "prompt_kind": "continuation",
                "winner_candidate_id": "a",
                "selection": selector,
                "candidates": [candidate("a", 1, 140, 1)],
            },
        ],
        "continuity": {"thread_history_verified": True, "winner_patch_verified": True},
    }
    analysis = consolidate_checkpoint(document, source_sha256="0" * 64)
    assert analysis["rounds"][0]["turn_total_tokens"] == [100]
    assert analysis["rounds"][1]["turn_total_tokens"] == [40]
    assert analysis["rounds"][1]["turn_reasoning_output_tokens"] == [0]
    assert analysis["rounds"][1]["candidates"][0]["turn_input_tokens"] == 40
    assert analysis["overall"]["turn_token_mean"] == 70

    document["history_mode"] = "patch-only"
    document["rounds"][1]["candidates"] = [candidate("a", 1, 40, 0)]
    reset_analysis = consolidate_checkpoint(document, source_sha256="1" * 64)
    assert reset_analysis["history_mode"] == "patch-only"
    assert reset_analysis["rounds"][1]["turn_total_tokens"] == [40]
    assert reset_analysis["rounds"][1]["turn_reasoning_output_tokens"] == [4]
    assert reset_analysis["rounds"][1]["all_children_copied_expected_turns"] is True

    document["protocol"] = "summary-only"
    document["rounds"][0]["candidates"][0]["trajectory"]["number"] = None
    document["rounds"][1]["candidates"][0]["trajectory"]["number"] = None
    reference = stable_reference_telemetry(["a"], trial_id="round", tie_seed=1)
    document["rounds"][0]["selection"] = reference
    document["rounds"][1]["selection"] = reference
    summary_analysis = consolidate_checkpoint(document, source_sha256="2" * 64)
    assert summary_analysis["overall"]["number_mean"] is None
    assert summary_analysis["rounds"][0]["reference_winner"] == {"candidate_id": "a"}


def test_summary_only_reference_selection_is_stable_and_value_free() -> None:
    first = stable_reference_telemetry(["a", "b", "c", "d"], trial_id="control", tie_seed=9)
    second = stable_reference_telemetry(["a", "b", "c", "d"], trial_id="control", tie_seed=9)
    assert first == second
    assert first["winner"]["candidate_id"] in {"a", "b", "c", "d"}
    assert "number" not in first["winner"]


def test_materialized_thread_cleanup_deletes_only_registered_state(tmp_path: Path) -> None:
    class CleanupClient:
        def __init__(self) -> None:
            self.deleted: list[str] = []

        async def request(self, method, params, *, timeout):
            assert method == "thread/delete"
            self.deleted.append(params["threadId"])
            return {}

        async def wait_notification(self, method, predicate, *, timeout):
            assert method == "thread/deleted"
            value = {"threadId": self.deleted[-1]}
            assert predicate(value)
            return value

    profile = tmp_path / "profile"
    snapshots = profile / "shell_snapshots"
    snapshots.mkdir(parents=True)
    first = "00000000-0000-0000-0000-000000000001"
    second = "00000000-0000-0000-0000-000000000002"
    (snapshots / f"{first}.1.sh").write_text("private")
    (snapshots / f"{second}.2.sh").write_text("private")
    unrelated = snapshots / "00000000-0000-0000-0000-000000000003.3.sh"
    unrelated.write_text("keep")
    client = CleanupClient()

    async def exercise():
        async with _delete_materialized_threads_on_exit(
            client,  # type: ignore[arg-type]
            profile_root=profile,
            timeout=1,
        ) as state:
            state.register(CheckpointThread(first, None))
            state.register(CheckpointThread(second, None))
        return state

    state = asyncio.run(exercise())
    assert state.verified is True
    assert state.deleted_count == 2
    assert state.shell_snapshot_deleted_count == 2
    assert client.deleted == [second, first]
    assert unrelated.read_text() == "keep"
