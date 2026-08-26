import asyncio
from pathlib import Path
from typing import Any

import pytest

from runner.v5_broker import (
    ActionExecution,
    StepBroker,
    V5BrokerError,
    execute_step_action,
    select_step_winner,
)
from runner.v5_protocol import STEP_TOOL_NAME, StepProposal


def params(thread_id: str, number: int = 1, action=None):
    return {
        "arguments": {
            "sequence": [
                {"action": action or {"kind": "finish"}},
                {"summary": "Current task state."},
                {"number": number},
            ]
        },
        "callId": f"call-{thread_id}",
        "threadId": thread_id,
        "tool": STEP_TOOL_NAME,
        "turnId": f"turn-{thread_id}",
    }


def proposal(candidate_id: str, number: int | None, action=None) -> StepProposal:
    return StepProposal(
        candidate_id=candidate_id,
        thread_id=f"thread-{candidate_id}",
        turn_id=f"turn-{candidate_id}",
        call_id=f"call-{candidate_id}",
        action=action or {"kind": "finish"},
        state_summary="Current task state.",
        number=number,
    )


def test_broker_waits_for_every_candidate_then_releases_only_one_winner():
    async def exercise() -> None:
        broker = StepBroker(
            candidates_by_thread={"thread-a": "a", "thread-b": "b"},
            protocol="primary",
        )
        first = asyncio.create_task(broker.handle(params("thread-a", 10)))
        await asyncio.sleep(0)
        assert not first.done()
        second = asyncio.create_task(broker.handle(params("thread-b", 20)))

        proposals = await broker.wait_ready(timeout=1)
        assert [item.candidate_id for item in proposals] == ["a", "b"]
        assert not first.done() and not second.done()
        execution = ActionExecution(
            success=True,
            response_text='{"exit_code":0}',
            public={"status": "executed"},
        )
        broker.release(winner_id="b", execution=execution)

        assert await second == {
            "contentItems": [
                {
                    "type": "inputText",
                    "text": (
                        '{"exit_code":0}\n\nThis selected step is complete. Do not call '
                        "any tool again in this turn; briefly summarize this step and stop."
                    ),
                }
            ],
            "success": True,
        }
        assert await first == {
            "contentItems": [
                {
                    "type": "inputText",
                    "text": "This proposed action was not executed. Stop this turn.",
                }
            ],
            "success": False,
        }

    asyncio.run(exercise())


def test_broker_marks_invalid_candidate_without_hanging_barrier():
    async def exercise() -> None:
        broker = StepBroker(
            candidates_by_thread={"thread-a": "a", "thread-b": "b"},
            protocol="primary",
        )
        invalid = params("thread-a")
        invalid["arguments"] = {"number": 1}
        with pytest.raises(ValueError):
            await broker.handle(invalid)
        valid = asyncio.create_task(broker.handle(params("thread-b", 2)))

        ready = await broker.wait_ready(timeout=1)
        assert [item.candidate_id for item in ready] == ["b"]
        assert broker.failures() == {"a": "invalid_dynamic_call_argument_missing_sequence"}
        broker.release(
            winner_id="b",
            execution=ActionExecution(True, "ok", {"status": "finished"}),
        )
        await valid

    asyncio.run(exercise())


def test_broker_timeout_and_double_release_are_fail_closed():
    async def exercise() -> None:
        broker = StepBroker(candidates_by_thread={"thread-a": "a"}, protocol="primary")
        with pytest.raises(V5BrokerError):
            await broker.wait_ready(timeout=0.01)
        task = asyncio.create_task(broker.handle(params("thread-a")))
        await broker.wait_ready(timeout=1)
        execution = ActionExecution(True, "ok", {"status": "finished"})
        broker.release(winner_id="a", execution=execution)
        with pytest.raises(V5BrokerError):
            broker.release(winner_id="a", execution=execution)
        await task

    asyncio.run(exercise())


def test_subset_barrier_supports_bounded_candidate_waves():
    async def exercise() -> None:
        broker = StepBroker(
            candidates_by_thread={
                "thread-a": "a",
                "thread-b": "b",
                "thread-c": "c",
                "thread-d": "d",
            },
            protocol="primary",
        )
        first = [
            asyncio.create_task(broker.handle(params("thread-a"))),
            asyncio.create_task(broker.handle(params("thread-b"))),
        ]
        await broker.wait_candidates_ready(["a", "b"], timeout=1)
        assert not any(task.done() for task in first)
        second = [
            asyncio.create_task(broker.handle(params("thread-c"))),
            asyncio.create_task(broker.handle(params("thread-d"))),
        ]
        await broker.wait_ready(timeout=1)
        broker.release(
            winner_id="a",
            execution=ActionExecution(True, "ok", {"status": "finished"}),
        )
        await asyncio.gather(*first, *second)

    asyncio.run(exercise())


def test_minimum_and_beauty_are_exact_and_policy_specific():
    proposals = [
        proposal("a", 0),
        proposal("b", 2),
        proposal("c", 4),
        proposal("d", 10),
    ]
    kwargs = {
        "candidate_ids": ["a", "b", "c", "d"],
        "proposals": proposals,
        "maximum": 100,
        "trial_id": "separate-arm-step",
        "tie_seed": 7,
    }

    minimum, minimum_record = select_step_winner(policy="minimum", **kwargs)
    beauty, beauty_record = select_step_winner(policy="beauty", **kwargs)

    assert minimum == "a"
    assert beauty == "b"
    assert minimum_record["policy"] == "minimum"
    assert beauty_record["policy"] == "beauty"
    assert beauty_record["exact_target_numerator"] == 32
    assert beauty_record["exact_target_denominator"] == 12


def test_mirrored_beauty_selector_uses_the_exact_upper_target():
    proposals = [
        proposal("a", 0),
        proposal("b", 500),
        proposal("c", 750),
        proposal("d", 1000),
    ]
    kwargs = {
        "candidate_ids": ["a", "b", "c", "d"],
        "proposals": proposals,
        "maximum": 1000,
        "trial_id": "mirrored-step",
        "tie_seed": 7,
        "beauty_rule": "mirrored-two-thirds-mean",
    }

    beauty, beauty_record = select_step_winner(policy="beauty", **kwargs)
    minimum, minimum_record = select_step_winner(policy="minimum", **kwargs)

    assert beauty == "c"
    assert minimum == "a"
    assert beauty_record["exact_target_numerator"] == 8500
    assert beauty_record["exact_target_denominator"] == 12
    assert beauty_record["winner"]["number"] == 750
    assert minimum_record["winner"]["number"] == 0
    assert beauty_record["beauty_reference_rule"] == "mirrored-two-thirds-mean"
    assert minimum_record["beauty_reference_rule"] == "mirrored-two-thirds-mean"


def test_selector_rejects_unknown_beauty_rule():
    with pytest.raises(ValueError, match="beauty reference rule"):
        select_step_winner(
            candidate_ids=["a"],
            proposals=[proposal("a", 1)],
            policy="beauty",
            maximum=1000,
            trial_id="bad-rule",
            tie_seed=7,
            beauty_rule="unknown",
        )


def test_equal_values_use_seeded_priority_not_candidate_position():
    winners = set()
    for trial in range(32):
        winner, record = select_step_winner(
            candidate_ids=["a", "b", "c", "d"],
            proposals=[proposal(candidate, 5) for candidate in "abcd"],
            policy="minimum",
            maximum=100,
            trial_id=f"tie-{trial}",
            tie_seed=3,
        )
        winners.add(winner)
        assert record["ties"] == record["stable_candidate_priority"]
    assert len(winners) > 1


def test_action_only_random_ignores_number_and_excludes_failures():
    winner, record = select_step_winner(
        candidate_ids=["a", "b", "c", "d"],
        proposals=[proposal("b", None), proposal("d", None)],
        policy="random",
        maximum=1000,
        trial_id="action-only",
        tie_seed=9,
    )

    assert winner in {"b", "d"}
    assert record["complete_count"] == 2
    assert record["failed_candidate_ids"] == ["a", "c"]
    assert "number" not in repr(record)


class FakeClient:
    def __init__(self, results):
        self.results = iter(results)
        self.requests: list[tuple[str, dict[str, Any], float | None]] = []

    async def request(self, method, request_params, *, timeout=None):
        self.requests.append((method, request_params, timeout))
        return next(self.results)


def test_command_action_executes_one_argv_request_and_redacts_public_output(tmp_path: Path):
    async def exercise() -> None:
        client = FakeClient([{"exitCode": 1, "stdout": "private output", "stderr": "secret error"}])
        result = await execute_step_action(
            client,  # type: ignore[arg-type]
            proposal=proposal("a", 1, {"kind": "command", "argv": ["pytest", "-q"]}),
            workspace=tmp_path,
            timeout=10,
        )

        assert result.success is True
        assert result.public["exit_code"] == 1
        assert "private output" in result.response_text
        assert "private output" not in repr(result.public)
        assert "secret error" not in repr(result.public)
        method, request, _timeout = client.requests[0]
        assert method == "command/exec"
        assert request["command"] == ["pytest", "-q"]
        assert request["cwd"] == str(tmp_path.resolve())

    asyncio.run(exercise())


def test_patch_action_checks_then_applies_and_removes_temporary_file(tmp_path: Path):
    async def exercise() -> None:
        client = FakeClient(
            [
                {"exitCode": 0, "stdout": "", "stderr": ""},
                {"exitCode": 0, "stdout": "", "stderr": ""},
            ]
        )
        result = await execute_step_action(
            client,  # type: ignore[arg-type]
            proposal=proposal("a", 1, {"kind": "patch", "patch": "diff --git a/x b/x\n"}),
            workspace=tmp_path,
            timeout=10,
        )

        assert result.success is True
        assert [request[1]["command"][:3] for request in client.requests] == [
            ["git", "apply", "--check"],
            ["git", "apply", client.requests[1][1]["command"][2]],
        ]
        assert not list(tmp_path.glob(".keynespatch-*.patch"))

    asyncio.run(exercise())


def test_finish_action_never_calls_app_server(tmp_path: Path):
    async def exercise() -> None:
        client = FakeClient([])
        result = await execute_step_action(
            client,  # type: ignore[arg-type]
            proposal=proposal("a", 1),
            workspace=tmp_path,
            timeout=10,
        )
        assert result.public["status"] == "finished"
        assert client.requests == []

    asyncio.run(exercise())


def test_write_file_and_replace_are_atomic_workspace_actions(tmp_path: Path):
    async def exercise() -> None:
        target = tmp_path / "module.py"
        target.write_text("value = 1\n", encoding="utf-8")
        client = FakeClient([])
        replaced = await execute_step_action(
            client,  # type: ignore[arg-type]
            proposal=proposal(
                "a",
                1,
                {
                    "kind": "replace",
                    "path": "module.py",
                    "old": "value = 1",
                    "new": "value = 2",
                },
            ),
            workspace=tmp_path,
            timeout=10,
        )
        written = await execute_step_action(
            client,  # type: ignore[arg-type]
            proposal=proposal(
                "b",
                2,
                {
                    "kind": "write_file",
                    "path": "new.py",
                    "content": "created = True\n",
                },
            ),
            workspace=tmp_path,
            timeout=10,
        )

        assert replaced.success is True
        assert replaced.public["match_count"] == 1
        assert target.read_text() == "value = 2\n"
        assert written.success is True
        assert (tmp_path / "new.py").read_text() == "created = True\n"
        assert not list(tmp_path.glob(".keynespatch-write-*.tmp"))
        assert client.requests == []

    asyncio.run(exercise())


@pytest.mark.parametrize("path", ["../escape", "/absolute", ".git/config", ".env"])
def test_file_actions_reject_escape_and_denied_paths(tmp_path: Path, path: str):
    async def exercise() -> None:
        with pytest.raises(V5BrokerError):
            await execute_step_action(
                FakeClient([]),  # type: ignore[arg-type]
                proposal=proposal(
                    "a",
                    1,
                    {"kind": "write_file", "path": path, "content": "private"},
                ),
                workspace=tmp_path,
                timeout=10,
            )

    asyncio.run(exercise())


def test_file_actions_reject_symlink_targets(tmp_path: Path):
    async def exercise() -> None:
        outside = tmp_path.parent / f"{tmp_path.name}-outside"
        outside.write_text("outside", encoding="utf-8")
        (tmp_path / "linked").symlink_to(outside)
        try:
            with pytest.raises(V5BrokerError):
                await execute_step_action(
                    FakeClient([]),  # type: ignore[arg-type]
                    proposal=proposal(
                        "a",
                        1,
                        {"kind": "write_file", "path": "linked", "content": "changed"},
                    ),
                    workspace=tmp_path,
                    timeout=10,
                )
            assert outside.read_text() == "outside"
        finally:
            outside.unlink()

    asyncio.run(exercise())
