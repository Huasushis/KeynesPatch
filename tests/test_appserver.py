import asyncio
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

import runner.appserver as appserver_module
from runner.appserver import (
    APP_SERVER_ERROR_CODES,
    AppServerClient,
    AppServerError,
    classify_app_server_error_payload,
)


class _EmptyReader:
    async def readline(self) -> bytes:
        return b""


class _LinesReader:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = iter(lines)

    async def readline(self) -> bytes:
        return next(self._lines, b"")


class _CompletedProcess:
    def __init__(self) -> None:
        self.returncode = 0
        self.stdin = None
        self.stdout = _EmptyReader()
        self.stderr = _EmptyReader()

    async def wait(self) -> int:
        return self.returncode


class _BlockingStdin:
    def write(self, _value: bytes) -> None:
        return None

    async def drain(self) -> None:
        await asyncio.Event().wait()


class _WriteBlockedProcess:
    def __init__(self) -> None:
        self.returncode = None
        self.stdin = _BlockingStdin()


class _BlockingReader:
    async def readline(self) -> bytes:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")


class _RunningFakeProcess:
    def __init__(self) -> None:
        self.returncode = None
        self.stdin = object()
        self.stdout = _BlockingReader()
        self.stderr = _BlockingReader()
        self.exited = asyncio.Event()

    async def wait(self) -> int:
        await self.exited.wait()
        assert self.returncode is not None
        return self.returncode


def test_appserver_client_passes_explicit_argv_and_env(monkeypatch: pytest.MonkeyPatch):
    captured: dict[str, Any] = {}

    async def fake_subprocess(*argv: str, **kwargs: Any) -> _CompletedProcess:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return _CompletedProcess()

    async def exercise() -> None:
        source_env = {"PATH": "/test/bin", "CODEX_HOME": "/isolated/codex"}
        read_fd, write_fd = os.pipe()
        try:
            captured["expected_fd"] = read_fd
            client = AppServerClient(
                argv=("/opt/codex", "app-server", "--stdio", "--strict-config"),
                env=source_env,
                cwd="/worktree",
                pass_fds=(read_fd,),
            )
            source_env["CODEX_HOME"] = "/mutated-after-construction"

            async def fake_request(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
                return {"serverInfo": {"name": "fake"}}

            async def fake_notify(*_args: Any, **_kwargs: Any) -> None:
                return None

            async def fake_reap(_process: object) -> None:
                return None

            monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_subprocess)
            monkeypatch.setattr(client, "request", fake_request)
            monkeypatch.setattr(client, "notify", fake_notify)
            monkeypatch.setattr(client, "_terminate_and_reap", fake_reap)
            await client.start()
            await client.close()
        finally:
            os.close(read_fd)
            os.close(write_fd)

    asyncio.run(exercise())

    assert captured["argv"] == (
        "/opt/codex",
        "app-server",
        "--stdio",
        "--strict-config",
    )
    assert captured["kwargs"]["cwd"] == "/worktree"
    assert captured["kwargs"]["env"] == {
        "PATH": "/test/bin",
        "CODEX_HOME": "/isolated/codex",
    }
    assert captured["kwargs"]["pass_fds"] == (captured["expected_fd"],)
    assert captured["kwargs"]["start_new_session"] is True
    assert captured["kwargs"]["umask"] == 0o077


def test_appserver_child_creates_private_profile_files_without_mutating_parent_umask(
    tmp_path: Path,
) -> None:
    profile = tmp_path / "dedicated-codex-home"
    profile.mkdir()
    child_file = profile / "child-state"
    parent_file = tmp_path / "parent-state"
    child_program = """
import json
import os
import sys

path = os.path.join(os.environ["CODEX_HOME"], "child-state")
descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
os.close(descriptor)
for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") == "initialize":
        print(json.dumps({"id": message["id"], "result": {}}), flush=True)
"""

    async def exercise() -> None:
        client = AppServerClient(
            argv=(sys.executable, "-c", child_program),
            env={"CODEX_HOME": str(profile)},
            cwd=tmp_path,
        )
        await client.start()
        await client.close()

    previous_umask = os.umask(0o002)
    try:
        asyncio.run(exercise())
        observed_parent_umask = os.umask(0o002)
        descriptor = os.open(parent_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
        os.close(descriptor)
    finally:
        os.umask(previous_umask)

    assert observed_parent_umask == 0o002
    assert stat.S_IMODE(child_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(parent_file.stat().st_mode) == 0o664


def test_appserver_client_preserves_legacy_codex_shorthand():
    client = AppServerClient("/opt/codex")

    assert client.argv == ("/opt/codex", "app-server", "--stdio")
    assert client.env is None


def test_start_cancellation_after_spawn_reaps_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        process = _RunningFakeProcess()
        request_started = asyncio.Event()
        reap_calls = 0
        client = AppServerClient()

        async def fake_subprocess(*_args: object, **_kwargs: object) -> _RunningFakeProcess:
            return process

        async def blocking_request(*_args: object, **_kwargs: object) -> dict[str, Any]:
            request_started.set()
            await asyncio.Event().wait()
            raise AssertionError("unreachable")

        async def fake_reap(_process: object) -> None:
            nonlocal reap_calls
            reap_calls += 1
            process.returncode = 0
            process.exited.set()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_subprocess)
        monkeypatch.setattr(client, "request", blocking_request)
        monkeypatch.setattr(client, "_terminate_and_reap", fake_reap)
        start_task = asyncio.create_task(client.start())
        await asyncio.wait_for(request_started.wait(), timeout=0.2)
        start_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(start_task, timeout=0.2)
        assert reap_calls == 1
        assert client.process is None

    asyncio.run(exercise())


def test_appserver_client_rejects_empty_argv():
    with pytest.raises(ValueError, match="executable"):
        AppServerClient(argv=())


@pytest.mark.parametrize("pass_fds", [(0,), (4, 4), ("4",)])
def test_appserver_client_rejects_unsafe_pass_fds(pass_fds: tuple[Any, ...]):
    with pytest.raises((TypeError, ValueError)):
        AppServerClient(pass_fds=pass_fds)


def test_protocol_telemetry_is_content_free_and_stably_grouped():
    client = AppServerClient()
    client._protocol_counts.update(  # noqa: SLF001 - unit-test transport accounting
        {
            "notifications\0turn/completed": 2,
            "client_requests\0turn/start": 1,
            "server_requests\0item/tool/call": 1,
        }
    )

    assert client.protocol_telemetry() == {
        "client_requests": {"turn/start": 1},
        "notifications": {"turn/completed": 2},
        "server_requests": {"item/tool/call": 1},
    }


def test_protocol_telemetry_aggregates_untrusted_methods_without_content() -> None:
    secret_method = "private/account@example.invalid//absolute/private/path"
    client = AppServerClient()
    client._protocol_counts.update(  # noqa: SLF001 - hostile transport accounting
        {
            f"client_requests\0{secret_method}": 1,
            f"notifications\0{secret_method}": 2,
            f"server_requests\0{secret_method}": 3,
        }
    )

    telemetry = client.protocol_telemetry()

    assert telemetry == {
        "client_requests": {"unknown": 1},
        "notifications": {"unknown": 2},
        "server_requests": {"unknown": 3},
    }
    assert "account@example.invalid" not in repr(telemetry)
    assert "/absolute/private/path" not in repr(telemetry)


def test_json_rpc_ids_use_exact_request_and_response_boundaries() -> None:
    async def exercise() -> None:
        client = AppServerClient()
        writes: list[dict[str, Any]] = []

        async def capture_write(message: dict[str, Any], *, timeout: float | None = None) -> None:
            del timeout
            writes.append(message)

        client._write_with_timeout = capture_write  # type: ignore[method-assign]  # noqa: SLF001
        pending = asyncio.get_running_loop().create_future()
        client._pending[1] = pending  # noqa: SLF001

        await client._handle_stdout_message(  # noqa: SLF001
            {"id": "1", "result": {"private": "must not match"}}
        )
        await client._handle_stdout_message(  # noqa: SLF001
            {"id": True, "result": {"private": "must not match"}}
        )
        assert not pending.done()
        assert 1 in client._pending  # noqa: SLF001

        await client._handle_stdout_message({"id": 1, "result": {}})  # noqa: SLF001
        assert (await pending) == {"id": 1, "result": {}}
        assert 1 not in client._pending  # noqa: SLF001

        await client._handle_stdout_message(  # noqa: SLF001
            {"id": "server-request", "method": "item/tool/call", "params": {}}
        )
        assert writes == [
            {
                "id": "server-request",
                "error": {
                    "code": -32601,
                    "message": "KeynesPatch probe has no server-request handler",
                },
            }
        ]

        await client._handle_stdout_message(  # noqa: SLF001
            {"id": False, "method": "item/tool/call", "params": {}}
        )
        assert len(writes) == 1
        integrity = client.observable_stream_integrity()
        assert integrity["ok"] is False
        assert integrity["invalid_rpc_messages"] == 3

    asyncio.run(exercise())


def test_registered_server_requests_run_concurrently_and_keep_response_ids() -> None:
    async def exercise() -> None:
        entered: list[int] = []
        both_entered = asyncio.Event()
        releases = {1: asyncio.Event(), 2: asyncio.Event()}
        writes: list[dict[str, Any]] = []

        async def handler(params: Any) -> dict[str, Any]:
            sequence = params["sequence"]
            entered.append(sequence)
            if len(entered) == 2:
                both_entered.set()
            await releases[sequence].wait()
            return {"sequence": sequence}

        client = AppServerClient(server_request_handlers={"item/tool/call": handler})

        async def capture_write(message: dict[str, Any], *, timeout: float | None = None) -> None:
            del timeout
            writes.append(message)

        client._write_with_timeout = capture_write  # type: ignore[method-assign]  # noqa: SLF001
        await client._handle_stdout_message(  # noqa: SLF001
            {
                "id": "first-request",
                "method": "item/tool/call",
                "params": {"sequence": 1},
            }
        )
        await client._handle_stdout_message(  # noqa: SLF001
            {
                "id": 22,
                "method": "item/tool/call",
                "params": {"sequence": 2},
            }
        )
        await asyncio.wait_for(both_entered.wait(), timeout=1)
        assert entered == [1, 2]
        assert writes == []

        releases[2].set()
        await asyncio.sleep(0)
        releases[1].set()
        tasks = tuple(client._server_request_tasks)  # noqa: SLF001
        await asyncio.gather(*tasks)

        assert writes == [
            {"id": 22, "result": {"sequence": 2}},
            {"id": "first-request", "result": {"sequence": 1}},
        ]
        assert client.protocol_telemetry() == {"server_requests": {"item/tool/call": 2}}

    asyncio.run(exercise())


def test_server_request_handler_failure_is_content_free() -> None:
    async def exercise() -> None:
        writes: list[dict[str, Any]] = []

        async def handler(_params: Any) -> dict[str, Any]:
            raise RuntimeError("private/account@example.invalid /private/task/path")

        client = AppServerClient(server_request_handlers={"item/tool/call": handler})

        async def capture_write(message: dict[str, Any], *, timeout: float | None = None) -> None:
            del timeout
            writes.append(message)

        client._write_with_timeout = capture_write  # type: ignore[method-assign]  # noqa: SLF001
        await client._handle_stdout_message(  # noqa: SLF001
            {"id": "tool", "method": "item/tool/call", "params": {}}
        )
        tasks = tuple(client._server_request_tasks)  # noqa: SLF001
        await asyncio.gather(*tasks)

        assert writes == [
            {
                "id": "tool",
                "error": {
                    "code": -32603,
                    "message": "KeynesPatch server-request handler failed",
                },
            }
        ]
        assert "account@example.invalid" not in repr(writes)
        assert "/private/task/path" not in repr(writes)

    asyncio.run(exercise())


def test_close_cancels_blocked_server_request_handlers() -> None:
    async def exercise() -> None:
        entered = asyncio.Event()
        cancelled = asyncio.Event()

        async def handler(_params: Any) -> dict[str, Any]:
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        client = AppServerClient(server_request_handlers={"item/tool/call": handler})
        await client._handle_stdout_message(  # noqa: SLF001
            {"id": "tool", "method": "item/tool/call", "params": {}}
        )
        await asyncio.wait_for(entered.wait(), timeout=1)

        await client._close_impl(None)  # noqa: SLF001

        assert cancelled.is_set()
        assert client._server_request_tasks == set()  # noqa: SLF001

    asyncio.run(exercise())


def test_notification_buffer_overflow_is_content_free_and_observable() -> None:
    async def exercise() -> None:
        client = AppServerClient()
        for sequence in range(appserver_module._NOTIFICATION_BUFFER_LIMIT + 1):  # noqa: SLF001
            await client._record_notification(  # noqa: SLF001
                {"method": "item/completed", "params": {"sequence": sequence}}
            )

        integrity = client.observable_stream_integrity()
        assert len(client._notifications) == appserver_module._NOTIFICATION_BUFFER_LIMIT  # noqa: SLF001
        assert integrity == {
            "ok": False,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": True,
            "notification_dropped_count": 1,
        }
        assert client.protocol_telemetry()["transport"] == {"notification_buffer_dropped": 1}

    asyncio.run(exercise())


def test_invalid_json_line_marks_observable_stream_loss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        client = AppServerClient()
        process = _CompletedProcess()
        process.stdout = _LinesReader(
            [
                b"not-json private/account@example.invalid /private/path\n",
                b'{"method":"turn/completed","params":{}}\n',
            ]
        )
        client.process = process  # type: ignore[assignment]

        async def fake_reap(_process: object) -> None:
            return None

        monkeypatch.setattr(client, "_terminate_and_reap", fake_reap)
        await client._read_stdout()  # noqa: SLF001

        integrity = client.observable_stream_integrity()
        assert integrity["ok"] is False
        assert integrity["invalid_json_lines"] == 1
        assert "account@example.invalid" not in repr(integrity)
        assert "/private/path" not in repr(integrity)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            {
                "code": 401,
                "message": "token_revoked secret-account@example.invalid /private/path",
            },
            "auth_unauthorized",
        ),
        ({"codexErrorInfo": {"type": "Unauthorized"}}, "auth_unauthorized"),
        (
            {"codexErrorInfo": {"type": "HttpConnectionFailed", "httpStatusCode": 401}},
            "auth_unauthorized",
        ),
        ({"codexErrorInfo": "UsageLimitExceeded"}, "rate_limit"),
        ({"status": "401", "type": "authentication_error"}, "auth_unauthorized"),
        ({"status": 429, "message": "too many requests secret-quota"}, "rate_limit"),
        ({"status": "429", "type": "insufficient_quota"}, "rate_limit"),
        ({"code": "rate_limit_exceeded"}, "rate_limit"),
        ({"code": -32000, "message": "private opaque upstream failure"}, "rpc_rejected"),
    ],
)
def test_rpc_error_classification_returns_only_a_closed_safe_category(
    payload: object,
    expected: str,
) -> None:
    result = classify_app_server_error_payload(payload)

    assert result == expected
    assert result in APP_SERVER_ERROR_CODES
    assert "secret" not in result
    assert "/private" not in result


def test_rpc_error_classification_ignores_arbitrary_nested_tool_data_and_conflicts() -> None:
    assert (
        classify_app_server_error_payload(
            {
                "status": 429,
                "data": {
                    "status": 401,
                    "message": "unauthorized secret-account@example.invalid",
                },
            }
        )
        == "rate_limit"
    )
    assert (
        classify_app_server_error_payload(
            {"status": 429, "codexErrorInfo": {"type": "Unauthorized"}}
        )
        == "rpc_rejected"
    )


def test_request_timeout_covers_blocked_stdin_drain() -> None:
    async def exercise() -> None:
        client = AppServerClient(request_timeout=60)
        client.process = _WriteBlockedProcess()  # type: ignore[assignment]
        with pytest.raises(AppServerError) as caught:
            await client.request(
                "private/account@example.invalid",
                {"secret": "/absolute/private/path"},
                timeout=0.01,
            )
        assert caught.value.code == "timeout"
        assert client._pending == {}  # noqa: SLF001 - deadline must retire the RPC slot
        assert "account@example.invalid" not in str(caught.value)
        assert "/absolute/private/path" not in str(caught.value)

    asyncio.run(exercise())


def test_notification_timeout_covers_blocked_stdin_drain() -> None:
    async def exercise() -> None:
        client = AppServerClient(request_timeout=60)
        client.process = _WriteBlockedProcess()  # type: ignore[assignment]
        with pytest.raises(AppServerError) as caught:
            await client.notify(
                "private/account@example.invalid",
                {"secret": "/absolute/private/path"},
                timeout=0.01,
            )
        assert caught.value.code == "timeout"
        assert "account@example.invalid" not in str(caught.value)
        assert "/absolute/private/path" not in str(caught.value)

    asyncio.run(exercise())


def test_notification_timeout_has_a_stable_safe_error_code() -> None:
    async def exercise() -> None:
        client = AppServerClient(request_timeout=0.01)
        with pytest.raises(AppServerError) as caught:
            await client.wait_notification("never-arrives", timeout=0.01)
        assert caught.value.code == "timeout"
        assert "never-arrives" not in str(caught.value)

    asyncio.run(exercise())


def test_stdout_eof_wakes_notification_waiter_as_child_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        client = AppServerClient(request_timeout=60)
        client.process = _CompletedProcess()  # type: ignore[assignment]

        async def fake_reap(_process: object) -> None:
            return None

        monkeypatch.setattr(client, "_terminate_and_reap", fake_reap)
        waiter = asyncio.create_task(client.wait_notification("turn/completed", timeout=60))
        await client._read_stdout()  # noqa: SLF001 - exercise the fake EOF boundary
        with pytest.raises(AppServerError) as caught:
            await asyncio.wait_for(waiter, timeout=0.1)
        assert caught.value.code == "child_exit"
        assert "turn/completed" not in str(caught.value)

    asyncio.run(exercise())


def test_explicit_close_wakes_notification_waiter_as_child_exit() -> None:
    async def exercise() -> None:
        client = AppServerClient(request_timeout=60)
        waiter = asyncio.create_task(client.wait_notification("private/method", timeout=60))
        await asyncio.sleep(0)
        await client.close()
        with pytest.raises(AppServerError) as caught:
            await asyncio.wait_for(waiter, timeout=0.1)
        assert caught.value.code == "child_exit"
        assert "private/method" not in str(caught.value)

    asyncio.run(exercise())


def test_completed_child_is_classified_without_exposing_process_details() -> None:
    async def exercise() -> None:
        client = AppServerClient()
        client.process = _CompletedProcess()  # type: ignore[assignment]
        with pytest.raises(AppServerError) as caught:
            await client.request("private/method", {"secret": "value"})
        assert caught.value.code == "child_exit"
        assert "private/method" not in str(caught.value)
        assert "secret" not in str(caught.value)

    asyncio.run(exercise())


def test_close_cancellation_kills_and_reaps_the_isolated_process_group(
    monkeypatch: pytest.MonkeyPatch,
):
    async def exercise() -> None:
        monkeypatch.setattr(appserver_module, "_PROCESS_GROUP_TERM_GRACE_SECONDS", 0.05)
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            (
                "import signal,time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "print('ready', flush=True); time.sleep(60)"
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        assert process.stdout is not None
        assert await process.stdout.readline() == b"ready\n"
        client = AppServerClient()
        client.process = process
        close_task = asyncio.create_task(client.close())
        await asyncio.sleep(0.02)
        close_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await close_task
        assert process.returncode is not None
        assert client.process is None

    asyncio.run(exercise())


def test_close_preserves_cancellation_while_reader_cleanup_finishes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        client = AppServerClient()
        process = _CompletedProcess()
        client.process = process  # type: ignore[assignment]
        reader_cancelled = asyncio.Event()
        release_reader = asyncio.Event()
        force_kill_calls = 0

        async def fake_reap(_process: object) -> None:
            return None

        async def stubborn_reader() -> None:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                reader_cancelled.set()
                await release_reader.wait()

        def fake_force_kill(_process: object) -> None:
            nonlocal force_kill_calls
            force_kill_calls += 1

        monkeypatch.setattr(client, "_terminate_and_reap", fake_reap)
        monkeypatch.setattr(client, "_force_kill_process_group", fake_force_kill)
        client._reader_task = asyncio.create_task(stubborn_reader())  # noqa: SLF001
        close_task = asyncio.create_task(client.close())
        await asyncio.wait_for(reader_cancelled.wait(), timeout=0.2)
        close_task.cancel()
        release_reader.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(close_task, timeout=0.2)
        assert client.process is None
        assert client._reader_task.done()  # noqa: SLF001
        assert force_kill_calls >= 1

    asyncio.run(exercise())


def test_leader_exit_triggers_sigkill_for_term_ignoring_descendant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        monkeypatch.setattr(appserver_module, "_PROCESS_GROUP_TERM_GRACE_SECONDS", 0.05)
        leader = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            (
                "import subprocess,sys; "
                "child=subprocess.Popen([sys.executable,'-c',"
                '"import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                "print('ready',flush=True); time.sleep(60)\"],stdin=subprocess.DEVNULL,"
                "stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True); "
                "child.stdout.readline(); print(child.pid,flush=True)"
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        assert leader.stdout is not None
        child_pid = int((await leader.stdout.readline()).decode().strip())
        client = AppServerClient()
        client.process = leader
        client._process_watch_task = asyncio.create_task(  # noqa: SLF001
            client._watch_process_exit(leader)  # noqa: SLF001
        )
        await asyncio.wait_for(leader.wait(), timeout=1)
        await client.close()
        try:
            stat = (appserver_module.Path("/proc") / str(child_pid) / "stat").read_text()
        except FileNotFoundError:
            stat = ""
        if stat:
            state = stat[stat.rfind(")") + 2 :].split()[0]
            assert state == "Z"
        assert client.process is None

    asyncio.run(exercise())
