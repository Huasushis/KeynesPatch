"""Minimal async client for the local Codex app-server JSONL protocol.

The app-server process owns ChatGPT authentication.  This client never reads,
copies, or forwards OAuth credentials; it only exchanges JSON-RPC messages over
the child process' standard input and output.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

APP_SERVER_ERROR_CODES = frozenset(
    {
        "auth_unauthorized",
        "child_exit",
        "lifecycle",
        "rate_limit",
        "rpc_rejected",
        "timeout",
        "transport",
    }
)
_PROCESS_GROUP_TERM_GRACE_SECONDS = 5.0
_PROCESS_GROUP_POLL_SECONDS = 0.05
_NOTIFICATION_BUFFER_LIMIT = 20_000
_APP_SERVER_UMASK = 0o077
_SAFE_TELEMETRY_GROUPS = frozenset(
    {"client_requests", "notifications", "server_requests", "transport"}
)
_SAFE_TELEMETRY_METHODS = frozenset(
    {
        "account/read",
        "app/installed",
        "config/read",
        "hooks/list",
        "initialize",
        "initialized",
        "invalid_json_lines",
        "invalid_rpc_messages",
        "item/completed",
        "item/tool/call",
        "mcpServerStatus/list",
        "model/list",
        "notification_buffer_dropped",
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
_UNKNOWN_TELEMETRY_METHOD = "unknown"

ServerRequestHandler = Callable[
    [Mapping[str, Any]],
    Awaitable[Mapping[str, Any]],
]


class AppServerError(RuntimeError):
    """A local App Server failure with a stable, content-safe category."""

    def __init__(self, message: str, *, code: str = "transport") -> None:
        if code not in APP_SERVER_ERROR_CODES:
            raise ValueError("unknown App Server error category")
        self.code = code
        super().__init__(message)


def _error_atoms(value: object, *, limit: int = 128) -> tuple[set[int], str]:
    """Return bounded in-memory atoms used only to classify an RPC failure."""

    numbers: set[int] = set()
    text: list[str] = []
    pending: list[tuple[object, int]] = [(value, 0)]
    processed = 0
    while pending and processed < limit:
        item, depth = pending.pop()
        processed += 1
        if depth > 6:
            continue
        if isinstance(item, bool) or item is None:
            continue
        if isinstance(item, int):
            numbers.add(item)
            continue
        if isinstance(item, str):
            normalized = item[:512].casefold()
            if normalized.strip() in {"401", "429"}:
                numbers.add(int(normalized.strip()))
            text.append(normalized)
            continue
        if isinstance(item, Mapping):
            for index, (key, nested) in enumerate(item.items()):
                if index >= limit:
                    break
                pending.append((nested, depth + 1))
                if isinstance(key, str):
                    pending.append((key, depth + 1))
            continue
        if isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)):
            for index, nested in enumerate(item):
                if index >= limit:
                    break
                pending.append((nested, depth + 1))
    return numbers, " ".join(text)


def classify_app_server_error_payload(value: object) -> str:
    """Classify a documented App Server/RPC error without retaining its content."""

    # Only documented top-level RPC fields and Codex's dedicated error-info
    # object participate. Arbitrary nested tool data must never change auth/rate
    # classification merely because it happens to contain 401-like content.
    selected: list[object] = []
    if isinstance(value, Mapping):
        for key in ("code", "status", "httpStatusCode", "type"):
            if key in value:
                selected.append(value[key])
        for key in ("message", "additionalDetails"):
            item = value.get(key)
            if isinstance(item, str):
                selected.append(item)
        if "codexErrorInfo" in value:
            selected.append(value["codexErrorInfo"])
    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        selected.append(value)

    numbers, text = _error_atoms(selected)
    auth_markers = (
        "token_revoked",
        "token revoked",
        "unauthorized",
        "unauthenticated",
        "authentication_error",
        "authentication failed",
        "access_token_expired",
        "invalid_grant",
        "invalid token",
        "login required",
        "not logged in",
        "logged out",
        "signed out",
        "access token could not be refreshed",
    )
    rate_markers = (
        "rate_limit",
        "rate limit",
        "too many requests",
        "quota_exceeded",
        "quota exceeded",
        "insufficient_quota",
        "usage limit",
        "usagelimitexceeded",
        "usage_limit_exceeded",
    )
    evidence: set[str] = set()
    if 401 in numbers or any(marker in text for marker in auth_markers):
        evidence.add("auth_unauthorized")
    if 429 in numbers or any(marker in text for marker in rate_markers):
        evidence.add("rate_limit")
    if len(evidence) == 1:
        return evidence.pop()
    return "rpc_rejected"


class AppServerClient:
    def __init__(
        self,
        codex: str = "codex",
        *,
        argv: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | Path | None = None,
        pass_fds: Sequence[int] = (),
        request_timeout: float = 120.0,
        server_request_handlers: Mapping[str, ServerRequestHandler] | None = None,
    ) -> None:
        """Create a client without inspecting the child process environment.

        ``argv`` is the complete command, including the executable.  When it is
        omitted, the historical ``codex`` shorthand expands to
        ``(codex, "app-server", "--stdio")``.  An explicit ``env`` is passed to
        the child verbatim; the client neither merges nor logs it.  ``pass_fds``
        is reserved for already-open safety leases such as the dedicated OAuth
        profile flock.  The child inherits those descriptors so a parent crash
        cannot release the lease while an orphan App Server still refreshes.
        App Server itself always starts with a private umask; this is applied by
        the subprocess launcher without changing the parent process' umask.
        """
        if argv is not None and not argv:
            raise ValueError("argv must contain at least an executable")
        self.codex = codex
        self.argv = tuple(argv) if argv is not None else (codex, "app-server", "--stdio")
        self.env = dict(env) if env is not None else None
        self.cwd = str(cwd) if cwd is not None else None
        if isinstance(pass_fds, (str, bytes)):
            raise TypeError("pass_fds must be a sequence of open file descriptors")
        normalized_fds: list[int] = []
        for descriptor in pass_fds:
            if isinstance(descriptor, bool) or not isinstance(descriptor, int):
                raise TypeError("pass_fds must contain integers")
            if descriptor <= 2:
                raise ValueError("pass_fds must not contain standard I/O descriptors")
            try:
                os.fstat(descriptor)
            except OSError as exc:
                raise ValueError("pass_fds must contain open file descriptors") from exc
            normalized_fds.append(descriptor)
        if len(set(normalized_fds)) != len(normalized_fds):
            raise ValueError("pass_fds must not contain duplicates")
        self.pass_fds = tuple(normalized_fds)
        handlers = dict(server_request_handlers or {})
        if any(not isinstance(method, str) or not method for method in handlers):
            raise ValueError("server-request handler methods must be non-empty strings")
        if any(not callable(handler) for handler in handlers.values()):
            raise TypeError("server-request handlers must be callable")
        self._server_request_handlers = handlers
        self._server_request_tasks: set[asyncio.Task[None]] = set()
        self.request_timeout = request_timeout
        self.process: asyncio.subprocess.Process | None = None
        self._next_id = 1
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._notifications: list[dict[str, Any]] = []
        self._notification_condition = asyncio.Condition()
        self._notification_terminal_code: str | None = None
        self._write_lock = asyncio.Lock()
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._close_task: asyncio.Task[None] | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self._process_watch_task: asyncio.Task[None] | None = None
        self._stderr_tail: list[str] = []
        self._protocol_counts: Counter[str] = Counter()
        self._invalid_json_lines = 0
        self._invalid_rpc_messages = 0
        self._notification_dropped_count = 0

    def protocol_telemetry(self) -> dict[str, dict[str, int]]:
        """Return content-free JSON-RPC method counters for transport diagnosis."""

        groups: dict[str, dict[str, int]] = {}
        for compound, count in sorted(self._protocol_counts.items()):
            group, method = compound.split("\0", 1)
            if group not in _SAFE_TELEMETRY_GROUPS:
                continue
            safe_method = method if method in _SAFE_TELEMETRY_METHODS else _UNKNOWN_TELEMETRY_METHOD
            counters = groups.setdefault(group, {})
            counters[safe_method] = counters.get(safe_method, 0) + count
        return groups

    def observable_stream_integrity(self) -> dict[str, int | bool]:
        """Return content-free loss counters for canonical notification consumers."""

        return {
            "ok": (
                self._invalid_json_lines == 0
                and self._invalid_rpc_messages == 0
                and self._notification_dropped_count == 0
            ),
            "invalid_json_lines": self._invalid_json_lines,
            "invalid_rpc_messages": self._invalid_rpc_messages,
            "notification_buffer_truncated": self._notification_dropped_count > 0,
            "notification_dropped_count": self._notification_dropped_count,
        }

    @staticmethod
    def _telemetry_method(method: str) -> str:
        return method if method in _SAFE_TELEMETRY_METHODS else _UNKNOWN_TELEMETRY_METHOD

    async def __aenter__(self) -> AppServerClient:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    @property
    def stderr_tail(self) -> str:
        return "\n".join(self._stderr_tail)

    async def start(self) -> dict[str, Any]:
        if self.process is not None:
            raise AppServerError("app-server is already running", code="lifecycle")
        self.process = await asyncio.create_subprocess_exec(
            *self.argv,
            cwd=self.cwd,
            env=self.env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            pass_fds=self.pass_fds,
            start_new_session=True,
            umask=_APP_SERVER_UMASK,
        )
        # No reader task exists yet, so this reset must be synchronous. Keeping
        # an await between a successful spawn and the guarded initialization
        # path would create a cancellation window that can leak the child.
        self._notification_terminal_code = None
        self._close_task = None
        self._reaper_task = None
        self._reader_task = asyncio.create_task(self._read_stdout())
        self._stderr_task = asyncio.create_task(self._read_stderr())
        self._process_watch_task = asyncio.create_task(self._watch_process_exit(self.process))
        try:
            result = await self.request(
                "initialize",
                {
                    "clientInfo": {"name": "keynespatch", "version": "0.2.0"},
                    "capabilities": {"experimentalApi": True},
                },
            )
            await self.notify("initialized")
            return result
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        """Reap the complete child process group while preserving cancellation."""

        process = self.process
        cleanup = self._close_task
        if cleanup is None:
            # Creating the cleanup task is deliberately the first asynchronous
            # lifecycle action. Owner cancellation after this point cannot skip
            # process reaping or notification-waiter wakeup.
            cleanup = asyncio.create_task(self._close_impl(process))
            self._close_task = cleanup
        deferred_cancellation: asyncio.CancelledError | None = None
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError as exc:
                deferred_cancellation = exc
                # Cancellation should make teardown faster, never incomplete.
                if process is not None:
                    self._force_kill_process_group(process)
        cleanup.result()
        if deferred_cancellation is not None:
            raise deferred_cancellation

    async def _close_impl(self, process: asyncio.subprocess.Process | None) -> None:
        reaper = self._ensure_reaper(process) if process is not None else None
        # Wake notification consumers promptly, but only after the reaper has
        # become independently scheduled.
        await self._mark_notification_terminal("child_exit")
        handler_tasks = tuple(self._server_request_tasks)
        for task in handler_tasks:
            if not task.done():
                task.cancel()
        if handler_tasks:
            await asyncio.gather(*handler_tasks, return_exceptions=True)
        if reaper is not None:
            try:
                await reaper
            except BaseException:
                for task in (
                    self._reader_task,
                    self._stderr_task,
                    self._process_watch_task,
                ):
                    if task is not None and not task.done():
                        task.cancel()
                raise
            if process.returncode is None:
                raise AppServerError("app-server could not be reaped", code="lifecycle")
            if self.process is process:
                self.process = None
        for task in (self._reader_task, self._stderr_task, self._process_watch_task):
            if task is not None and not task.done():
                task.cancel()
        tasks = [
            task
            for task in (self._reader_task, self._stderr_task, self._process_watch_task)
            if task is not None
        ]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        error = AppServerError("app-server closed before replying", code="child_exit")
        for future in self._pending.values():
            if not future.done():
                future.set_exception(error)
        self._pending.clear()

    async def _run_server_request_handler(
        self,
        request_id: int | str,
        handler: ServerRequestHandler,
        params: Mapping[str, Any],
    ) -> None:
        """Run one reverse-RPC handler without blocking the stdout reader."""

        try:
            result = await handler(params)
            if not isinstance(result, Mapping):
                raise TypeError("server-request handler returned a non-object")
            response: dict[str, Any] = {"id": request_id, "result": dict(result)}
        except asyncio.CancelledError:
            raise
        except Exception:
            # Handler inputs and exception text can contain task or tool content.
            # Keep transport failures content-free at the protocol boundary.
            response = {
                "id": request_id,
                "error": {
                    "code": -32603,
                    "message": "KeynesPatch server-request handler failed",
                },
            }
        await self._write_with_timeout(response)

    def _schedule_server_request_handler(
        self,
        request_id: int | str,
        handler: ServerRequestHandler,
        params: Mapping[str, Any],
    ) -> None:
        task = asyncio.create_task(self._run_server_request_handler(request_id, handler, params))
        self._server_request_tasks.add(task)
        task.add_done_callback(self._server_request_tasks.discard)

    def _ensure_reaper(
        self,
        process: asyncio.subprocess.Process,
    ) -> asyncio.Task[None]:
        reaper = self._reaper_task
        if reaper is None:
            reaper = asyncio.create_task(self._terminate_and_reap(process))
            self._reaper_task = reaper
        return reaper

    async def _watch_process_exit(self, process: asyncio.subprocess.Process) -> None:
        """Start group cleanup immediately when the session leader exits."""

        await process.wait()
        if self.process is process:
            # Prompt cleanup bounds numeric-PGID reuse risk and catches orphaned
            # descendants even when they kept stdout open after the leader died.
            self._ensure_reaper(process)

    async def _terminate_and_reap(self, process: asyncio.subprocess.Process) -> None:
        """Terminate the complete child session and confirm its leader was reaped."""

        # The process group can outlive its session leader. Always address the
        # original PGID, even when ``process.returncode`` is already populated.
        self._signal_process_group(process, signal.SIGTERM)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _PROCESS_GROUP_TERM_GRACE_SECONDS
        while self._process_group_exists(process):
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            if process.returncode is None:
                try:
                    await asyncio.wait_for(
                        asyncio.shield(process.wait()),
                        timeout=min(_PROCESS_GROUP_POLL_SECONDS, remaining),
                    )
                except TimeoutError:
                    pass
            else:
                await asyncio.sleep(min(_PROCESS_GROUP_POLL_SECONDS, remaining))
        if self._process_group_exists(process):
            self._force_kill_process_group(process)
        if process.returncode is None:
            await process.wait()
        # A successful SIGKILL proves every remaining group member was targeted.
        # Give the kernel a short bounded interval to retire the group; retaining
        # it beyond that point is a lifecycle failure and keeps the profile
        # fail-closed rather than claiming a clean reap.
        kill_deadline = loop.time() + _PROCESS_GROUP_TERM_GRACE_SECONDS
        while self._process_group_exists(process) and loop.time() < kill_deadline:
            await asyncio.sleep(_PROCESS_GROUP_POLL_SECONDS)
        if self._process_group_exists(process):
            raise AppServerError("app-server process group survived teardown", code="lifecycle")

    @staticmethod
    def _process_group_exists(process: asyncio.subprocess.Process) -> bool:
        pid = process.pid
        if not isinstance(pid, int) or pid <= 0:
            raise AppServerError("app-server has no valid process id", code="lifecycle")
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError as exc:
            raise AppServerError(
                "could not inspect app-server process group", code="lifecycle"
            ) from exc
        live_members = AppServerClient._proc_group_has_live_members(pid)
        return True if live_members is None else live_members

    @staticmethod
    def _proc_group_has_live_members(pgid: int) -> bool | None:
        """Return Linux process-group liveness, treating zombies as retired."""

        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return None
        inspected = False
        try:
            entries = tuple(proc_root.iterdir())
        except OSError:
            return None
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            try:
                stat = (entry / "stat").read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            inspected = True
            fields = stat[stat.rfind(")") + 2 :].split()
            if len(fields) < 3:
                continue
            try:
                member_group = int(fields[2])
            except ValueError:
                continue
            if member_group == pgid and fields[0] not in {"X", "Z"}:
                return True
        return False if inspected else None

    @classmethod
    def _force_kill_process_group(cls, process: asyncio.subprocess.Process) -> None:
        try:
            cls._signal_process_group(process, signal.SIGKILL)
        except AppServerError:
            # The session leader may be in an unusual teardown state.  Killing
            # it directly is still safe: any orphan descendant that inherited
            # the flock keeps the profile unavailable rather than permitting a
            # second refresh writer.
            with contextlib.suppress(ProcessLookupError):
                process.kill()

    @staticmethod
    def _signal_process_group(process: asyncio.subprocess.Process, sig: signal.Signals) -> None:
        """Signal the isolated App Server process group without touching the host group."""

        pid = process.pid
        if not isinstance(pid, int) or pid <= 0:
            raise AppServerError("app-server has no valid process id", code="lifecycle")
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        except OSError as exc:
            raise AppServerError(
                "could not terminate app-server process group", code="lifecycle"
            ) from exc

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        process = self.process
        if process is None or process.stdin is None or process.returncode is not None:
            code = (
                "child_exit"
                if process is not None and process.returncode is not None
                else "transport"
            )
            raise AppServerError("app-server is not running", code=code)
        request_id = self._next_id
        self._next_id += 1
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        message = {"id": request_id, "method": method, "params": params or {}}
        self._protocol_counts[f"client_requests\0{self._telemetry_method(method)}"] += 1
        deadline = self.request_timeout if timeout is None else timeout
        try:
            async with asyncio.timeout(deadline):
                await self._write(message)
                response = await asyncio.shield(future)
        except TimeoutError as exc:
            self._pending.pop(request_id, None)
            raise AppServerError("app-server request timed out", code="timeout") from exc
        except BaseException:
            self._pending.pop(request_id, None)
            raise
        error = response.get("error")
        if error is not None:
            raise AppServerError(
                "app-server request was rejected",
                code=classify_app_server_error_payload(error),
            )
        result = response.get("result")
        return result if isinstance(result, dict) else {}

    async def notify(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> None:
        process = self.process
        if process is None or process.stdin is None or process.returncode is not None:
            code = (
                "child_exit"
                if process is not None and process.returncode is not None
                else "transport"
            )
            raise AppServerError("app-server is not running", code=code)
        await self._write_with_timeout(
            {"method": method, "params": params or {}},
            timeout=timeout,
        )

    async def wait_notification(
        self,
        method: str,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        def find() -> dict[str, Any] | None:
            for message in self._notifications:
                if message.get("method") != method:
                    continue
                params = message.get("params")
                if isinstance(params, dict) and (predicate is None or predicate(params)):
                    return params
            return None

        async def wait() -> dict[str, Any]:
            async with self._notification_condition:
                while True:
                    if match := find():
                        return match
                    if terminal_code := self._notification_terminal_code:
                        raise AppServerError(
                            "app-server notification stream ended",
                            code=terminal_code,
                        )
                    await self._notification_condition.wait()

        try:
            deadline = self.request_timeout if timeout is None else timeout
            return await asyncio.wait_for(wait(), timeout=deadline)
        except TimeoutError as exc:
            raise AppServerError("app-server notification timed out", code="timeout") from exc

    def find_notification(
        self,
        method: str,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
    ) -> dict[str, Any] | None:
        for message in reversed(self._notifications):
            if message.get("method") != method:
                continue
            params = message.get("params")
            if isinstance(params, dict) and (predicate is None or predicate(params)):
                return params
        return None

    def find_notifications(
        self,
        method: str,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
    ) -> list[dict[str, Any]]:
        """Return all matching notifications in arrival order."""
        matches = []
        for message in self._notifications:
            if message.get("method") != method:
                continue
            params = message.get("params")
            if isinstance(params, dict) and (predicate is None or predicate(params)):
                matches.append(params)
        return matches

    async def _write(self, message: dict[str, Any]) -> None:
        process = self.process
        if process is None or process.stdin is None:
            raise AppServerError("app-server stdin is unavailable", code="transport")
        encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        try:
            async with self._write_lock:
                process.stdin.write(encoded)
                await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise AppServerError("app-server transport write failed", code="transport") from exc

    async def _write_with_timeout(
        self,
        message: dict[str, Any],
        *,
        timeout: float | None = None,
    ) -> None:
        deadline = self.request_timeout if timeout is None else timeout
        try:
            async with asyncio.timeout(deadline):
                await self._write(message)
        except TimeoutError as exc:
            raise AppServerError("app-server transport write timed out", code="timeout") from exc

    async def _mark_notification_terminal(self, code: str) -> None:
        """Record a content-free terminal state and wake notification waiters."""

        if code not in APP_SERVER_ERROR_CODES:
            code = "transport"
        async with self._notification_condition:
            if self._notification_terminal_code is None:
                self._notification_terminal_code = code
            self._notification_condition.notify_all()

    def _mark_invalid_rpc_message(self) -> None:
        self._invalid_rpc_messages += 1
        self._protocol_counts["transport\0invalid_rpc_messages"] += 1

    async def _record_notification(self, message: dict[str, Any]) -> None:
        """Append one notification while making any bounded-buffer loss observable."""

        async with self._notification_condition:
            self._notifications.append(message)
            overflow = len(self._notifications) - _NOTIFICATION_BUFFER_LIMIT
            if overflow > 0:
                del self._notifications[:overflow]
                self._notification_dropped_count += overflow
                self._protocol_counts["transport\0notification_buffer_dropped"] += overflow
            self._notification_condition.notify_all()

    async def _handle_stdout_message(self, message: object) -> None:
        """Dispatch one decoded JSON-RPC message using exact ID type boundaries."""

        if not isinstance(message, dict):
            self._mark_invalid_rpc_message()
            return

        has_method = "method" in message
        method = message.get("method")
        has_id = "id" in message
        request_id = message.get("id")

        if not has_method:
            # Client responses can only satisfy an exact pending integer ID.
            # ``bool`` is an ``int`` subclass in Python and must not alias IDs 0/1.
            if type(request_id) is not int or request_id not in self._pending:
                self._mark_invalid_rpc_message()
                return
            self._protocol_counts["transport\0responses"] += 1
            future = self._pending.pop(request_id)
            if not future.done():
                future.set_result(message)
            return

        if not isinstance(method, str):
            self._mark_invalid_rpc_message()
            return

        if has_id:
            # JSON-RPC server request IDs may be strings or exact integers.
            # A null, boolean, float, collection, or object ID is malformed and
            # must never be reinterpreted as a notification or pending response.
            if not (type(request_id) is int or isinstance(request_id, str)):
                self._mark_invalid_rpc_message()
                return
            telemetry_method = self._telemetry_method(method)
            self._protocol_counts[f"server_requests\0{telemetry_method}"] += 1
            handler = self._server_request_handlers.get(method)
            if handler is not None:
                params = message.get("params")
                if not isinstance(params, Mapping):
                    await self._write_with_timeout(
                        {
                            "id": request_id,
                            "error": {
                                "code": -32602,
                                "message": "Invalid server-request params",
                            },
                        },
                    )
                    return
                self._schedule_server_request_handler(request_id, handler, params)
                return
            # Unregistered reverse requests remain fail-closed. This preserves
            # the controlled runtime's rejection of approvals and unknown tools.
            await self._write_with_timeout(
                {
                    "id": request_id,
                    "error": {
                        "code": -32601,
                        "message": "KeynesPatch probe has no server-request handler",
                    },
                },
            )
            return

        telemetry_method = self._telemetry_method(method)
        self._protocol_counts[f"notifications\0{telemetry_method}"] += 1
        await self._record_notification(message)

    async def _read_stdout(self) -> None:
        process = self.process
        assert process is not None and process.stdout is not None
        terminal_code = "child_exit"
        try:
            while line := await process.stdout.readline():
                try:
                    message = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._invalid_json_lines += 1
                    self._protocol_counts["transport\0invalid_json_lines"] += 1
                    continue
                await self._handle_stdout_message(message)
        except AppServerError as exc:
            terminal_code = exc.code
            raise
        finally:
            if self.process is process:
                self._ensure_reaper(process)
            await self._mark_notification_terminal(terminal_code)
            error = AppServerError(
                "app-server stdout closed unexpectedly",
                code=terminal_code,
            )
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(error)

    async def _read_stderr(self) -> None:
        process = self.process
        assert process is not None and process.stderr is not None
        while line := await process.stderr.readline():
            self._stderr_tail.append(line.decode(errors="replace").rstrip())
            del self._stderr_tail[:-40]
