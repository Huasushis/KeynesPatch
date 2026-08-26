import asyncio
import copy
import json
import random

import httpx
import pytest

import gateway.gateway as gw


def run_async(coro):
    return asyncio.run(coro)


def result(text="", marker=None, *, error=None, tools=None, reasoning=""):
    suffix = f" [[C:{marker}]]" if marker is not None else ""
    return {
        "text": text + suffix,
        "reasoning_text": reasoning,
        "tool_calls": tools or [],
        "finish_reason": "stop" if error is None else None,
        "usage": None,
        "id": None,
        "error": error,
        "status": 200 if error is None else 500,
        "attempts": 1,
        "elapsed_s": 0.01,
    }


def test_marker_and_stripping_are_bounded():
    assert gw.marker("[[C:7]] and then [[C:9]]") == (7, 2)
    assert gw.marker("[[C:1001]]") == (None, 0)
    assert gw.strip_markers("a [[C:123]] b") == "a b"
    assert gw.strip_markers(None) is None


def test_internal_marker_tool_is_parsed_and_not_forwarded():
    candidate = result(
        tools=[
            {"id": "action", "name": "shell", "arguments": '{"cmd":"pwd"}'},
            {
                "id": "number",
                "name": gw.MARKER_TOOL_NAME,
                "arguments": '{"number":123}',
            },
        ]
    )
    assert gw.marker_of_result(candidate) == (123, 1, "tool")
    assert [call["name"] for call in gw.action_tool_calls(candidate)] == ["shell"]

    marker_only = result(
        tools=[
            {
                "id": "number",
                "name": gw.MARKER_TOOL_NAME,
                "arguments": '{"number":123}',
            }
        ]
    )
    marker_only["text"] = ""
    assert gw.successful_indices([marker_only]) == []

    repeated_argument = result(
        tools=[
            {"id": "a", "name": "shell", "arguments": "{}", "marker": 321},
            {"id": "b", "name": "read_file", "arguments": "{}", "marker": 321},
        ]
    )
    assert gw.marker_of_result(repeated_argument) == (321, 1, "tool_argument")


def test_upstream_request_adds_marker_argument_without_mutating_caller(monkeypatch):
    tools = [
        {
            "type": "function",
            "function": {"name": "shell", "parameters": {"type": "object"}},
        }
    ]
    monkeypatch.setattr(gw, "N", 4)
    monkeypatch.setattr(gw, "MARKER_TOOL_ENABLED", True)
    body = gw.make_upstream_request([], {"tools": tools})
    assert len(tools) == 1
    assert [tool["function"]["name"] for tool in body["tools"]] == ["shell"]
    parameters = body["tools"][0]["function"]["parameters"]
    assert gw.MARKER_ARGUMENT_NAME in parameters["properties"]
    assert gw.MARKER_ARGUMENT_NAME in parameters["required"]
    assert gw.MARKER_ARGUMENT_NAME not in tools[0]["function"]["parameters"].get("properties", {})


def test_make_n_requests_does_not_mutate_history():
    messages = [{"role": "system", "content": "base"}, {"role": "user", "content": "hi"}]
    original = copy.deepcopy(messages)
    variants = gw.make_n_requests(messages, 2)
    assert messages == original
    assert len(variants) == 2
    assert "i=1/2" in variants[0][0]["content"]
    assert "i=2/2" in variants[1][0]["content"]


def test_select_winner_two_thirds_mean():
    results = [result("x", 0), result("x", 100), result("x", 200)]
    idx, _ = gw.select_winner(results, strategy="beauty")
    assert idx == 1
    metadata = gw.selection_metadata(results, idx)
    assert metadata["marker_mean"] == 100
    assert metadata["two_thirds_mean"] == pytest.approx(200 / 3)
    assert metadata["target"] == 67
    assert metadata["winner_marker"] == 100


def test_minimum_selector_randomizes_exact_ties_with_supplied_rng():
    results = [result("missing"), result("low", 7), result("tie", 7)]
    idx, selected = gw.select_winner(results, strategy="minimum", rng=random.Random(0))
    assert idx == 2
    assert selected["text"].startswith("tie")


def test_beauty_selector_randomizes_equal_distance_ties():
    results = [result("left", 0), result("right", 100), result("high", 125)]
    # mean=75 and target=50, so candidates 0 and 1 are equally close.
    idx, _ = gw.select_winner(results, strategy="beauty", rng=random.Random(0))
    assert idx == 1


def test_beauty_selector_compares_against_exact_target_not_rounded_target():
    results = [result("zero", 0), result("two", 2), result("four", 4), result("ten", 10)]
    # 2/3 mean = 8/3. Rounding it to 3 would tie 2 and 4; the exact target selects 2.
    idx, _ = gw.select_winner(results, strategy="beauty", rng=random.Random(0))
    assert idx == 1


def test_failed_candidate_can_never_win_or_affect_target():
    results = [
        result(error="HTTP 500"),
        result("valid-a", 900),
        result("valid-b", 1000),
    ]
    idx, selected = gw.select_winner(results, strategy="beauty")
    assert idx == 1
    assert selected["error"] is None
    assert gw.selection_metadata(results)["target"] == 633


def test_first_and_seeded_random_select_only_successes():
    results = [result(error="bad"), result("a"), result("b")]
    assert gw.select_winner(results, strategy="first")[0] == 1
    assert gw.select_winner(results, strategy="random", rng=random.Random(0))[0] == 2


def test_request_rng_is_stable_and_history_specific():
    first = [{"role": "user", "content": "one"}]
    second = [{"role": "user", "content": "two"}]
    assert gw.request_rng(first).random() == gw.request_rng(first).random()
    assert gw.request_rng(first).random() != gw.request_rng(second).random()


def test_trajectory_metadata_tracks_turn_without_storing_prompt():
    messages = [
        {"role": "system", "content": "secret system"},
        {"role": "user", "content": "secret task"},
        {"role": "assistant", "content": "work"},
        {"role": "tool", "content": "result"},
    ]
    metadata = gw.trajectory_metadata(messages)
    assert metadata["trajectory_turn"] == 1
    assert len(metadata["trajectory_id"]) == 16
    assert "secret" not in metadata["trajectory_id"]


def test_candidate_usage_counts_all_retry_attempts():
    from gateway.gateway_app import _candidate_usage

    summary = _candidate_usage(
        [
            {
                "usage": {"total_tokens": 7},
                "attempt_usages": [{"total_tokens": 5}, {"total_tokens": 7}],
            }
        ]
    )
    assert summary["reported_candidates"] == 1
    assert summary["reported_attempts"] == 2
    assert summary["total_tokens"] == 12


def test_reasoning_fingerprint_supports_tool_turns(tmp_path, monkeypatch):
    monkeypatch.setattr(gw, "STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(gw, "STATE", {})
    message = {
        "role": "assistant",
        "content": "",
        "tool_calls": [
            {
                "id": "call-1",
                "type": "function",
                "function": {"name": "shell", "arguments": '{"cmd":"pwd"}'},
            }
        ],
    }
    assert gw.remember_reasoning(message, "private reasoning")
    history = [copy.deepcopy(message)]
    assert gw.attach_reasoning_to_request(history) == 1
    assert history[0]["reasoning_content"] == "private reasoning"


def test_fetch_one_retry_discards_failed_attempt_state(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, text="temporary")
        return httpx.Response(
            200,
            content=b"".join(
                [
                    b'data: {"choices":[{"delta":{"reasoning_content":"r"}}]}\n\n',
                    b'data: {"choices":[{"delta":{"content":"abc"}}]}\n\n',
                    b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,'
                    b'"function":{"name":"x","arguments":"{\\"a\\":1,'
                    b'\\"_keynespatch_number\\":77}"}}]}}]}\n\n',
                    b'data: {"choices":[{"finish_reason":"tool_calls"}],'
                    b'"usage":{"total_tokens":3}}\n\n',
                    b"data: [DONE]\n\n",
                ]
            ),
            headers={"content-type": "text/event-stream"},
        )

    async def no_sleep(_delay):
        return None

    monkeypatch.setattr(gw, "MAX_RETRIES", 1)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    monkeypatch.setattr(gw.asyncio, "sleep", no_sleep)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        fetched = run_async(
            gw.fetch_one(client, [{"role": "user", "content": "hi"}], {"max_tokens": 100})
        )
    finally:
        run_async(client.aclose())

    assert fetched["error"] is None
    assert fetched["attempts"] == 2
    assert fetched["text"] == "abc"
    assert fetched["reasoning_text"] == "r"
    assert fetched["tool_calls"][0]["name"] == "x"
    assert json.loads(fetched["tool_calls"][0]["arguments"]) == {"a": 1}
    assert fetched["tool_calls"][0]["marker"] == 77
    assert gw.marker_of_result(fetched) == (77, 1, "tool_argument")


def test_fetch_one_preserves_terminal_http_error(monkeypatch):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="secret provider detail must not persist")

    monkeypatch.setattr(gw, "MAX_RETRIES", 0)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        fetched = run_async(gw.fetch_one(client, [{"role": "user", "content": "hi"}], {}))
    finally:
        run_async(client.aclose())

    assert fetched["status"] == 503
    assert fetched["attempts"] == 1
    assert fetched["error"] == "upstream_http_503"
    assert "secret provider detail" not in json.dumps(fetched)


def test_fetch_one_retries_invalid_tool_arguments(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        arguments = "not-json" if calls == 1 else '{"path":"README.md"}'
        return httpx.Response(
            200,
            content=(
                'data: {"choices":[{"delta":{"tool_calls":[{"index":0,'
                '"id":"call-1","function":{"name":"read_file",'
                f'"arguments":{json.dumps(arguments)}}}'
                "}]}}]}\n\n"
                'data: {"choices":[{"finish_reason":"tool_calls"}]}\n\n'
                "data: [DONE]\n\n"
            ).encode(),
            headers={"content-type": "text/event-stream"},
        )

    async def no_sleep(_delay):
        return None

    monkeypatch.setattr(gw, "MAX_RETRIES", 1)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    monkeypatch.setattr(gw.asyncio, "sleep", no_sleep)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        fetched = run_async(gw.fetch_one(client, [{"role": "user", "content": "hi"}], {}))
    finally:
        run_async(client.aclose())

    assert calls == 2
    assert fetched["attempts"] == 2
    assert fetched["error"] is None
    assert json.loads(fetched["tool_calls"][0]["arguments"]) == {"path": "README.md"}


def test_fetch_one_retries_missing_tool_marker_and_keeps_attempt_usage(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        arguments = {"cmd": "pwd"}
        if calls == 2:
            arguments[gw.MARKER_ARGUMENT_NAME] = 9
        delta = {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "function": {
                                    "name": "shell",
                                    "arguments": json.dumps(arguments),
                                },
                            }
                        ]
                    }
                }
            ]
        }
        finished = {
            "choices": [{"finish_reason": "tool_calls"}],
            "usage": {"total_tokens": calls},
        }
        return httpx.Response(
            200,
            content=(
                f"data: {json.dumps(delta)}\n\ndata: {json.dumps(finished)}\n\ndata: [DONE]\n\n"
            ).encode(),
            headers={"content-type": "text/event-stream"},
        )

    async def no_sleep(_delay):
        return None

    monkeypatch.setattr(gw, "N", 2)
    monkeypatch.setattr(gw, "MARKER_TOOL_ENABLED", True)
    monkeypatch.setattr(gw, "MAX_RETRIES", 1)
    monkeypatch.setattr(gw, "MARKER_RETRIES", 1)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    monkeypatch.setattr(gw.asyncio, "sleep", no_sleep)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        fetched = run_async(gw.fetch_one(client, [{"role": "user", "content": "hi"}], {}))
    finally:
        run_async(client.aclose())

    assert calls == 2
    assert fetched["attempts"] == 2
    assert fetched["error"] is None
    assert fetched["marker_missing"] is False
    assert gw.marker_of_result(fetched) == (9, 1, "tool_argument")
    assert [usage["total_tokens"] for usage in fetched["attempt_usages"]] == [1, 2]


def test_transport_and_marker_retry_budgets_are_independent(monkeypatch):
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, text="temporary")
        arguments = {"cmd": "pwd"}
        if calls == 3:
            arguments[gw.MARKER_ARGUMENT_NAME] = 9
        delta = {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "function": {
                                    "name": "shell",
                                    "arguments": json.dumps(arguments),
                                },
                            }
                        ]
                    }
                }
            ]
        }
        finished = {
            "choices": [{"finish_reason": "tool_calls"}],
            "usage": {"total_tokens": calls},
        }
        return httpx.Response(
            200,
            content=(
                f"data: {json.dumps(delta)}\n\ndata: {json.dumps(finished)}\n\ndata: [DONE]\n\n"
            ).encode(),
            headers={"content-type": "text/event-stream"},
        )

    async def no_sleep(_delay):
        return None

    monkeypatch.setattr(gw, "N", 2)
    monkeypatch.setattr(gw, "MARKER_TOOL_ENABLED", True)
    monkeypatch.setattr(gw, "MAX_RETRIES", 1)
    monkeypatch.setattr(gw, "MARKER_RETRIES", 1)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    monkeypatch.setattr(gw.asyncio, "sleep", no_sleep)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        fetched = run_async(gw.fetch_one(client, [{"role": "user", "content": "hi"}], {}))
    finally:
        run_async(client.aclose())

    assert calls == 3
    assert fetched["attempts"] == 3
    assert fetched["error"] is None
    assert gw.marker_of_result(fetched) == (9, 1, "tool_argument")
    assert [usage["total_tokens"] for usage in fetched["attempt_usages"]] == [2, 3]


async def extract_stream(streaming):
    chunks = []
    async for chunk in streaming.body_iterator:
        chunks.append(chunk)
    return "".join(chunks)


def test_endpoint_streams_all_selected_tool_calls(monkeypatch):
    import gateway.gateway_app as app

    class FakeReq:
        async def json(self):
            return {
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function"}],
                "stream": True,
            }

    call_no = 0

    async def fake_fetch_one(client, variant, body):
        nonlocal call_no
        call_no += 1
        if call_no == 1:
            return result(error="HTTP 500")
        tools = [
            {"id": "one", "name": "shell", "arguments": "{}"},
            {"id": "two", "name": "apply_patch", "arguments": "{}"},
        ]
        selected = result("winner", 10, tools=tools, reasoning="reason [[C:10]]")
        selected["usage"] = {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42}
        return selected

    events = []
    monkeypatch.setattr(gw, "N", 2)
    monkeypatch.setattr(gw, "UPSTREAM_BASE", "http://mock")
    monkeypatch.setattr(gw, "fetch_one", fake_fetch_one)
    monkeypatch.setattr(gw, "remember_reasoning", lambda *_args: True)
    monkeypatch.setattr(app, "NUDGE_ENABLED", False)
    monkeypatch.setattr(app, "append_event", events.append)

    response = run_async(app.chat_endpoint(FakeReq()))
    payload = run_async(extract_stream(response))
    assert '"index": 0, "id": "one"' in payload
    assert '"index": 1, "id": "two"' in payload
    assert "[[C:" not in payload
    assert events[0]["winner"] == 1
    assert events[0]["created_at"].endswith("+00:00")
    assert events[0]["marker_mean"] == 10
    assert events[0]["two_thirds_mean"] == pytest.approx(20 / 3)
    assert events[0]["winner_marker"] == 10
    assert events[0]["candidate_usage"]["reported_candidates"] == 1
    assert events[0]["candidate_usage"]["reported_attempts"] == 1
    assert events[0]["candidate_usage"]["total_tokens"] == 42
    assert events[0]["trajectory_turn"] == 0
    assert events[0]["candidates"][0]["ok"] is False
    assert events[0]["candidates"][1]["ok"] is True


def test_health_exposes_marker_retry_policy(monkeypatch):
    import gateway.gateway_app as app

    monkeypatch.setattr(gw, "MARKER_RETRIES", 3)
    payload = run_async(app.health())
    assert payload["marker_retries"] == 3
