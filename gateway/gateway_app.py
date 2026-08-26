import asyncio
import json
import os
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

import gateway.gateway as gw

app = FastAPI()


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


NUDGE_ENABLED = _as_bool(os.environ.get("GATEWAY_NUDGE", "0"))
EVENTS_FILE = os.environ.get("GATEWAY_EVENTS_FILE", "work/gateway_events.jsonl")
EVENTS_LOCK = threading.Lock()
TOKEN_KEYS = ("prompt_tokens", "completion_tokens", "input_tokens", "output_tokens")


@app.get("/health")
async def health():
    return {
        "ok": True,
        "gateway_n_env": gw.N,
        "selector": gw.SELECTOR,
        "thinking": gw.THINKING_MODE,
        "nudge": NUDGE_ENABLED,
        "marker_tool": gw.MARKER_TOOL_ENABLED,
        "marker_retries": gw.MARKER_RETRIES,
        "upstream_configured": bool(gw.UPSTREAM_BASE),
        "state_entries": len(gw.STATE),
    }


@app.get("/v1/models")
async def models():
    return {"object": "list", "data": [{"id": gw.UPSTREAM_MODEL, "object": "model", "created": 0}]}


def sse(d: dict) -> str:
    return f"data: {json.dumps(d, ensure_ascii=False)}\n\n"


NUDGE_TEXT = (
    "【网关强制执行】你上一轮回复未发起任何工具调用，被判定为无效一轮（仅输出文字计划不算完成任务）。"
    "请立即调用工具（shell 等）继续实际推进任务：先探查仓库、定位相关代码，"
    "然后做出修改，直到问题被真正解决。"
    "本轮仍须按 system 协议提交 number。不要再输出纯文字计划。"
)


def _candidate_event(result: dict[str, Any], index: int) -> dict[str, Any]:
    value, count, transport = gw.marker_of_result(result)
    return {
        "index": index,
        "ok": bool(gw.successful_indices([result])),
        "status": result.get("status"),
        "error": (result.get("error") or "")[:200] or None,
        "marker": value,
        "marker_count": count,
        "marker_transport": transport,
        "text_chars": len(result.get("text") or ""),
        "reasoning_chars": len(result.get("reasoning_text") or ""),
        "tool_names": [call.get("name") for call in gw.action_tool_calls(result)],
        "finish_reason": result.get("finish_reason"),
        "usage": result.get("usage"),
        "attempt_usages": result.get("attempt_usages") or [],
        "attempts": result.get("attempts"),
        "marker_missing": result.get("marker_missing", False),
        "elapsed_s": result.get("elapsed_s"),
    }


def _candidate_usage(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    totals = {key: 0 for key in (*TOKEN_KEYS, "total_tokens")}
    reported_candidates = 0
    reported_attempts = 0
    for candidate in candidates:
        usages = candidate.get("attempt_usages") or []
        if not usages and isinstance(candidate.get("usage"), dict):
            usages = [candidate["usage"]]
        usages = [usage for usage in usages if isinstance(usage, dict)]
        if not usages:
            continue
        reported_candidates += 1
        reported_attempts += len(usages)
        for usage in usages:
            for key in totals:
                value = usage.get(key)
                if isinstance(value, int):
                    totals[key] += value
    if totals["total_tokens"] == 0:
        chat_total = totals["prompt_tokens"] + totals["completion_tokens"]
        responses_total = totals["input_tokens"] + totals["output_tokens"]
        totals["total_tokens"] = chat_total or responses_total
    return {
        "reported_candidates": reported_candidates,
        "reported_attempts": reported_attempts,
        **totals,
    }


def append_event(event: dict[str, Any]) -> None:
    """Append prompt-free experiment telemetry as one JSONL record."""
    if not EVENTS_FILE:
        return
    event_dir = os.path.dirname(EVENTS_FILE)
    if event_dir:
        os.makedirs(event_dir, exist_ok=True)
    with EVENTS_LOCK, open(EVENTS_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")


async def chat_endpoint(request: Request):
    if not gw.UPSTREAM_BASE:
        raise HTTPException(status_code=503, detail="UPSTREAM_BASE is not configured")
    body = await request.json()
    messages = body.get("messages", [])
    if not isinstance(messages, list) or any(not isinstance(message, dict) for message in messages):
        raise HTTPException(status_code=400, detail="messages must be a list of objects")
    trajectory = gw.trajectory_metadata(messages)
    attached_reasoning = gw.attach_reasoning_to_request(messages)
    n = gw.N
    timeout = httpx.Timeout(800.0, connect=30.0)
    can_nudge = NUDGE_ENABLED and bool(body.get("tools") or gw.has_tools(messages))
    request_id = str(uuid.uuid4())
    request_started = time.monotonic()
    results = []
    best: dict[str, Any] = {}
    idx = None
    for pass_no in range(2 if can_nudge else 1):
        variants = gw.make_n_requests(messages, n)
        async with httpx.AsyncClient(timeout=timeout) as client:

            async def one(variant, _client=client):
                return await gw.fetch_one(_client, variant, body)

            results = await asyncio.gather(*[one(variant) for variant in variants])

        candidate_events = [_candidate_event(result, i) for i, result in enumerate(results)]
        event_common = {
            "schema_version": 2,
            "created_at": datetime.now(UTC).isoformat(),
            "request_id": request_id,
            **trajectory,
            "round": pass_no,
            "gateway_pass": pass_no,
            "n": n,
            "selector": gw.SELECTOR,
            "thinking": gw.THINKING_MODE,
            "model": body.get("model", gw.UPSTREAM_MODEL),
            "nudge": pass_no > 0,
            "attached_reasoning": attached_reasoning,
            "candidate_usage": _candidate_usage(candidate_events),
            "candidates": candidate_events,
        }

        if not gw.successful_indices(results):
            append_event({**event_common, "outcome": "all_failed"})
            detail = (results[0].get("error") if results else "no candidates") or "unknown error"
            raise HTTPException(
                status_code=502,
                detail=f"upstream all failed after retries: {detail[:300]}",
            )
        idx, best = gw.select_winner(results, rng=gw.request_rng(messages, pass_no))
        selection = gw.selection_metadata(results, idx)
        append_event(
            {
                **event_common,
                "outcome": "selected",
                "winner": idx,
                "winner_marker": selection["winner_marker"],
                "marker_mean": selection["marker_mean"],
                "two_thirds_mean": selection["two_thirds_mean"],
                "target": selection["target"],
                "minimum_marker": selection["minimum_marker"],
                "effective_markers": selection["markers"],
                "selection_elapsed_s": round(time.monotonic() - request_started, 3),
            }
        )
        if best.get("tool_calls"):
            break
        if pass_no == 0 and can_nudge:
            messages = messages + [{"role": "user", "content": NUDGE_TEXT}]
            continue
        break
    content = gw.strip_markers(best.get("text", "")) or ""
    tool_calls = [
        {
            "id": tc["id"],
            "type": "function",
            "function": {"name": tc["name"], "arguments": tc["arguments"]},
        }
        for tc in gw.action_tool_calls(best)
    ]

    assistant_message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        assistant_message["tool_calls"] = tool_calls

    out_dict = {
        "id": f"agg-chatcmpl-{uuid.uuid4()}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": gw.UPSTREAM_MODEL,
        "choices": [
            {
                "index": 0,
                "message": assistant_message,
                "finish_reason": best.get("finish_reason") or "stop",
            }
        ],
        "usage": best.get("usage")
        or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
    # Preserve selected reasoning for providers that require it on the next tool turn.
    if best.get("reasoning_text"):
        reasoning = gw.strip_markers(best["reasoning_text"]) or ""
        gw.remember_reasoning(assistant_message, reasoning)

    if not body.get("stream"):
        return JSONResponse(content=out_dict)

    async def gen():
        base_chunk = {
            "id": out_dict["id"],
            "object": "chat.completion.chunk",
            "created": out_dict["created"],
            "model": out_dict["model"],
        }
        yield sse(
            {
                **base_chunk,
                "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
            }
        )
        if content:
            yield sse(
                {
                    **base_chunk,
                    "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": None}],
                }
            )
        for tool_index, tc in enumerate(tool_calls):
            yield sse(
                {
                    **base_chunk,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": tool_index,
                                        "id": tc["id"],
                                        "type": "function",
                                        "function": {
                                            "name": tc["function"]["name"],
                                            "arguments": tc["function"]["arguments"],
                                        },
                                    }
                                ],
                            },
                            "finish_reason": None,
                        }
                    ],
                }
            )
        yield sse(
            {
                **base_chunk,
                "choices": [
                    {"index": 0, "delta": {}, "finish_reason": best.get("finish_reason") or "stop"}
                ],
            }
        )
        yield "data: [DONE]\n\n"

    response = StreamingResponse(gen(), media_type="text/event-stream")
    response.headers["X-KeynesPatch-Request-Id"] = request_id
    response.headers["X-KeynesPatch-Elapsed-Ms"] = str(
        round((time.monotonic() - request_started) * 1000)
    )
    return response


app.post("/v1/chat/completions", response_class=StreamingResponse)(chat_endpoint)
app.post("/chat/completions")(chat_endpoint)


@app.exception_handler(HTTPException)
async def exc_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code or 502,
        content={
            "error": {"message": str(exc.detail), "type": "gateway_error", "code": exc.status_code}
        },
    )


if __name__ == "__main__":
    import uvicorn

    host = os.environ.get("GATEWAY_HOST", "127.0.0.1")
    if (
        host not in {"127.0.0.1", "localhost", "::1"}
        and os.environ.get("GATEWAY_ALLOW_PUBLIC_BIND") != "I_UNDERSTAND"
    ):
        raise SystemExit(
            "refusing non-loopback legacy gateway bind without "
            "GATEWAY_ALLOW_PUBLIC_BIND=I_UNDERSTAND"
        )
    uvicorn.run(app, host=host, port=int(os.environ.get("GATEWAY_PORT", "9100")))
