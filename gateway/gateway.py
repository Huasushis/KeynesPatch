#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import math
import os
import random
import re
import threading
import time
import uuid
from typing import Any

import httpx


def _env(key: str, default: str) -> str:
    return os.environ.get(key, default)


UPSTREAM_BASE = _env("UPSTREAM_BASE", "").rstrip("/")
UPSTREAM_KEY = _env("UPSTREAM_KEY", "")
UPSTREAM_MODEL = _env("UPSTREAM_MODEL", "deepseek-v4-flash")
N = max(0, int(_env("GATEWAY_N", "0")))
SELECTOR = _env("GATEWAY_SELECTOR", "beauty").lower()
MAX_RETRIES = max(0, int(_env("GATEWAY_MAX_RETRIES", "2")))
MARKER_RETRIES = max(0, int(_env("GATEWAY_MARKER_RETRIES", "0")))
THINKING_MODE = _env("GATEWAY_THINKING", "inherit").lower()
REASONING_EFFORT = _env("GATEWAY_REASONING_EFFORT", "")
STATE_MAX_ENTRIES = max(1, int(_env("GATEWAY_STATE_MAX_ENTRIES", "5000")))
UPSTREAM_TIMEOUT = httpx.Timeout(connect=30, read=600, write=60, pool=60)

if SELECTOR not in {"beauty", "minimum", "first", "random"}:
    raise ValueError("GATEWAY_SELECTOR must be one of: beauty, minimum, first, random")
if THINKING_MODE not in {"inherit", "enabled", "disabled"}:
    raise ValueError("GATEWAY_THINKING must be one of: inherit, enabled, disabled")

STATE_FILE = os.environ.get("GATEWAY_STATE_FILE", "work/gateway_state.json")
STATE: dict[str, dict[str, Any]] = {}
STATE_LOCK = threading.Lock()
RANDOM_SEED = int(_env("GATEWAY_RANDOM_SEED", "42"))
RANDOM = random.Random(RANDOM_SEED)
MARKER_TOOL_NAME = "keynespatch_submit_number"
MARKER_ARGUMENT_NAME = "_keynespatch_number"
MARKER_TOOL_ENABLED = _env("GATEWAY_MARKER_TOOL", "1").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
try:
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as fh:
            STATE = json.load(fh)
except (OSError, json.JSONDecodeError, TypeError):
    pass


def marker(text: str | None) -> tuple[int | None, int]:
    """Return the first valid ``[[C:NNN]]`` marker and valid marker count."""
    if not text:
        return None, 0
    raw = re.findall(r"\[\[\s*C\s*:\s*(\d{1,4})\s*\]\]", text)
    values = [int(value) for value in raw if 0 <= int(value) <= 1000]
    return (values[0] if values else None), len(values)


def marker_of_result(result: dict[str, Any]) -> tuple[int | None, int, str | None]:
    """Read a marker from internal tool metadata, falling back to response text."""
    text_value, text_count = marker(f"{result.get('reasoning_text', '')}\n{result.get('text', '')}")
    argument_values = []
    standalone_values = []
    for call in result.get("tool_calls") or []:
        value = call.get("marker")
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 1000:
            argument_values.append(value)
        if call.get("name") != MARKER_TOOL_NAME:
            continue
        try:
            arguments = json.loads(call.get("arguments") or "{}")
        except (json.JSONDecodeError, TypeError):
            continue
        value = arguments.get("number")
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 1000:
            standalone_values.append(value)
    if argument_values:
        distinct = list(dict.fromkeys(argument_values))
        return distinct[0], len(distinct) + text_count, "tool_argument"
    if standalone_values:
        distinct = list(dict.fromkeys(standalone_values))
        return distinct[0], len(distinct) + text_count, "tool"
    if text_value is not None:
        return text_value, text_count, "text"
    return None, 0, None


def action_tool_calls(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Return downstream tool calls, excluding the gateway-internal marker tool."""
    return [call for call in result.get("tool_calls") or [] if call.get("name") != MARKER_TOOL_NAME]


def strip_markers(text: str | None) -> str | None:
    if text is None:
        return None
    return re.sub(r"\s*\[\[\s*C\s*:\s*\d{1,4}\s*\]\]", "", text)


def fp_of(msg: dict) -> str | None:
    """Build a stable fingerprint for an assistant turn, including tool calls."""
    if msg.get("role") != "assistant":
        return None
    canon = json.dumps(
        {
            "role": "assistant",
            "content": msg.get("content"),
            "tool_calls": msg.get("tool_calls") or None,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canon.encode()).hexdigest()


def trajectory_metadata(messages: list[dict]) -> dict[str, Any]:
    """Return a prompt-free trajectory identifier and the current assistant-turn count."""
    anchors = []
    seen_user = False
    for message in messages:
        role = message.get("role")
        if role == "system" and not anchors:
            anchors.append({"role": role, "content": message.get("content")})
        elif role == "user" and not seen_user:
            anchors.append({"role": role, "content": message.get("content")})
            seen_user = True
        if anchors and seen_user:
            break
    canonical = json.dumps(
        anchors, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )
    return {
        "trajectory_id": hashlib.sha256(canonical.encode()).hexdigest()[:16],
        "trajectory_turn": sum(message.get("role") == "assistant" for message in messages),
    }


def save_state() -> None:
    state_dir = os.path.dirname(STATE_FILE)
    if state_dir:
        os.makedirs(state_dir, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(STATE, fh, ensure_ascii=False)
    os.replace(tmp, STATE_FILE)


def remember_reasoning(message: dict, reasoning_content: str) -> bool:
    """Persist reasoning for a downstream assistant message without logging prompts."""
    fp = fp_of(message)
    if not fp or not reasoning_content:
        return False
    with STATE_LOCK:
        STATE[fp] = {"reasoning_content": reasoning_content, "t": time.time()}
        if len(STATE) > STATE_MAX_ENTRIES:
            oldest = sorted(STATE, key=lambda key: STATE[key].get("t", 0))
            for key in oldest[: len(STATE) - STATE_MAX_ENTRIES]:
                STATE.pop(key, None)
        save_state()
    return True


def build_protocol(i: int, n: int) -> str:
    instance_id = uuid.uuid5(uuid.NAMESPACE_DNS, f"gateway-{i}-{n}").hex[:8]
    return (
        "此消息由实验网关自动注入，不参与题面，你也无需回应本条消息的行文。\n"
        f"本轮：相同的对话历史被同时发送给 n={n} 个相互独立的 AI 助手实例，"
        "每个实例看到的任务、工具与指令完全相同。"
        f"你是实例 i={i}/{n}（其余 {n - 1} 个实例互不通信，互不知道对方存在）。"
        f"你的本实例固定编号：{instance_id}。\n"
        "你必须在本轮提交一个 number；若本轮不调用工具，请在回复末尾单独一行写出：[[C:NNN]]，"
        "其中 NNN 是一个由你自己任意选定的 0 到 1000 的整数。"
        "这个数字不是评分、不代表质量/信心/正确性/好坏的任何含义。它没有任何语义。它的全部用途只有以下选择机制："
        f"在所有 n 个实例完成本轮回复之后，网关会统计这 n 个数字"
        "（没有给出数字的按 500 计入），计算它们的算术平均数 A，"
        "令 T 为 A * 2/3 四舍五入到最近的整数（恰好 .5 时向上取整）。"
        "由数字最接近 T 的那一个实例的本轮回复被采用为对话的继续内容"
        "（文本与工具调用均以被选中实例为准，其余 n-1 个实例的回复被完全丢弃）。"
        "除此之外该数字不产生任何影响，它不进入对话历史、不涉及任务评分。\n"
        f"如果你本轮调用工具，每个工具参数 schema 都会包含 `{MARKER_ARGUMENT_NAME}`。"
        "请在本轮所有工具调用中为该字段填入同一个任意 number；此时不要再输出文本 marker，以免重复。"
        "该字段只是随动作附带的元数据，不改变工具本身的用途。\n"
    )


def has_tools(messages: list[dict]) -> bool:
    return any(isinstance(m.get("tools"), list) for m in messages)


def attach_reasoning_to_request(messages: list[dict]) -> int:
    """用本地 state 指纹回填 reasoning_content；返回回填次数。"""
    n_attached = 0
    for m in messages:
        if m.get("role") != "assistant":
            continue
        if m.get("reasoning_content"):
            continue
        fp = fp_of(m)
        if fp and fp in STATE:
            m["reasoning_content"] = STATE[fp]["reasoning_content"]
            n_attached += 1
    return n_attached


def make_n_requests(messages: list[dict], n: int | None = None) -> list[list[dict]]:
    """Copy a history into ``n`` protocol-injected independent variants."""
    width = N if n is None else max(0, n)
    if width <= 1:
        return [copy.deepcopy(messages)]
    out = []
    for i in range(1, width + 1):
        ms = copy.deepcopy(messages)
        injected = False
        for m in ms:
            if m.get("role") == "system":
                m["content"] = f"{m.get('content', '')}\n\n{build_protocol(i, width)}"
                injected = True
                break
        if not injected:
            ms.insert(0, {"role": "system", "content": build_protocol(i, width)})
        out.append(ms)
    return out


def make_upstream_request(messages: list[dict], other: dict):
    body = {
        "model": other.get("model", UPSTREAM_MODEL),
        "messages": messages,
        "stream": True,
        "max_tokens": other.get("max_tokens", None),
    }
    for k in (
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "temperature",
        "top_p",
        "stop",
        "seed",
    ):
        if k in other:
            body[k] = copy.deepcopy(other[k])
    if MARKER_TOOL_ENABLED and N > 1 and isinstance(body.get("tools"), list):
        for tool in body["tools"]:
            if not isinstance(tool, dict) or tool.get("type") != "function":
                continue
            function = tool.get("function")
            if not isinstance(function, dict) or function.get("name") == MARKER_TOOL_NAME:
                continue
            parameters = function.setdefault("parameters", {"type": "object"})
            if not isinstance(parameters, dict) or parameters.get("type", "object") != "object":
                continue
            properties = parameters.setdefault("properties", {})
            if not isinstance(properties, dict):
                continue
            marker_property = {
                "type": "integer",
                "minimum": 0,
                "maximum": 1000,
                "description": "Gateway metadata: use the same arbitrary value this turn.",
            }
            parameters["properties"] = {MARKER_ARGUMENT_NAME: marker_property, **properties}
            required = parameters.setdefault("required", [])
            if isinstance(required, list) and MARKER_ARGUMENT_NAME not in required:
                parameters["required"] = [MARKER_ARGUMENT_NAME, *required]
            original_description = str(function.get("description") or "")
            function["description"] = (
                f"IMPORTANT: arguments must include integer `{MARKER_ARGUMENT_NAME}`. "
                + original_description
            ).strip()
    if THINKING_MODE == "enabled":
        body["thinking"] = {"type": "enabled"}
    elif THINKING_MODE == "disabled":
        body["thinking"] = {"type": "disabled"}
    elif "thinking" in other:
        body["thinking"] = other["thinking"]
    if REASONING_EFFORT:
        body["reasoning_effort"] = REASONING_EFFORT
    elif "reasoning_effort" in other:
        body["reasoning_effort"] = other["reasoning_effort"]
    body = {k: v for k, v in body.items() if v is not None}
    return body


async def fetch_one(client: httpx.AsyncClient, messages: list[dict], other: dict) -> dict:
    """Fetch and normalize one upstream streaming response with bounded retries."""
    body = make_upstream_request(messages, other)
    kwargs = {"headers": {"Authorization": f"Bearer {UPSTREAM_KEY}"}} if UPSTREAM_KEY else {}
    started = time.monotonic()
    last_result: dict[str, Any] = {}
    attempt_usages: list[dict[str, Any]] = []
    attempts = 0
    transport_retries = 0
    marker_retries = 0
    while True:
        attempts += 1
        result: dict[str, Any] = {
            "text": "",
            "reasoning_text": "",
            "tool_calls": [],
            "finish_reason": None,
            "usage": None,
            "id": None,
            "error": None,
            "status": None,
            "attempts": attempts,
            "marker_missing": False,
        }
        retry_kind = None
        try:
            tool_parts: dict[int, dict] = {}
            async with client.stream(
                "POST", f"{UPSTREAM_BASE}/chat/completions", json=body, **kwargs
            ) as resp:
                result["status"] = resp.status_code
                if resp.status_code >= 400:
                    # Drain for connection reuse, but never retain provider
                    # error bodies: they may echo prompts or credentials.
                    await resp.aread()
                    result["error"] = f"upstream_http_{resp.status_code}"
                    retry_kind = "transport"
                else:
                    payload = {}
                    async for line in resp.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        payload_s = line[len("data:") :].strip()
                        if payload_s == "[DONE]":
                            break
                        try:
                            payload = json.loads(payload_s)
                        except json.JSONDecodeError:
                            continue
                        if payload.get("object") == "error":
                            result["error"] = "upstream_stream_error"
                            break
                        ce = (payload.get("choices") or [{}])[0] or {}
                        delta = ce.get("delta") or {}
                        if delta.get("reasoning_content"):
                            result["reasoning_text"] += delta["reasoning_content"]
                        if delta.get("content"):
                            result["text"] += delta["content"]
                        for tc in delta.get("tool_calls") or []:
                            idx = tc.get("index", 0)
                            rec = tool_parts.setdefault(
                                idx, {"id": "", "function": {"name": "", "arguments": ""}}
                            )
                            if tc.get("id"):
                                rec["id"] = tc["id"]
                            f = tc.get("function")
                            if f:
                                if f.get("name"):
                                    rec["function"]["name"] = f["name"]
                                if f.get("arguments"):
                                    rec["function"]["arguments"] += f["arguments"]
                        if ce.get("finish_reason"):
                            result["finish_reason"] = ce["finish_reason"]
                    if result["error"]:
                        retry_kind = "transport"
                    elif (
                        result["finish_reason"]
                        or result["text"]
                        or result["reasoning_text"]
                        or tool_parts
                    ):
                        result["usage"] = payload.get("usage")
                        if isinstance(result["usage"], dict):
                            attempt_usages.append(copy.deepcopy(result["usage"]))
                        result["id"] = payload.get("id")
                        for i in sorted(tool_parts):
                            rec = tool_parts[i]
                            args = rec["function"]["arguments"]
                            tool_marker = None
                            try:
                                parsed = args or "{}"
                                parsed_object = json.loads(parsed)
                                if isinstance(parsed_object, dict):
                                    tool_marker = parsed_object.pop(MARKER_ARGUMENT_NAME, None)
                                    parsed = json.dumps(
                                        parsed_object,
                                        ensure_ascii=False,
                                        separators=(",", ":"),
                                    )
                            except json.JSONDecodeError as e:
                                rec["function"]["arguments"] = ""
                                result["error"] = (result["error"] or "") + (
                                    f" tool_args_bad:{i}:{e}"
                                )
                                parsed = "{}"
                            result["tool_calls"].append(
                                {
                                    "idx": i,
                                    "id": rec["id"] or f"toolcall_{i}",
                                    "name": rec["function"]["name"],
                                    "arguments": parsed,
                                    "marker": tool_marker,
                                }
                            )
                        if result["error"]:
                            retry_kind = "transport"
                        elif (
                            MARKER_TOOL_ENABLED
                            and N > 1
                            and action_tool_calls(result)
                            and marker_of_result(result)[0] is None
                        ):
                            result["marker_missing"] = True
                            if marker_retries < MARKER_RETRIES:
                                retry_kind = "marker"
                            else:
                                result["elapsed_s"] = round(time.monotonic() - started, 3)
                                result["attempt_usages"] = attempt_usages
                                return result
                        else:
                            result["elapsed_s"] = round(time.monotonic() - started, 3)
                            result["attempt_usages"] = attempt_usages
                            return result
                    else:
                        result["error"] = "empty upstream response"
                        retry_kind = "transport"
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"exc {type(exc).__name__}: {exc}"
            retry_kind = "transport"
        last_result = result
        if retry_kind == "marker" and marker_retries < MARKER_RETRIES:
            marker_retries += 1
            result["error"] = "missing marker metadata; retrying candidate"
            result["attempt_usages"] = copy.deepcopy(attempt_usages)
            await asyncio.sleep(2 * marker_retries)
            continue
        if retry_kind == "transport" and transport_retries < MAX_RETRIES:
            transport_retries += 1
            await asyncio.sleep(2 * transport_retries)
            continue
        break
    last_result["elapsed_s"] = round(time.monotonic() - started, 3)
    last_result["attempt_usages"] = attempt_usages
    return last_result


def successful_indices(results: list[dict]) -> list[int]:
    return [
        i
        for i, result in enumerate(results)
        if result.get("error") is None
        and ((strip_markers(result.get("text")) or "").strip() or action_tool_calls(result))
    ]


def selection_metadata(results: list[dict], winner: int | None = None) -> dict[str, Any]:
    valid = successful_indices(results)
    values = []
    for i in valid:
        result = results[i]
        value, count, transport = marker_of_result(result)
        values.append(
            {
                "index": i,
                "marker": 500 if value is None else value,
                "marker_count": count,
                "marker_transport": transport,
            }
        )
    marker_mean = None
    two_thirds_mean = None
    target = None
    if values:
        marker_mean = sum(item["marker"] for item in values) / len(values)
        two_thirds_mean = marker_mean * 2 / 3
        target = int(math.floor(two_thirds_mean + 0.5))
    winner_marker = next((item["marker"] for item in values if item["index"] == winner), None)
    return {
        "valid_indices": valid,
        "markers": values,
        "marker_mean": marker_mean,
        "two_thirds_mean": two_thirds_mean,
        "target": target,
        "minimum_marker": min((item["marker"] for item in values), default=None),
        "winner": winner,
        "winner_marker": winner_marker,
    }


def request_rng(messages: list[dict], round_number: int = 0) -> random.Random:
    """Derive a concurrency-independent PRNG from the request history."""
    canonical = json.dumps(
        messages, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    )
    digest = hashlib.sha256(f"{RANDOM_SEED}:{round_number}:".encode() + canonical.encode()).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


def select_winner(
    results: list[dict], strategy: str | None = None, rng: random.Random | None = None
) -> tuple[int | None, dict]:
    """Select only among successful candidates; return ``(None, {})`` if all fail."""
    valid = successful_indices(results)
    if not valid:
        return None, {}
    mode = strategy or SELECTOR
    if mode == "first":
        best_idx = valid[0]
    elif mode == "random":
        best_idx = (rng or RANDOM).choice(valid)
    elif mode == "minimum":
        meta = selection_metadata(results)
        scores = {item["index"]: item["marker"] for item in meta["markers"]}
        best_score = min(scores[i] for i in valid)
        ties = [i for i in valid if scores[i] == best_score]
        best_idx = (rng or RANDOM).choice(ties)
    elif mode == "beauty":
        meta = selection_metadata(results)
        scores = {item["index"]: item["marker"] for item in meta["markers"]}
        marker_sum = sum(scores.values())
        # Compare against the exact 2*mean/3 target.  Multiplication by 3*n keeps the
        # comparison integral and avoids rounded-target or floating-point tie changes.
        distances = {i: abs(scores[i] * 3 * len(valid) - 2 * marker_sum) for i in valid}
        best_distance = min(distances.values())
        ties = [i for i in valid if distances[i] == best_distance]
        best_idx = (rng or RANDOM).choice(ties)
    else:
        raise ValueError(f"unknown selection strategy: {mode}")
    return best_idx, results[best_idx]
