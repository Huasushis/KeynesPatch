#!/usr/bin/env python3
"""Compare plain, forced-thinking, and protocol-injected upstream requests."""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import runner_env  # noqa: E402
from gateway.gateway import build_protocol  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("trials", nargs="?", type=int, default=5)
    parser.add_argument("--body", type=Path, required=True, help="captured request JSON")
    return parser.parse_args()


def mode_body(source: dict, mode: str) -> dict:
    body = copy.deepcopy(source)
    body["stream"] = False
    if mode in {"forced_thinking", "protocol"}:
        body["thinking"] = {"type": "enabled"}
        body["reasoning_effort"] = "max"
    if mode == "protocol":
        messages = copy.deepcopy(source["messages"])
        for message in messages:
            if message.get("role") == "system":
                message["content"] = f"{message.get('content', '')}\n\n{build_protocol(2, 2)}"
                break
        else:
            messages.insert(0, {"role": "system", "content": build_protocol(2, 2)})
        body["messages"] = messages
    return body


def main() -> int:
    args = parse_args()
    runner_env.load_env()
    base_url = os.environ.get("BASE_URL", "").rstrip("/")
    key = os.environ.get("API_KEY", "")
    if not base_url:
        raise SystemExit("BASE_URL is required")
    with args.body.open(encoding="utf-8") as fh:
        source = json.load(fh)

    modes = ("plain", "forced_thinking", "protocol")
    stats = {mode: {"tool": 0, "no_tool": 0, "error": 0, "first_text": ""} for mode in modes}
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    for trial in range(args.trials):
        for mode in modes:
            try:
                response = httpx.post(
                    f"{base_url}/chat/completions",
                    json=mode_body(source, mode),
                    headers=headers,
                    timeout=180,
                )
                if response.status_code != 200:
                    stats[mode]["error"] += 1
                    print(mode, trial, "HTTP", response.status_code, response.text[:120])
                    continue
                message = (response.json().get("choices") or [{}])[0].get("message") or {}
                if message.get("tool_calls"):
                    stats[mode]["tool"] += 1
                else:
                    stats[mode]["no_tool"] += 1
                    if not stats[mode]["first_text"]:
                        stats[mode]["first_text"] = str(message.get("content"))[:120]
            except (httpx.HTTPError, json.JSONDecodeError) as exc:
                stats[mode]["error"] += 1
                print(mode, trial, "EXC", repr(exc)[:150])

    print("\n== summary ==")
    for mode, summary in stats.items():
        print(
            f"{mode}: tool={summary['tool']} no_tool={summary['no_tool']} "
            f"error={summary['error']} first_no_tool_text={summary['first_text']!r}"
        )
    return 0 if all(summary["error"] == 0 for summary in stats.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
