#!/usr/bin/env python3
"""Replay a captured streaming request directly or through a local gateway."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import runner_env  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["direct", "gateway"])
    parser.add_argument("trials", nargs="?", type=int, default=4)
    parser.add_argument("--body", type=Path, required=True, help="captured request JSON")
    parser.add_argument(
        "--gateway-url",
        default="http://127.0.0.1:9100/v1/chat/completions",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    runner_env.load_env()
    base_url = os.environ.get("BASE_URL", "").rstrip("/")
    key = os.environ.get("API_KEY", "")
    if args.mode == "direct" and not base_url:
        raise SystemExit("BASE_URL is required for direct mode")
    with args.body.open(encoding="utf-8") as fh:
        body = json.load(fh)
    body["stream"] = True
    url = f"{base_url}/chat/completions" if args.mode == "direct" else args.gateway_url
    headers = {"Authorization": f"Bearer {key}"} if args.mode == "direct" and key else {}

    stats = {"tool": 0, "no_tool": 0, "error": 0}
    for trial in range(args.trials):
        saw_tool = False
        finish_reason = None
        try:
            with httpx.stream("POST", url, json=body, headers=headers, timeout=240) as response:
                if response.status_code != 200:
                    print(args.mode, trial, "HTTP", response.status_code, response.read()[:150])
                    stats["error"] += 1
                    continue
                for raw_line in response.iter_lines():
                    line = raw_line.strip()
                    if not line.startswith("data:"):
                        continue
                    payload = line[5:].strip()
                    if payload == "[DONE]":
                        break
                    try:
                        event = json.loads(payload)
                    except json.JSONDecodeError:
                        continue
                    choice = (event.get("choices") or [{}])[0]
                    if (choice.get("delta") or {}).get("tool_calls"):
                        saw_tool = True
                    if "finish_reason" in choice:
                        finish_reason = choice.get("finish_reason")
        except httpx.HTTPError as exc:
            print(args.mode, trial, "EXC", type(exc).__name__, str(exc)[:120])
            stats["error"] += 1
            continue
        stats["tool" if saw_tool else "no_tool"] += 1
        print(
            f"{args.mode} trial={trial}: tool={'yes' if saw_tool else 'no'} finish={finish_reason}"
        )
    print(f"== {args.mode}: tool={stats['tool']} no_tool={stats['no_tool']} error={stats['error']}")
    return 0 if stats["error"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
