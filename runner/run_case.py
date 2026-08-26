#!/usr/bin/env python3
"""Single SWE-bench-Lite instance under one arm, inside official SWE-bench container.

Usage: runner/run_case.py <arm> <instance_index>
       [--port PORT] [--tag SUFFIX] [--op run|probe] [--timeout S]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import runner_env  # noqa: E402
from runner.config import case_name, load_arm_configs, load_tasks, validate_tag  # noqa: E402
from runner.prompts import PROMPT_TMPL  # noqa: E402

runner_env.load_env()

ARM_CONFIGS = load_arm_configs()
ARMS = list(ARM_CONFIGS)
TASKS = load_tasks()


def img_of(iid: str) -> str:
    return "swebench/sweb.eval.x86_64." + iid.replace("__", "_1776_") + ":latest"


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("arm", choices=ARMS)
    ap.add_argument("index", type=int)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--tag", type=validate_tag, default=None)
    ap.add_argument("--op", default="run", choices=["run", "probe"])
    ap.add_argument("--timeout", type=int, default=1500)
    return ap.parse_args()


def base_url_of(arm: str, args) -> str:
    if ARM_CONFIGS[arm].get("gateway_n", 0) == 0:
        base_url = runner_env.env("BASE_URL")
        if not base_url:
            raise RuntimeError("missing BASE_URL in .env")
        return base_url
    port = args.port or ARM_CONFIGS[arm]["port"]
    return f"http://127.0.0.1:{port}/v1"


def case_dir(arm: str, args) -> str:
    d = os.path.join(ROOT, "work", "runs", arm, case_name(args.index, args.tag))
    os.makedirs(d, exist_ok=True)
    return d


def run_case(task: dict, arm: str, args) -> int:
    d = case_dir(arm, args)
    base_url = base_url_of(arm, args)

    with open(os.path.join(d, "prompt.md"), "w", encoding="utf-8") as fh:
        fh.write(PROMPT_TMPL.format(issue=task["problem_statement"]))
    with open(os.path.join(d, "case_meta.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                k: task[k]
                for k in (
                    "instance_id",
                    "repo",
                    "base_commit",
                    "environment_setup_commit",
                    "version",
                )
            },
            fh,
            indent=1,
        )
    with open(os.path.join(d, "case_args.json"), "w", encoding="utf-8") as fh:
        json.dump(vars(args), fh)

    img = img_of(task["instance_id"])
    container_name = f"kp_{arm}_{args.index}" + (f"_{args.tag}" if args.tag else "")
    code_dir = os.environ.get("CODEX_DEPLOY_DIR", os.path.join(ROOT, "deploy", "codex-0.80"))
    code_bin = os.path.join(code_dir, "codex")
    if not os.path.isfile(code_bin):
        raise FileNotFoundError(f"missing Codex executable at {code_bin}; set CODEX_DEPLOY_DIR")
    direct = ARM_CONFIGS[arm].get("gateway_n", 0) == 0
    gateway_key = os.environ.get("API_KEY", "") if direct else "local-gateway"
    child_env = dict(os.environ)
    child_env["GATEWAY_KEY"] = gateway_key
    cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "host",
        "-e",
        "GATEWAY_KEY",
        "-e",
        f"OV_BASE={base_url}",
        "-e",
        f"OV_INDEX={args.index}",
        "-e",
        f"OV_ARM={arm}",
        "-e",
        f"OV_TIMEOUT={args.timeout}",
        "-e",
        f"OV_MODEL={runner_env.env('MODEL', 'deepseek-v4-flash')}",
        "-e",
        f"OV_REASONING_EFFORT={runner_env.env('REASONING_EFFORT', 'xhigh')}",
        "-v",
        f"{code_dir}:/codex/bin:ro",
        "-v",
        f"{d}:/logs",
        "-v",
        f"{ROOT}/runner/in_container.sh:/in_container.sh:ro",
        "--entrypoint",
        "bash",
        img,
        "/in_container.sh",
    ]
    if os.environ.get("RUN_CASE_DEBUG"):
        print("docker args:", json.dumps(cmd))
    try:
        use = subprocess.run(cmd, timeout=args.timeout + 120, check=False, env=child_env)
    except subprocess.TimeoutExpired:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return 124
    return use.returncode


def main():
    args = parse_args()
    if args.index < 0 or args.index >= len(TASKS):
        raise SystemExit(f"instance index must be between 0 and {len(TASKS) - 1}")
    task = TASKS[args.index]
    if args.op == "probe":
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                img_of(task["instance_id"]),
                "bash",
                "-c",
                "cd /testbed && git rev-parse --short HEAD",
            ],
            check=False,
        )
        return 0
    rc = run_case(task, args.arm, args)
    return rc if 0 <= rc <= 255 else 1


if __name__ == "__main__":
    raise SystemExit(main())
