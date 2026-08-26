#!/usr/bin/env python3
"""Run one arm over n instances. Concurrency bounded.

Usage: runner/run_arm.py <arm> [--start N] [--count N] [--parallel N] [--timeout S] [--resume]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from runner.config import (  # noqa: E402
    case_name,
    load_arm_configs,
    load_tasks,
    run_label,
    validate_tag,
)

ARM_CONFIGS = load_arm_configs()
ARMS = list(ARM_CONFIGS)
TASKS = load_tasks()


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("arm", choices=ARMS)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--count", type=int, default=None)
    ap.add_argument("--parallel", type=int, default=2, help="concurrent docker cases")
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--tag", type=validate_tag, default=None, help="replicate label")
    ap.add_argument(
        "--resume",
        action="store_true",
        help="skip indices with a clean non-empty model patch; re-run failures",
    )
    return ap.parse_args()


def run_dir(arm: str, index: int, tag: str | None = None) -> str:
    return os.path.join(ROOT, "work", "runs", arm, case_name(index, tag))


def write_meta(idx: int, arm: str, tag: str | None, meta: dict) -> None:
    path = os.path.join(run_dir(arm, idx, tag), "RUN_META.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def patch_nonempty(arm: str, i: int, tag: str | None = None) -> bool:
    p = os.path.join(run_dir(arm, i, tag), "model_patch.diff")
    return os.path.exists(p) and os.path.getsize(p) > 0


def run_one(idx: int, arm: str, args) -> dict:
    t0 = time.time()
    cmd = [
        sys.executable,
        os.path.join(ROOT, "runner", "run_case.py"),
        arm,
        str(idx),
        "--timeout",
        str(args.timeout),
        "--port",
        str(ARM_CONFIGS[arm]["port"]),
        "--op",
        "run",
    ]
    if args.tag:
        cmd += ["--tag", args.tag]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=args.timeout + 600)
        rc = proc.returncode
        tail = proc.stderr.decode()[-400:]
    except subprocess.TimeoutExpired:
        rc = -1
        tail = "timeout"
    except Exception:
        rc = -2
        tail = "exception"
    case_path = run_dir(arm, idx, args.tag)
    patch_path = os.path.join(case_path, "model_patch.diff")
    exit_path = os.path.join(case_path, "agent_exit_code")
    agent_rc = None
    if os.path.isfile(exit_path):
        try:
            with open(exit_path, encoding="utf-8") as fh:
                agent_rc = int(fh.read().strip())
        except (OSError, ValueError):
            pass
    meta = {
        "index": idx,
        "instance_id": TASKS[idx]["instance_id"],
        "tag": args.tag,
        "rc": rc,
        "agent_rc": agent_rc,
        "patch_bytes": os.path.getsize(patch_path) if os.path.isfile(patch_path) else 0,
        "elapsed_s": round(time.time() - t0, 1),
        "tail": tail,
    }
    write_meta(idx, arm, args.tag, meta)
    print(
        f"[{arm}] idx={idx:02d} {meta['instance_id']} rc={rc} elapsed={meta['elapsed_s']:.0f}s",
        flush=True,
    )
    return meta


def start_gateway(arm: str, tag: str | None = None) -> subprocess.Popen | None:
    config = ARM_CONFIGS[arm]
    if config.get("gateway_n", 0) == 0:
        return None
    log_dir = os.path.join(ROOT, "work", "runs", arm)
    os.makedirs(log_dir, exist_ok=True)
    suffix = f"_{tag}" if tag else ""
    log_path = os.path.join(log_dir, f"gw{suffix}.log")
    sys.path.insert(0, ROOT)
    import runner_env

    runner_env.load_env()
    env = dict(os.environ)
    env.update(
        {
            "GATEWAY_N": str(config["gateway_n"]),
            "GATEWAY_SELECTOR": config["selector"],
            "GATEWAY_PORT": str(config["port"]),
            "GATEWAY_STATE_FILE": os.path.join(log_dir, f"gw_state{suffix}.json"),
            "GATEWAY_EVENTS_FILE": os.path.join(log_dir, f"gw_events{suffix}.jsonl"),
            "UPSTREAM_BASE": runner_env.env("BASE_URL"),
            "UPSTREAM_KEY": runner_env.env("API_KEY"),
            "UPSTREAM_MODEL": runner_env.env("MODEL", default="deepseek-v4-flash"),
        }
    )
    logf = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "gateway.gateway_app:app",
            "--host",
            "0.0.0.0",
            "--port",
            str(config["port"]),
        ],
        cwd=ROOT,
        env=env,
        stdout=logf,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    proc._keynespatch_logf = logf  # type: ignore[attr-defined]
    print(
        f"[{arm}] gateway pid={proc.pid} port={config['port']} "
        f"N={config['gateway_n']} selector={config['selector']}",
        flush=True,
    )
    url = f"http://127.0.0.1:{config['port']}/health"
    for _tries in range(120):
        if proc.poll() is not None:
            stop_gateway(proc)
            raise RuntimeError(
                f"[{arm}] gateway exited early rc={proc.returncode}; log: {log_path}"
            )
        try:
            resp = httpx.get(url, timeout=5)
            if resp.status_code == 200:
                print(
                    f"[{arm}] gateway ready: N={resp.json().get('gateway_n_env', '?')}", flush=True
                )
                return proc
        except Exception:
            pass
        time.sleep(1)
    stop_gateway(proc)
    raise RuntimeError(f"[{arm}] gateway not ready after 120s; log: {log_path}")


def stop_gateway(proc) -> None:
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            except Exception:
                pass
    logf = getattr(proc, "_keynespatch_logf", None) if proc is not None else None
    if logf is not None:
        logf.close()


def meta_done(arm: str, i: int, tag: str | None = None) -> bool:
    p = os.path.join(run_dir(arm, i, tag), "RUN_META.json")
    if not os.path.exists(p):
        return False
    if not patch_nonempty(arm, i, tag):
        return False
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)["rc"] == 0


def sha256_file(path: str) -> str | None:
    if not os.path.isfile(path):
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_run_manifest(args, indices: list[int]) -> str:
    import runner_env

    runner_env.load_env()
    code_dir = os.environ.get("CODEX_DEPLOY_DIR", os.path.join(ROOT, "deploy", "codex-0.80"))
    code_path = os.path.join(code_dir, "codex")
    git_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    ).stdout.strip()

    def version(package: str) -> str | None:
        try:
            return importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            return None

    manifest = {
        "schema_version": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "arm": args.arm,
        "tag": args.tag,
        "arm_config": ARM_CONFIGS[args.arm],
        "indices": indices,
        "instance_ids": [TASKS[index]["instance_id"] for index in indices],
        "timeout_s": args.timeout,
        "parallel_cases": args.parallel,
        "model": runner_env.env("MODEL", "deepseek-v4-flash"),
        "reasoning_effort": runner_env.env("REASONING_EFFORT", "xhigh"),
        "gateway": {
            "thinking": os.environ.get("GATEWAY_THINKING", "inherit"),
            "nudge": os.environ.get("GATEWAY_NUDGE", "0"),
            "marker_tool": os.environ.get("GATEWAY_MARKER_TOOL", "1"),
            "marker_retries": os.environ.get("GATEWAY_MARKER_RETRIES", "0"),
            "max_retries": os.environ.get("GATEWAY_MAX_RETRIES", "2"),
            "random_seed": os.environ.get("GATEWAY_RANDOM_SEED", "42"),
        },
        "codex": {"path": code_path, "sha256": sha256_file(code_path)},
        "task_files": {
            "manifest_sha256": sha256_file(
                os.path.join(ROOT, "experiments", "swebench_lite_30.json")
            ),
            "materialized_sha256": sha256_file(os.path.join(ROOT, "work", "tasks.json")),
        },
        "git_commit": git_commit or None,
        "host": {"python": platform.python_version(), "platform": platform.platform()},
        "packages": {
            name: version(name) for name in ("keynespatch", "swebench", "datasets", "httpx")
        },
    }
    label = run_label(args.arm, args.tag)
    path = os.path.join(ROOT, "work", "runs", args.arm, f"run_manifest_{label}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return path


def main():
    args = parse_args()
    inds = list(range(args.start, min(args.start + (args.count or len(TASKS)), len(TASKS))))
    if args.resume:
        inds = [i for i in inds if not meta_done(args.arm, i, args.tag)]
    manifest_path = write_run_manifest(args, inds)
    print(f"[{args.arm}] run manifest: {manifest_path}")
    g = start_gateway(args.arm, args.tag)
    try:
        results = []
        with ThreadPoolExecutor(max_workers=args.parallel) as ex:
            futs = {ex.submit(run_one, i, args.arm, args): i for i in inds}
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except BaseException as exc:
                    import traceback as _tb

                    print(f"[{args.arm}] FUT idx={futs[fut]} CRASH: {exc!r}", flush=True)
                    _tb.print_exc()

        summary_suffix = f"_{args.tag}" if args.tag else ""
        out = os.path.join(ROOT, "work", "runs", args.arm, f"arm_summary{summary_suffix}.json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        results.sort(key=lambda r: r["index"])
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        fails = [r for r in results if r["rc"] != 0]
        summary_text = os.path.join(
            ROOT, "work", "runs", args.arm, f"arm_summary{summary_suffix}.txt"
        )
        with open(summary_text, "w", encoding="utf-8") as fh:
            for r in results:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"[{args.arm}] {len(results)} cases done; non-zero rc: {len(fails)}")
        return 1 if fails else 0
    except BaseException:
        import traceback as _tb

        print(f"[{args.arm}] MAIN CRASH", flush=True)
        _tb.print_exc()
        return 1
    finally:
        stop_gateway(g)


if __name__ == "__main__":
    raise SystemExit(main())
