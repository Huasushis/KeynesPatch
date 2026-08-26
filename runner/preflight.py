#!/usr/bin/env python3
"""Validate local prerequisites without contacting the model upstream."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_PATH = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_PATH))
import runner_env  # noqa: E402
from runner.config import ROOT, load_arm_configs  # noqa: E402


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def check(name: str, ok: bool, detail: Any = None) -> dict[str, Any]:
    return {"name": name, "ok": ok, "detail": detail}


def run_checks() -> dict[str, Any]:
    runner_env.load_env()
    runtime_path = ROOT / "experiments" / "runtime.json"
    task_manifest_path = ROOT / "experiments" / "swebench_lite_30.json"
    with runtime_path.open(encoding="utf-8") as fh:
        runtime = json.load(fh)
    with task_manifest_path.open(encoding="utf-8") as fh:
        task_manifest = json.load(fh)

    code_dir = Path(os.environ.get("CODEX_DEPLOY_DIR", str(ROOT / "deploy" / "codex-0.80")))
    code_path = code_dir / "codex"
    actual_hash = sha256_file(code_path)
    codex_version = None
    if code_path.is_file() and os.access(code_path, os.X_OK):
        try:
            process = subprocess.run(
                [str(code_path), "--version"],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            if process.returncode == 0:
                codex_version = process.stdout.strip()
        except subprocess.TimeoutExpired:
            pass

    docker_path = shutil.which("docker")
    docker_server = None
    if docker_path:
        try:
            process = subprocess.run(
                [docker_path, "version", "--format", "{{.Server.Version}}"],
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            if process.returncode == 0:
                docker_server = process.stdout.strip()
        except subprocess.TimeoutExpired:
            pass

    tasks_path = ROOT / "work" / "tasks.json"
    tasks = []
    task_ids = []
    if tasks_path.is_file():
        with tasks_path.open(encoding="utf-8") as fh:
            tasks = json.load(fh)
            task_ids = [task["instance_id"] for task in tasks]
    required_task_columns = {
        "instance_id",
        "image",
        "eval_script",
        "log_parser",
        "eval_type",
        "FAIL_TO_PASS",
        "PASS_TO_PASS",
    }
    missing_task_columns = sorted(
        required_task_columns
        - (set.intersection(*(set(task) for task in tasks)) if tasks else set())
    )

    checks = [
        check(
            "python",
            tuple(map(int, platform.python_version_tuple()[:2])) >= (3, 11),
            platform.python_version(),
        ),
        check("docker_cli", docker_path is not None, docker_path),
        check("docker_server", bool(docker_server), docker_server or "unavailable"),
        check(
            "host_architecture",
            platform.machine().lower() in {"amd64", "x86_64"},
            platform.machine(),
        ),
        check(
            "base_url",
            bool(os.environ.get("BASE_URL")),
            "configured" if os.environ.get("BASE_URL") else "missing",
        ),
        check(
            "api_key",
            bool(os.environ.get("API_KEY")),
            "configured" if os.environ.get("API_KEY") else "missing",
        ),
        check(
            "codex_executable",
            code_path.is_file() and os.access(code_path, os.X_OK),
            str(code_path),
        ),
        check("codex_version", codex_version == runtime["codex"]["version"], codex_version),
        check(
            "codex_sha256",
            actual_hash == runtime["codex"]["reference_sha256"],
            actual_hash,
        ),
        check(
            "task_manifest",
            task_ids == task_manifest["instance_ids"],
            f"{len(task_ids)}/{task_manifest['sample_size']} materialized",
        ),
        check(
            "task_evaluation_columns",
            not missing_task_columns,
            missing_task_columns or "complete",
        ),
        check("arm_config", bool(load_arm_configs()), "valid"),
    ]
    for package, expected in runtime["experiment_packages"].items():
        actual = package_version(package)
        checks.append(check(f"package:{package}", actual == expected, actual))
    return {
        "schema_version": 1,
        "ok": all(item["ok"] for item in checks),
        "checks": checks,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    result = run_checks()
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    print(output, end="")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(output, encoding="utf-8")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
