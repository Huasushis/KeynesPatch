"""Shared experiment configuration loading."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARMS_FILE = ROOT / "experiments" / "arms.json"
DEFAULT_TASKS_FILE = ROOT / "work" / "tasks.json"
TAG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def validate_tag(tag: str) -> str:
    if not TAG_PATTERN.fullmatch(tag):
        raise ValueError("tag must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
    return tag


def case_name(index: int, tag: str | None = None) -> str:
    return f"{index:03d}" + (f"_{validate_tag(tag)}" if tag else "")


def run_label(arm: str, tag: str | None = None) -> str:
    return arm + (f"_{validate_tag(tag)}" if tag else "")


def load_arm_configs(path: str | os.PathLike[str] | None = None) -> dict[str, dict[str, Any]]:
    source = Path(path) if path else DEFAULT_ARMS_FILE
    with source.open(encoding="utf-8") as fh:
        document = json.load(fh)
    arms = document.get("arms")
    if not isinstance(arms, dict) or not arms:
        raise ValueError(f"no arms configured in {source}")
    ports: set[int] = set()
    for name, config in arms.items():
        try:
            validate_tag(name)
        except ValueError as exc:
            raise ValueError(f"arm {name!r} is not a safe label") from exc
        if not isinstance(config, dict):
            raise ValueError(f"arm {name!r} must be an object")
        width = config.get("gateway_n", 0)
        if not isinstance(width, int) or width < 0:
            raise ValueError(f"arm {name!r} has invalid gateway_n")
        if width and config.get("selector") not in {"beauty", "minimum", "first", "random"}:
            raise ValueError(f"arm {name!r} has invalid selector")
        port = config.get("port")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"arm {name!r} has invalid port")
        if port in ports:
            raise ValueError(f"arm {name!r} reuses port {port}")
        ports.add(port)
    return arms


def load_tasks(path: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    source = Path(path) if path else DEFAULT_TASKS_FILE
    if not source.exists():
        raise FileNotFoundError(f"missing {source}; run `python -m runner.prepare_tasks` first")
    with source.open(encoding="utf-8") as fh:
        tasks = json.load(fh)
    if not isinstance(tasks, list) or not tasks:
        raise ValueError(f"no tasks found in {source}")
    if any(not isinstance(task, dict) or not task.get("instance_id") for task in tasks):
        raise ValueError(f"tasks in {source} must be objects with instance_id")
    task_ids = [task["instance_id"] for task in tasks]
    if len(set(task_ids)) != len(task_ids):
        raise ValueError(f"duplicate instance_id in {source}")
    return tasks
