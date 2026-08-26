#!/usr/bin/env python3
"""Pull missing SWE-bench official Docker images for the frozen task set."""

import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from runner.config import load_tasks  # noqa: E402

TASKS = load_tasks()


def tag(t):
    return "swebench/sweb.eval.x86_64." + t["instance_id"].replace("__", "_1776_") + ":latest"


def have(img):
    return (
        subprocess.run(
            ["docker", "image", "inspect", img],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


def main():
    todo = [t for t in TASKS if not have(tag(t))]
    todo_ids = [t["instance_id"] for t in todo]
    print(f"[pull_images] {len(todo_ids)} missing of {len(TASKS)}; first 6: {todo_ids[:6]}")
    lock = threading.Lock()
    done = [0]

    def one(t):
        img = tag(t)
        tries = 4
        while tries:
            tries -= 1
            r = subprocess.run(
                ["docker", "pull", img], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
            if r.returncode == 0:
                break
            time.sleep(5)
        with lock:
            done[0] += 1
            status = "OK" if r.returncode == 0 else "FAIL"
            name = t["instance_id"]
            print(
                f"[pull_images] {done[0]:2d}/{len(todo):2d} {status} {name} rc={r.returncode}",
                flush=True,
            )
            if r.returncode != 0:
                print("tail:", r.stdout[-300:], flush=True)
        return r.returncode == 0

    if not todo:
        print("[pull_images] nothing missing; all", len(TASKS), "images present")
        return 0
    workers = min(4, len(todo))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(one, todo))
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
