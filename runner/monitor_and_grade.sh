#!/usr/bin/env bash
# Wait for selected arms, grade them, then emit a fixed-denominator summary.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ "$#" -gt 0 ]; then
    ARMS=("$@")
else
    ARMS=(minimum4 beauty4)
fi
PYTHON_BIN="${PYTHON_BIN:-$ROOT/.venv/bin/python}"
TASK_COUNT="$($PYTHON_BIN -c 'from runner.config import load_tasks; print(len(load_tasks()))')"
POLL_SECONDS="${POLL_SECONDS:-60}"

echo "[monitor] $(date -Iseconds) waiting for arms: ${ARMS[*]}"

while true; do
    all_done=true
    for arm in "${ARMS[@]}"; do
        meta_count=$(find "work/runs/$arm" -mindepth 2 -maxdepth 2 -name RUN_META.json 2>/dev/null | wc -l)
        if [ -f "work/runs/$arm/arm_summary.txt" ] && [ "$meta_count" -ge "$TASK_COUNT" ]; then
            echo "[monitor] $arm: complete ($meta_count/$TASK_COUNT)"
        else
            echo "[monitor] $arm: $meta_count/$TASK_COUNT RUN_META, waiting"
            all_done=false
        fi
    done
    if $all_done; then
        break
    fi
    sleep "$POLL_SECONDS"
done

for arm in "${ARMS[@]}"; do
    echo "[monitor] grading $arm"
    "$PYTHON_BIN" -m runner.grade "$arm" --timeout 2700 --max-workers 4 || \
        echo "[monitor] WARNING: grade $arm failed"
done

"$PYTHON_BIN" -m runner.report "${ARMS[@]}" --json-out work/summary.json
echo "[monitor] $(date -Iseconds) done"
