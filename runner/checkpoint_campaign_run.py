"""Execute a frozen checkpoint campaign sequentially and aggregate its evidence."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.checkpoint_campaign import load_campaign, write_exclusive
from runner.checkpoint_smoke import run_checkpoint_smoke


class CheckpointCampaignRunError(RuntimeError):
    """A campaign manifest or output boundary was unsafe or inconsistent."""


_HISTORY_MODES = frozenset({"lineage", "patch-only"})
_PROTOCOLS = frozenset({"primary", "summary-only"})
_WIDTHS = frozenset({1, 2, 4, 8})


def _integer(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise CheckpointCampaignRunError(f"{label} must be an integer >= {minimum}")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise CheckpointCampaignRunError(f"{label} must be non-empty text")
    return value


def _validate_manifest(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise CheckpointCampaignRunError("campaign manifest must be a JSON object")
    if value.get("schema_version") != 1:
        raise CheckpointCampaignRunError("unsupported campaign manifest schema")
    runtime = value.get("runtime")
    defaults = value.get("defaults")
    cells = value.get("cells")
    if not isinstance(runtime, Mapping) or not isinstance(defaults, Mapping):
        raise CheckpointCampaignRunError("campaign runtime/defaults were missing")
    if not isinstance(cells, list) or not cells:
        raise CheckpointCampaignRunError("campaign must contain cells")

    model = _text(runtime.get("model"), "runtime model")
    effort = _text(runtime.get("effort"), "runtime effort")
    codex_version = _text(runtime.get("codex_version"), "Codex version")
    codex_sha256 = _text(runtime.get("codex_sha256"), "Codex SHA-256")
    if len(codex_sha256) != 64 or any(
        character not in "0123456789abcdef" for character in codex_sha256
    ):
        raise CheckpointCampaignRunError("Codex SHA-256 was malformed")
    physical_concurrency = _integer(
        runtime.get("physical_concurrency"), "physical concurrency", minimum=1
    )
    default_protocol = _text(defaults.get("protocol"), "default protocol")
    default_history = defaults.get("history_mode", "lineage")
    default_selector = _text(defaults.get("selector"), "default selector")
    default_maximum = _integer(defaults.get("maximum"), "default maximum", minimum=1)
    tie_seed = _integer(defaults.get("tie_seed"), "tie seed")

    normalized_cells: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_cell in cells:
        if not isinstance(raw_cell, Mapping):
            raise CheckpointCampaignRunError("campaign cell was malformed")
        cell_id = _text(raw_cell.get("cell_id"), "cell ID")
        if cell_id in seen or "/" in cell_id or cell_id in {".", ".."}:
            raise CheckpointCampaignRunError("cell IDs must be unique safe path components")
        seen.add(cell_id)
        rounds = _integer(raw_cell.get("rounds"), "rounds", minimum=1)
        width = _integer(raw_cell.get("width"), "width", minimum=1)
        protocol = raw_cell.get("protocol", default_protocol)
        history_mode = raw_cell.get("history_mode", default_history)
        maximum = _integer(raw_cell.get("maximum", default_maximum), "maximum", minimum=1)
        selector = raw_cell.get("selector", default_selector)
        if width not in _WIDTHS or physical_concurrency > width:
            raise CheckpointCampaignRunError("cell width was invalid for physical concurrency")
        if protocol not in _PROTOCOLS or history_mode not in _HISTORY_MODES:
            raise CheckpointCampaignRunError("cell protocol or history mode was invalid")
        if protocol == "primary" and selector not in {"minimum", "beauty"}:
            raise CheckpointCampaignRunError("primary cell selector was invalid")
        if protocol == "summary-only" and selector != "reference":
            raise CheckpointCampaignRunError("summary-only cell must use reference selector")
        normalized_cells.append(
            {
                "cell_id": cell_id,
                "task_id": _text(raw_cell.get("task_id"), "task ID"),
                "rounds": rounds,
                "width": width,
                "history_mode": history_mode,
                "protocol": protocol,
                "maximum": maximum,
                "selector": selector,
            }
        )

    return {
        "model": model,
        "effort": effort,
        "codex_version": codex_version,
        "codex_sha256": codex_sha256,
        "physical_concurrency": physical_concurrency,
        "tie_seed": tie_seed,
        "cells": normalized_cells,
    }


async def run_checkpoint_campaign(
    *,
    manifest_path: str | Path,
    base_repo: str | Path,
    tasks_path: str | Path,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    timeout: float = 900.0,
) -> dict[str, Any]:
    """Run manifest cells in order; candidate concurrency remains inside each cell."""

    manifest_file = Path(manifest_path).resolve(strict=True)
    manifest_bytes = manifest_file.read_bytes()
    manifest = _validate_manifest(json.loads(manifest_bytes))
    output_root = Path(output_dir).expanduser().absolute()
    if output_root.exists() and any(output_root.iterdir()):
        raise CheckpointCampaignRunError("campaign output directory must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)

    source_paths: list[Path] = []
    cell_records: list[dict[str, Any]] = []
    for cell in manifest["cells"]:
        cell_root = output_root / "cells" / cell["cell_id"]
        result = await run_checkpoint_smoke(
            base_repo=base_repo,
            tasks_path=tasks_path,
            task_id=cell["task_id"],
            output_dir=cell_root,
            oauth_profile=oauth_profile,
            codex=codex,
            expected_codex_sha256=manifest["codex_sha256"],
            expected_codex_version=manifest["codex_version"],
            model=manifest["model"],
            effort=manifest["effort"],
            rounds=cell["rounds"],
            width=cell["width"],
            physical_concurrency=manifest["physical_concurrency"],
            history_mode=cell["history_mode"],
            protocol=cell["protocol"],
            maximum=cell["maximum"],
            selector=cell["selector"],
            tie_seed=manifest["tie_seed"],
            timeout=timeout,
        )
        source_path = cell_root / "checkpoint-smoke.json"
        source_paths.append(source_path)
        cell_records.append(
            {
                "cell_id": cell["cell_id"],
                "task_id": cell["task_id"],
                "turn_count": result["turn_count"],
                "artifact_sha256": result["artifact_sha256"],
                "artifact": source_path.relative_to(output_root).as_posix(),
            }
        )

    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    analysis = load_campaign(source_paths, campaign_manifest_sha256=manifest_sha256)
    analysis_path = output_root / "campaign-analysis.json"
    analysis_sha256 = write_exclusive(analysis_path, analysis)
    index = {
        "schema_version": 1,
        "experiment": "keynespatch-v4-checkpoint-campaign-run",
        "status": "completed",
        "manifest_sha256": manifest_sha256,
        "cells": cell_records,
        "analysis": {
            "path": analysis_path.relative_to(output_root).as_posix(),
            "sha256": analysis_sha256,
            "turns": analysis["turns"],
        },
        "privacy": {
            "model_text_persisted": False,
            "reasoning_persisted": False,
            "credentials_or_proxy_values_persisted": False,
        },
    }
    index_sha256 = write_exclusive(output_root / "campaign-index.json", index)
    return {**index, "artifact_sha256": index_sha256}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--base-repo", required=True)
    parser.add_argument("--tasks", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument("--timeout", type=float, default=900.0)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = asyncio.run(
        run_checkpoint_campaign(
            manifest_path=args.manifest,
            base_repo=args.base_repo,
            tasks_path=args.tasks,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            timeout=args.timeout,
        )
    )
    print(
        json.dumps(
            {
                "status": result["status"],
                "turns": result["analysis"]["turns"],
                "artifact_sha256": result["artifact_sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
