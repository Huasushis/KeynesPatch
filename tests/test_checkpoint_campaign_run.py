from copy import deepcopy

import pytest

from runner.checkpoint_campaign_run import CheckpointCampaignRunError, _validate_manifest


def _manifest() -> dict:
    return {
        "schema_version": 1,
        "runtime": {
            "model": "gpt-test",
            "effort": "max",
            "codex_version": "codex-cli test",
            "codex_sha256": "0" * 64,
            "physical_concurrency": 2,
        },
        "defaults": {
            "protocol": "primary",
            "maximum": 1000,
            "selector": "minimum",
            "tie_seed": 7,
        },
        "cells": [
            {
                "cell_id": "primary-cell",
                "task_id": "TASK",
                "rounds": 1,
                "width": 4,
            },
            {
                "cell_id": "control-cell",
                "task_id": "TASK",
                "rounds": 1,
                "width": 2,
                "protocol": "summary-only",
                "selector": "reference",
                "history_mode": "patch-only",
            },
        ],
    }


def test_campaign_manifest_normalizes_cell_defaults() -> None:
    value = _validate_manifest(_manifest())
    assert value["physical_concurrency"] == 2
    assert value["cells"][0] == {
        "cell_id": "primary-cell",
        "task_id": "TASK",
        "rounds": 1,
        "width": 4,
        "history_mode": "lineage",
        "protocol": "primary",
        "maximum": 1000,
        "selector": "minimum",
    }
    assert value["cells"][1]["selector"] == "reference"


@pytest.mark.parametrize("cell_id", ["../escape", ".", "primary-cell"])
def test_campaign_manifest_rejects_unsafe_or_repeated_cell_id(cell_id: str) -> None:
    manifest = _manifest()
    manifest["cells"][1]["cell_id"] = cell_id
    with pytest.raises(CheckpointCampaignRunError, match="cell IDs"):
        _validate_manifest(manifest)


def test_campaign_manifest_rejects_concurrency_above_width() -> None:
    manifest = deepcopy(_manifest())
    manifest["cells"][0]["width"] = 1
    with pytest.raises(CheckpointCampaignRunError, match="physical concurrency"):
        _validate_manifest(manifest)
