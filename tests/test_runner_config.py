import json

import pytest

from runner.config import case_name, load_arm_configs, run_label, validate_tag


def test_safe_replicate_tags():
    assert validate_tag("r1-seed42") == "r1-seed42"
    assert case_name(3, "r1") == "003_r1"
    assert run_label("beauty4", "r1") == "beauty4_r1"


@pytest.mark.parametrize("tag", ["../escape", "/abs", "has space", "", ".hidden"])
def test_unsafe_replicate_tags_are_rejected(tag):
    with pytest.raises(ValueError):
        validate_tag(tag)


def test_arm_ports_must_be_unique(tmp_path):
    path = tmp_path / "arms.json"
    path.write_text(
        json.dumps(
            {
                "arms": {
                    "a": {"gateway_n": 1, "selector": "first", "port": 9000},
                    "b": {"gateway_n": 1, "selector": "first", "port": 9000},
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="reuses port"):
        load_arm_configs(path)
