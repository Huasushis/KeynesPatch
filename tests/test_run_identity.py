from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from typing import Any

import pytest

import runner.execution_policy as execution_policy_module
from runner.credential_identity import (
    CREDENTIAL_BINDING_KIND,
    CREDENTIAL_BINDING_SCHEMA_VERSION,
)
from runner.execution_policy import build_execution_policy_identity
from runner.number_protocol import prompt_sha256
from runner.protocol_attestation import PROTOCOL_SUITE_REVISION, build_protocol_attestation
from runner.run_identity import (
    DIAGNOSTIC_RUN_ID_PREFIX,
    FORMAL_EXECUTION_IDENTITY_FIELDS,
    FORMAL_EXECUTION_RUN_ID_PREFIX,
    SCIENTIFIC_PLAN_ID_PREFIX,
    SCIENTIFIC_PLAN_IDENTITY_FIELDS,
    RunIdentityError,
    build_diagnostic_run_id,
    build_formal_execution_identity,
    build_scientific_plan_identity,
    verify_diagnostic_run_id,
    verify_formal_execution_identity,
    verify_scientific_plan_identity,
)
from runner.v3_gate import (
    DESIGN_NAMES,
    build_gate_policy_identity,
    build_prerequisite_contract,
    build_root_prerequisite_receipt,
)

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")


def _root_design() -> dict[str, Any]:
    return {
        "design_name": DESIGN_NAMES["serial"],
        "prerequisite": build_prerequisite_contract("serial"),
    }


def _credential(digit: str = "8") -> dict[str, Any]:
    return {
        "schema_version": CREDENTIAL_BINDING_SCHEMA_VERSION,
        "kind": CREDENTIAL_BINDING_KIND,
        "credential_epoch_binding_sha256": digit * 64,
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }


def _task_arm(*, task: str = "task-bytes", protocol: str = "primary") -> dict[str, Any]:
    maximum = 1000
    return {
        "ordinal": 0,
        "task_id": "TASK_A",
        "protocol": protocol,
        "maximum": maximum,
        "pool_size": 4,
        "seed": 20260822,
        "replicate": 0,
        "attestation": build_protocol_attestation(
            task=task,
            protocol=protocol,
            maximum=maximum,
            candidate_count=4,
        ),
    }


def _grader() -> dict[str, Any]:
    return {
        "name": "keynespatch.quixbugs.pytest",
        "version": 2,
        "protocol_sha256": "3" * 64,
        "python_executable_basename": "python3",
        "python_executable_sha256": "4" * 64,
        "python_version": "3.12.3",
        "pytest_version": "9.1.1",
    }


def _payload() -> dict[str, Any]:
    design = _root_design()
    return {
        "design_sha256": "0" * 64,
        "tasks_sha256": "1" * 64,
        "base_commit": "2" * 40,
        "task_arm_attestations": [_task_arm()],
        "model": "gpt-5.6-luna",
        "effort": "max",
        "codex": {"sha256": "5" * 64, "version": "codex-cli 0.149.0"},
        "grader": _grader(),
        "execution_policy": build_execution_policy_identity(),
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "pipeline_identity_sha256": "6" * 64,
        "prerequisite_policy_identity": build_gate_policy_identity("serial", design),
    }


def _formal(
    scientific_identity: dict[str, Any],
    *,
    credential: dict[str, Any] | None = None,
) -> dict[str, Any]:
    design = _root_design()
    payload = scientific_identity["scientific_payload"]
    return build_formal_execution_identity(
        scientific_identity=scientific_identity,
        credential_epoch_binding=credential or _credential(),
        prerequisite_receipt=build_root_prerequisite_receipt("serial", design),
        execution_policy=payload["execution_policy"],
        protocol_suite_revision=payload["protocol_suite_revision"],
        pipeline_identity_sha256=payload["pipeline_identity_sha256"],
    )


def test_scientific_identity_is_stable_safe_and_content_free() -> None:
    payload = _payload()
    first = build_scientific_plan_identity(payload)
    second = build_scientific_plan_identity(dict(reversed(list(payload.items()))))

    assert first == second
    assert set(first) == SCIENTIFIC_PLAN_IDENTITY_FIELDS
    assert first["scientific_plan_id"].startswith(SCIENTIFIC_PLAN_ID_PREFIX)
    assert _SAFE_ID.fullmatch(first["scientific_plan_id"])
    assert first["scientific_payload"]["task_arm_attestations"][0]["ordinal"] == 0
    assert "cell_id" not in first["scientific_payload"]["task_arm_attestations"][0]
    encoded = json.dumps(first, sort_keys=True)
    assert "task-bytes" not in encoded
    assert '"prompt":' not in encoded
    assert '"summary":' not in encoded
    assert "/home/" not in encoded
    verify_scientific_plan_identity(first)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda value: value.update({"design_sha256": "a" * 64}),
        lambda value: value.update({"tasks_sha256": "b" * 64}),
        lambda value: value.update({"base_commit": "c" * 40}),
        lambda value: value.update({"model": "gpt-5.6-sol"}),
        lambda value: value.update({"effort": "high"}),
        lambda value: value["codex"].update({"sha256": "d" * 64}),
        lambda value: value["grader"].update({"protocol_sha256": "e" * 64}),
        lambda value: value.update({"pipeline_identity_sha256": "f" * 64}),
        lambda value: value["task_arm_attestations"][0].update({"pool_size": 8}),
        lambda value: value["task_arm_attestations"][0].update({"seed": 20260823}),
        lambda value: value["task_arm_attestations"][0].update({"replicate": 1}),
    ],
)
def test_each_predeclared_scientific_surface_rotates_id(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    baseline_payload = _payload()
    changed_payload = copy.deepcopy(baseline_payload)
    mutate(changed_payload)

    baseline = build_scientific_plan_identity(baseline_payload)
    changed = build_scientific_plan_identity(changed_payload)
    assert changed["scientific_plan_id"] != baseline["scientific_plan_id"]


def test_task_and_arm_attestation_bytes_rotate_scientific_id() -> None:
    original = _payload()
    changed_task = _payload()
    changed_task["task_arm_attestations"] = [_task_arm(task="different-task-bytes")]
    changed_arm = _payload()
    changed_arm["task_arm_attestations"] = [_task_arm(protocol="self-risk")]

    ids = {
        build_scientific_plan_identity(value)["scientific_plan_id"]
        for value in (original, changed_task, changed_arm)
    }
    assert len(ids) == 3


def test_preregistered_gate_policy_rotates_scientific_id() -> None:
    root_payload = _payload()
    gated_payload = _payload()
    gated_design = {
        "design_name": DESIGN_NAMES["stage_a"],
        "prerequisite": build_prerequisite_contract(
            "stage_a",
            predecessor_design_sha256="a" * 64,
        ),
    }
    gated_payload["prerequisite_policy_identity"] = build_gate_policy_identity(
        "stage_a",
        gated_design,
    )

    assert (
        build_scientific_plan_identity(root_payload)["scientific_plan_id"]
        != build_scientific_plan_identity(gated_payload)["scientific_plan_id"]
    )


def test_source_derived_execution_policy_rotates_scientific_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = build_scientific_plan_identity(_payload())
    original = execution_policy_module._read_source_bytes

    def changed(filename: str) -> bytes:
        source = original(filename)
        return source + b"\n# simulated byte change" if filename == "selectors.py" else source

    monkeypatch.setattr(execution_policy_module, "_read_source_bytes", changed)
    changed_payload = _payload()
    changed = build_scientific_plan_identity(changed_payload)

    assert changed["scientific_plan_id"] != baseline["scientific_plan_id"]


@pytest.mark.parametrize(
    "forbidden",
    [
        "credential_epoch",
        "credential_epoch_binding",
        "credential_epoch_sha256",
        "prerequisite_receipt",
        "receipt_sha256",
        "gate_result",
        "predecessor",
        "run_id",
        "formal_execution_run_id",
        "prompt",
        "summary",
    ],
)
def test_scientific_payload_explicitly_rejects_observed_private_and_content_fields(
    forbidden: str,
) -> None:
    payload = _payload()
    payload[forbidden] = "x"
    with pytest.raises(RunIdentityError):
        build_scientific_plan_identity(payload)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda value: value["task_arm_attestations"][0].update({"cell_id": "cell-001"}),
        lambda value: value["task_arm_attestations"][0].update({"ordinal": 1}),
        lambda value: value["task_arm_attestations"][0].update({"ordinal": True}),
        lambda value: value["task_arm_attestations"][0].update({"pool_size": 0}),
        lambda value: value["task_arm_attestations"][0].update({"seed": -1}),
        lambda value: value["task_arm_attestations"][0].update({"replicate": True}),
        lambda value: value["task_arm_attestations"][0].update({"maximum": 100}),
        lambda value: value["codex"].update({"version": "/private/codex"}),
        lambda value: value["grader"].update({"python_executable_basename": "bin/python"}),
    ],
)
def test_scientific_payload_rejects_malformed_or_circular_fields(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    payload = _payload()
    mutate(payload)
    with pytest.raises(RunIdentityError):
        build_scientific_plan_identity(payload)


def test_scientific_exact_verifier_rejects_root_and_nested_tampering() -> None:
    expected = build_scientific_plan_identity(_payload())
    verify_scientific_plan_identity(expected, expected=expected)

    mutations: list[dict[str, Any]] = []
    missing = copy.deepcopy(expected)
    missing.pop("kind")
    mutations.append(missing)
    extra = copy.deepcopy(expected)
    extra["run_id"] = "formal-" + "0" * 64
    mutations.append(extra)
    wrong_id = copy.deepcopy(expected)
    wrong_id["scientific_plan_id"] = SCIENTIFIC_PLAN_ID_PREFIX + "0" * 64
    mutations.append(wrong_id)
    wrong_payload = copy.deepcopy(expected)
    wrong_payload["scientific_payload"]["task_arm_attestations"][0]["seed"] += 1
    mutations.append(wrong_payload)

    for actual in mutations:
        with pytest.raises(RunIdentityError):
            verify_scientific_plan_identity(actual)


def test_formal_identity_binds_actual_execution_and_uses_exact_run_alias() -> None:
    scientific = build_scientific_plan_identity(_payload())
    formal = _formal(scientific)

    assert set(formal) == FORMAL_EXECUTION_IDENTITY_FIELDS
    assert formal["scientific_plan_id"] == scientific["scientific_plan_id"]
    assert formal["formal_execution_run_id"].startswith(FORMAL_EXECUTION_RUN_ID_PREFIX)
    assert formal["run_id"] == formal["formal_execution_run_id"]
    assert _SAFE_ID.fullmatch(formal["run_id"])
    assert formal["credential_epoch_binding"] == _credential()
    assert formal["protocol_suite_revision"] == PROTOCOL_SUITE_REVISION
    assert formal["pipeline_identity_sha256"] == "6" * 64
    verify_formal_execution_identity(formal, scientific_identity=scientific)


def test_credential_epoch_rotates_formal_id_but_not_scientific_id() -> None:
    scientific = build_scientific_plan_identity(_payload())
    first = _formal(scientific, credential=_credential("8"))
    second = _formal(scientific, credential=_credential("9"))

    assert first["scientific_plan_id"] == second["scientific_plan_id"]
    assert first["formal_execution_run_id"] != second["formal_execution_run_id"]
    with pytest.raises(RunIdentityError):
        verify_formal_execution_identity(
            second,
            scientific_identity=scientific,
            expected=first,
        )


@pytest.mark.parametrize(
    "field",
    [
        "scientific_plan_id",
        "formal_execution_run_id",
        "run_id",
        "credential_epoch_binding",
        "prerequisite_receipt",
        "execution_policy",
        "protocol_suite_revision",
        "pipeline_identity_sha256",
    ],
)
def test_formal_exact_verifier_rejects_every_bound_field(field: str) -> None:
    scientific = build_scientific_plan_identity(_payload())
    formal = _formal(scientific)
    actual = copy.deepcopy(formal)
    if field == "credential_epoch_binding":
        actual[field]["credential_epoch_binding_sha256"] = "9" * 64
    elif field == "prerequisite_receipt":
        actual[field]["receipt_sha256"] = "9" * 64
    elif field == "execution_policy":
        actual[field]["execution_policy_sha256"] = "9" * 64
    elif field == "protocol_suite_revision":
        actual[field] = "stale-suite"
    elif field == "pipeline_identity_sha256":
        actual[field] = "9" * 64
    else:
        actual[field] = "formal-" + "9" * 64

    with pytest.raises(RunIdentityError):
        verify_formal_execution_identity(actual, scientific_identity=scientific)


def test_formal_builder_rejects_science_execution_policy_or_pipeline_drift() -> None:
    scientific = build_scientific_plan_identity(_payload())
    payload = scientific["scientific_payload"]
    receipt = build_root_prerequisite_receipt("serial", _root_design())

    wrong_policy = copy.deepcopy(payload["execution_policy"])
    wrong_policy["execution_policy_sha256"] = "9" * 64
    with pytest.raises(RunIdentityError):
        build_formal_execution_identity(
            scientific_identity=scientific,
            credential_epoch_binding=_credential(),
            prerequisite_receipt=receipt,
            execution_policy=wrong_policy,
            protocol_suite_revision=PROTOCOL_SUITE_REVISION,
            pipeline_identity_sha256="6" * 64,
        )
    with pytest.raises(RunIdentityError):
        build_formal_execution_identity(
            scientific_identity=scientific,
            credential_epoch_binding=_credential(),
            prerequisite_receipt=receipt,
            execution_policy=payload["execution_policy"],
            protocol_suite_revision=PROTOCOL_SUITE_REVISION,
            pipeline_identity_sha256="9" * 64,
        )


def test_diagnostic_namespace_cannot_alias_scientific_or_formal_runs() -> None:
    scientific = build_scientific_plan_identity(_payload())
    formal = _formal(scientific)
    diagnostic = build_diagnostic_run_id(
        diagnostic_kind="oauth-smoke",
        input_sha256=prompt_sha256("diagnostic-input"),
    )

    assert diagnostic.startswith(DIAGNOSTIC_RUN_ID_PREFIX)
    assert diagnostic != scientific["scientific_plan_id"]
    assert diagnostic != formal["formal_execution_run_id"]
    verify_diagnostic_run_id(
        diagnostic,
        diagnostic_kind="oauth-smoke",
        input_sha256=prompt_sha256("diagnostic-input"),
    )
    with pytest.raises(RunIdentityError):
        verify_diagnostic_run_id(
            formal["run_id"],
            diagnostic_kind="oauth-smoke",
            input_sha256=prompt_sha256("diagnostic-input"),
        )
