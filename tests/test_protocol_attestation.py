import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from runner.number_protocol import (
    SUPPORTED_MAXIMA,
    number_prompt,
    prompt_sha256,
    schema_for_protocol,
    schema_sha256,
)
from runner.protocol_attestation import (
    ARM_REVISIONS,
    ATTESTATION_SCHEMA_VERSION,
    EFFECTIVE_PROMPT_COMPOSITIONS,
    PROTOCOL_SUITE_REVISION,
    RAW_HASH_FIELDS,
    ProtocolAttestationError,
    arm_protocol_fingerprint,
    build_protocol_attestation,
    validate_protocol_attestation,
    verify_persisted_protocol_attestation,
    verify_raw_trajectory_attestation,
)

TASK = "Fix the defect.\n\nRun the focused test."


def test_shipped_protocol_metadata_names_the_frozen_suite_and_ordered_schema() -> None:
    root = Path(__file__).resolve().parent.parent
    protocols = json.loads((root / "experiments" / "v3_protocols.json").read_text())
    runtime = json.loads((root / "experiments" / "oauth_runtime.json").read_text())

    assert protocols["protocol_suite_revision"] == PROTOCOL_SUITE_REVISION
    assert runtime["protocol"]["suite_revision"] == PROTOCOL_SUITE_REVISION
    assert protocols["final_output"] == {
        "property_order": ["summary", "number"],
        "required": ["summary", "number"],
        "additional_properties": False,
        "summary_publicly_persisted": False,
        "reasoning_publicly_persisted": False,
    }
    assert protocols["protocols"]["primary"]["textual_suffix"] is None
    assert protocols["protocols"]["primary"]["number_semantics_in_prompt"] is None
    assert protocols["protocols"]["self-risk"]["nonsemantic_processing_instructions"] is False


def _raw(attestation: dict, *, ok: bool) -> dict:
    protocol = attestation["protocol"]
    return {
        "schema_version": 1,
        "ok": ok,
        "protocol": protocol,
        "maximum": attestation["maximum"] if protocol != "vanilla" else None,
        **{field: attestation[field] for field in RAW_HASH_FIELDS},
    }


@pytest.mark.parametrize("protocol", ["vanilla", "primary", "self-risk"])
@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_attestation_is_content_free_and_self_validating(protocol, maximum):
    attestation = build_protocol_attestation(
        task=TASK,
        protocol=protocol,
        maximum=maximum,
        candidate_count=8,
    )

    validate_protocol_attestation(attestation)
    assert attestation["schema_version"] == ATTESTATION_SCHEMA_VERSION
    assert attestation["suite_revision"] == PROTOCOL_SUITE_REVISION
    assert attestation["arm_revision"] == ARM_REVISIONS[protocol]
    assert attestation["effective_prompt_composition"] == EFFECTIVE_PROMPT_COMPOSITIONS[protocol]
    assert attestation["task_sha256"] == prompt_sha256(TASK)
    assert TASK not in repr(attestation)
    assert "Fix the defect" not in repr(attestation)


@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_vanilla_and_primary_identity_and_null_rules(maximum):
    vanilla = build_protocol_attestation(
        task=TASK,
        protocol="vanilla",
        maximum=maximum,
        candidate_count=4,
    )
    primary = build_protocol_attestation(
        task=TASK,
        protocol="primary",
        maximum=maximum,
        candidate_count=4,
    )

    for attestation in (vanilla, primary):
        assert attestation["effective_prompt_sha256"] == attestation["task_sha256"]
        assert attestation["protocol_prompt_sha256"] is None
    assert vanilla["output_schema_sha256"] is None
    assert primary["output_schema_sha256"] == schema_sha256(schema_for_protocol("primary", maximum))
    assert vanilla["arm_fingerprint_sha256"] != primary["arm_fingerprint_sha256"]


@pytest.mark.parametrize("maximum", SUPPORTED_MAXIMA)
def test_self_risk_binds_exact_suffix_and_two_newline_composition(maximum):
    attestation = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=maximum,
        candidate_count=4,
    )
    suffix = number_prompt(4, "self-risk", maximum)

    assert attestation["protocol_prompt_sha256"] == prompt_sha256(suffix)
    assert attestation["effective_prompt_sha256"] == prompt_sha256(f"{TASK}\n\n{suffix}")
    assert attestation["effective_prompt_sha256"] != prompt_sha256(f"{TASK}\n{suffix}")
    assert attestation["effective_prompt_sha256"] != prompt_sha256(f"{TASK}\n\n{suffix}\n")


@pytest.mark.parametrize("protocol", ["vanilla", "primary", "self-risk"])
def test_candidate_count_does_not_change_the_arm_or_prompt_contract(protocol):
    attestations = [
        build_protocol_attestation(
            task=TASK,
            protocol=protocol,
            maximum=1000,
            candidate_count=n,
        )
        for n in (1, 2, 4, 8)
    ]

    assert len({item["arm_fingerprint_sha256"] for item in attestations}) == 1
    assert len({item["effective_prompt_sha256"] for item in attestations}) == 1
    assert len({item["protocol_prompt_sha256"] for item in attestations}) == 1
    assert len({item["attestation_sha256"] for item in attestations}) == 1


@pytest.mark.parametrize("protocol", ["vanilla", "primary", "self-risk"])
@pytest.mark.parametrize("ok", [False, True])
def test_every_raw_trajectory_must_be_attested_regardless_of_outcome(protocol, ok):
    expected = build_protocol_attestation(
        task=TASK,
        protocol=protocol,
        maximum=1000,
        candidate_count=4,
    )

    verify_raw_trajectory_attestation(_raw(expected, ok=ok), expected=expected)


@pytest.mark.parametrize(
    "field",
    ["schema_version", "protocol", "maximum", *RAW_HASH_FIELDS],
)
def test_missing_raw_attestation_field_is_an_integrity_error(field):
    expected = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=1000,
        candidate_count=4,
    )
    raw = _raw(expected, ok=False)
    del raw[field]

    with pytest.raises(ProtocolAttestationError) as caught:
        verify_raw_trajectory_attestation(raw, expected=expected)

    assert caught.value.field == field
    assert caught.value.reason == "missing"
    assert TASK not in str(caught.value)


@pytest.mark.parametrize(
    ("field", "wrong"),
    [
        ("schema_version", True),
        ("protocol", "primary"),
        ("maximum", 100),
        ("task_sha256", "0" * 64),
        ("effective_prompt_sha256", "1" * 64),
        ("protocol_prompt_sha256", "2" * 64),
        ("output_schema_sha256", "3" * 64),
    ],
)
@pytest.mark.parametrize("ok", [False, True])
def test_wrong_raw_attestation_aborts_even_when_candidate_failed(field, wrong, ok):
    expected = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=1000,
        candidate_count=4,
    )
    raw = _raw(expected, ok=ok)
    raw[field] = wrong

    with pytest.raises(ProtocolAttestationError) as caught:
        verify_raw_trajectory_attestation(raw, expected=expected)

    assert caught.value.field == field


def test_primary_rejects_empty_suffix_hash_and_vanilla_rejects_schema_hash():
    primary = build_protocol_attestation(
        task=TASK,
        protocol="primary",
        maximum=1000,
        candidate_count=4,
    )
    primary_raw = _raw(primary, ok=True)
    primary_raw["protocol_prompt_sha256"] = hashlib.sha256(b"").hexdigest()
    with pytest.raises(ProtocolAttestationError, match="protocol_prompt_sha256"):
        verify_raw_trajectory_attestation(primary_raw, expected=primary)

    vanilla = build_protocol_attestation(
        task=TASK,
        protocol="vanilla",
        maximum=1000,
        candidate_count=4,
    )
    vanilla_raw = _raw(vanilla, ok=True)
    vanilla_raw["output_schema_sha256"] = schema_sha256(schema_for_protocol("primary", 1000))
    with pytest.raises(ProtocolAttestationError, match="output_schema_sha256"):
        verify_raw_trajectory_attestation(vanilla_raw, expected=vanilla)


def test_stale_self_risk_2_suffix_is_rejected():
    current = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=1000,
        candidate_count=4,
    )
    stale_hash = "fc36bfa0fc23a6b1d88c63551d5aa4dce8c1152bcf53743073fa59b8a1af0e0d"
    stale_raw = _raw(current, ok=False)
    stale_raw["protocol_prompt_sha256"] = stale_hash

    with pytest.raises(ProtocolAttestationError, match="protocol_prompt_sha256"):
        verify_raw_trajectory_attestation(stale_raw, expected=current)

    stale_document = deepcopy(current)
    stale_document["protocol_prompt_sha256"] = stale_hash
    with pytest.raises(ProtocolAttestationError, match="protocol_prompt_sha256"):
        validate_protocol_attestation(stale_document)


@pytest.mark.parametrize(
    "field",
    [
        "suite_revision",
        "arm_revision",
        "protocol",
        "maximum",
        "effective_prompt_composition",
        *RAW_HASH_FIELDS,
        "arm_fingerprint_sha256",
        "attestation_sha256",
    ],
)
def test_persisted_attestation_tamper_is_rejected(field):
    expected = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=1000,
        candidate_count=4,
    )
    actual = deepcopy(expected)
    value = actual[field]
    actual[field] = 100 if field == "maximum" else (None if value is not None else "0" * 64)

    with pytest.raises(ProtocolAttestationError):
        verify_persisted_protocol_attestation(actual, expected=expected)


def test_persisted_attestation_accepts_json_key_reordering_only():
    expected = build_protocol_attestation(
        task=TASK,
        protocol="primary",
        maximum=1000,
        candidate_count=4,
    )
    reordered = dict(reversed(tuple(expected.items())))

    verify_persisted_protocol_attestation(reordered, expected=expected)


def test_wrong_separator_trailing_newline_and_reordered_schema_are_rejected():
    expected = build_protocol_attestation(
        task=TASK,
        protocol="self-risk",
        maximum=1000,
        candidate_count=4,
    )
    suffix = number_prompt(4, "self-risk", 1000)
    reversed_schema = deepcopy(schema_for_protocol("self-risk", 1000))
    reversed_schema["properties"] = {
        "number": reversed_schema["properties"]["number"],
        "summary": reversed_schema["properties"]["summary"],
    }
    wrong_values = {
        "one-newline": prompt_sha256(f"{TASK}\n{suffix}"),
        "trailing-newline": prompt_sha256(f"{TASK}\n\n{suffix}\n"),
    }
    for wrong_hash in wrong_values.values():
        raw = _raw(expected, ok=False)
        raw["effective_prompt_sha256"] = wrong_hash
        with pytest.raises(ProtocolAttestationError, match="effective_prompt_sha256"):
            verify_raw_trajectory_attestation(raw, expected=expected)

    raw = _raw(expected, ok=False)
    raw["output_schema_sha256"] = schema_sha256(reversed_schema)
    with pytest.raises(ProtocolAttestationError, match="output_schema_sha256"):
        verify_raw_trajectory_attestation(raw, expected=expected)


def test_arm_fingerprint_binds_protocol_m_suffix_schema_and_revision():
    fingerprints = {
        (protocol, maximum): build_protocol_attestation(
            task=TASK,
            protocol=protocol,
            maximum=maximum,
            candidate_count=4,
        )["arm_fingerprint_sha256"]
        for protocol in ("vanilla", "primary", "self-risk")
        for maximum in SUPPORTED_MAXIMA
    }

    assert fingerprints == {
        ("vanilla", 100): "2b0612ede2eb357ed45098682d32024dce7753f12dadf6adecd0c602e75ae457",
        ("vanilla", 1000): "c251da4879dd6499a548208a90ab76384fdbf6fefbabcc9bf49fdacbf7180ab7",
        ("vanilla", 10000): "48da5c1200b165c6dab3735e69ff9f84f8ba38ad826bfa2043b95a7b6eda26bc",
        ("primary", 100): "f9745815c68a9449625affaeb422f2de25247b47c63a1c770f0717231b079ba4",
        ("primary", 1000): "8f6b46e3ec274bb964f8099aa6185c6d7be21da0c35292ba781944e8886fd710",
        ("primary", 10000): "167ff03bcd4e94e9072e5b757867f3b521ccbe353ce3f96ef58e2e0569977b4a",
        ("self-risk", 100): "91000a1bcfb4a389d33fc4003f6a697ddeec2f683aeba55a6ec52ac9dadd0022",
        ("self-risk", 1000): "370bf4028b9dc0663f186ca7b718a4c6be3cbb896b8825ee664092b9f8edca0e",
        ("self-risk", 10000): "e0c4a614f9d0d12642dd2e5f9de28380171526dcdb1b362ef2720a5f946d0004",
    }
    with pytest.raises(ValueError, match="frozen suffix"):
        arm_protocol_fingerprint(
            protocol="self-risk",
            maximum=1000,
            protocol_prompt_sha256="0" * 64,
            output_schema_sha256=schema_sha256(schema_for_protocol("self-risk", 1000)),
        )
    with pytest.raises(ValueError, match="ordered schema"):
        arm_protocol_fingerprint(
            protocol="primary",
            maximum=1000,
            protocol_prompt_sha256=None,
            output_schema_sha256="0" * 64,
        )


@pytest.mark.parametrize(
    ("task", "protocol", "maximum", "candidate_count", "message"),
    [
        ("", "primary", 1000, 4, "non-empty"),
        (TASK, "unknown", 1000, 4, "protocol"),
        (TASK, "primary", 999, 4, "maximum"),
        (TASK, "primary", 1000, True, "candidate_count"),
    ],
)
def test_invalid_attestation_configuration_is_rejected(
    task, protocol, maximum, candidate_count, message
):
    with pytest.raises(ValueError, match=message):
        build_protocol_attestation(
            task=task,
            protocol=protocol,
            maximum=maximum,
            candidate_count=candidate_count,
        )
