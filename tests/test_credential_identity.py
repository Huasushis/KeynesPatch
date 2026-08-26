from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from runner.credential_identity import (
    CREDENTIAL_BINDING_KIND,
    CREDENTIAL_BINDING_SCHEMA_VERSION,
    CredentialIdentityError,
    build_credential_epoch_binding,
    verify_credential_epoch_binding,
)
from runner.oauth_profile import OAuthProfileStatus

PROFILE_UUID = "7ef6cae4-9753-41c0-ae93-77e497935af7"
EPOCH = "22d989a2-8f69-4d42-a8d7-06b212bd9f30"


def _status(**changes: object) -> OAuthProfileStatus:
    status = OAuthProfileStatus(
        root=Path("/private/profile"),
        auth_file=Path("/private/profile/auth.json"),
        auth_present=True,
        noncredential_entry_count=1,
        noncredential_inventory_sha256="0" * 64,
        profile_uuid=PROFILE_UUID,
        credential_epoch=EPOCH,
        seal_schema_sha256="2" * 64,
        seal_phase="finalized",
        provenance_mode="device-login-wrapper",
        auth_device=1,
        auth_inode=2,
        codex_binary_basename="codex",
        codex_sha256="1" * 64,
        codex_version="codex-cli 0.149.0",
    )
    return replace(status, **changes)


def test_binding_contains_only_one_aggregate_digest_and_safe_flags() -> None:
    binding = build_credential_epoch_binding(_status())

    assert binding == {
        "schema_version": CREDENTIAL_BINDING_SCHEMA_VERSION,
        "kind": CREDENTIAL_BINDING_KIND,
        "credential_epoch_binding_sha256": binding["credential_epoch_binding_sha256"],
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }
    assert len(binding["credential_epoch_binding_sha256"]) == 64
    assert PROFILE_UUID not in repr(binding)
    assert EPOCH not in repr(binding)
    assert "/private/profile" not in repr(binding)


def test_epoch_change_rotates_the_opaque_binding() -> None:
    original = build_credential_epoch_binding(_status())
    reauthenticated = build_credential_epoch_binding(
        _status(credential_epoch="245426ff-dc6c-413b-a7ed-ae6e82379ea1")
    )

    assert (
        original["credential_epoch_binding_sha256"]
        != reauthenticated["credential_epoch_binding_sha256"]
    )


def test_binding_consumes_only_the_public_epoch_attestation() -> None:
    original = build_credential_epoch_binding(_status())
    changed_private_profile_uuid = build_credential_epoch_binding(
        _status(profile_uuid="not-consumed-by-the-binding-layer")
    )

    assert changed_private_profile_uuid == original


@pytest.mark.parametrize(
    "changes",
    [
        {"credential_epoch": None},
        {"seal_phase": "acknowledged"},
        {"provenance_mode": "acknowledged-existing"},
        {"auth_present": False},
    ],
)
def test_nonformal_status_is_rejected(changes: dict[str, object]) -> None:
    with pytest.raises(CredentialIdentityError):
        build_credential_epoch_binding(_status(**changes))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("kind", "other"),
        ("credential_epoch_binding_sha256", "0" * 64),
        ("credential_epoch_binding_sha256", "invalid"),
        ("profile_uuid_recorded", True),
        ("credential_epoch_recorded", True),
    ],
)
def test_exact_verifier_rejects_tampering(field: str, value: object) -> None:
    expected = build_credential_epoch_binding(_status())
    actual = dict(expected)
    actual[field] = value
    with pytest.raises(CredentialIdentityError):
        verify_credential_epoch_binding(actual, expected=expected)


def test_exact_verifier_rejects_missing_or_extra_fields() -> None:
    expected = build_credential_epoch_binding(_status())
    missing = dict(expected)
    missing.pop("kind")
    extra = {**expected, "profile_uuid_sha256": "0" * 64}

    with pytest.raises(CredentialIdentityError):
        verify_credential_epoch_binding(missing, expected=expected)
    with pytest.raises(CredentialIdentityError):
        verify_credential_epoch_binding(extra, expected=expected)
    verify_credential_epoch_binding(expected, expected=expected)
