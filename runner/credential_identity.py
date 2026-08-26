"""Hash-only identity for one dedicated OAuth credential generation."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from runner.oauth_profile import OAuthProfileStatus

CREDENTIAL_BINDING_SCHEMA_VERSION = 1
CREDENTIAL_BINDING_KIND = "dedicated-oauth-credential-epoch-v1"

_NAMESPACE = "keynespatch-dedicated-oauth-credential-generation-v1"
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {
    "schema_version",
    "kind",
    "credential_epoch_binding_sha256",
    "profile_uuid_recorded",
    "credential_epoch_recorded",
}


class CredentialIdentityError(RuntimeError):
    """Raised when a credential-generation identity is absent or inconsistent."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def build_credential_epoch_binding(status: OAuthProfileStatus) -> dict[str, Any]:
    """Bind a login generation using only its public epoch attestation."""

    if not isinstance(status, OAuthProfileStatus):
        raise CredentialIdentityError("formal OAuth status is invalid")
    public_status = status.manifest
    provenance = public_status.get("provenance")
    credential = public_status.get("credential")
    generation = public_status.get("credential_generation")
    if (
        not isinstance(provenance, Mapping)
        or provenance.get("formal_eligible") is not True
        or not isinstance(credential, Mapping)
        or credential.get("present") is not True
        or not isinstance(generation, Mapping)
        or generation.get("epoch_attested") is not True
    ):
        raise CredentialIdentityError("formal OAuth credential generation is not attested")
    epoch_sha256 = generation.get("epoch_sha256")
    if not isinstance(epoch_sha256, str) or _HEX_64.fullmatch(epoch_sha256) is None:
        raise CredentialIdentityError("formal OAuth credential generation is invalid")
    digest = hashlib.sha256(
        _canonical_json(
            {
                "namespace": _NAMESPACE,
                "credential_epoch_sha256": epoch_sha256,
            }
        )
    ).hexdigest()
    return {
        "schema_version": CREDENTIAL_BINDING_SCHEMA_VERSION,
        "kind": CREDENTIAL_BINDING_KIND,
        "credential_epoch_binding_sha256": digest,
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }


def verify_credential_epoch_binding(
    actual: object,
    *,
    expected: Mapping[str, Any],
) -> None:
    """Fail closed unless a persisted binding exactly matches a live one."""

    if not isinstance(expected, Mapping) or set(expected) != _FIELDS:
        raise CredentialIdentityError("expected credential binding is malformed")
    if not isinstance(actual, Mapping) or set(actual) != _FIELDS:
        raise CredentialIdentityError("credential binding is malformed")
    for candidate in (expected, actual):
        digest = candidate.get("credential_epoch_binding_sha256")
        if (
            candidate.get("schema_version") != CREDENTIAL_BINDING_SCHEMA_VERSION
            or isinstance(candidate.get("schema_version"), bool)
            or candidate.get("kind") != CREDENTIAL_BINDING_KIND
            or not isinstance(digest, str)
            or _HEX_64.fullmatch(digest) is None
            or candidate.get("profile_uuid_recorded") is not False
            or candidate.get("credential_epoch_recorded") is not False
        ):
            raise CredentialIdentityError("credential binding is malformed")
    if dict(actual) != dict(expected):
        raise CredentialIdentityError("credential generation changed")
