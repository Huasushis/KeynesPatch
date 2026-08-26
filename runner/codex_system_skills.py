"""Frozen Codex 0.149 packaged-system-skill policy constants.

The tree digest covers the sorted canonical JSON inventory of every entry
below ``CODEX_HOME/skills``.  Directory records are ``[path, "directory"]``;
regular-file records are ``[path, "file", sha256(contents)]``.  Paths are
relative POSIX paths.  Modes and ownership are validated separately so the
same packaged bytes remain valid when copied under a private child umask.
"""

from __future__ import annotations

import hashlib
import json

CODEX_0_149_BINARY_BASENAME = "codex"
CODEX_0_149_SHA256 = "bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827"
CODEX_0_149_VERSION = "codex-cli 0.149.0"

CODEX_0_149_SYSTEM_SKILLS: tuple[str, ...] = (
    "imagegen",
    "openai-docs",
    "plugin-creator",
    "review-agent",
    "skill-creator",
    "skill-installer",
)


def _sha256_json(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


CODEX_0_149_SYSTEM_SKILLS_SHA256 = _sha256_json(sorted(CODEX_0_149_SYSTEM_SKILLS))
CODEX_0_149_SYSTEM_SKILLS_TREE_ENTRY_COUNT = 87
CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256 = (
    "ff4ab80ac54f87bc8f1ddded7661a4c311af8539c7b128dd73505c38465bab09"
)
CODEX_0_149_SYSTEM_SKILLS_TREE_POLICY = "canonical-relative-path-kind-content-sha256-v1"
