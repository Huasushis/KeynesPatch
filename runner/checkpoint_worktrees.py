"""Winner-patch propagation for checkpoint worktree rounds."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path

from runner.worktrees import (
    CandidateWorktree,
    FrozenBase,
    PatchArtifact,
    WorktreeError,
    export_candidate_patch,
    validate_worktree,
)


def seed_candidate_from_patch(
    base: FrozenBase,
    candidate: CandidateWorktree,
    *,
    patch_path: str | Path,
    expected_sha256: str,
    verification_dir: str | Path,
) -> PatchArtifact:
    """Apply one durable winner patch and verify an identical exported snapshot."""

    validate_worktree(base, candidate, require_base_head=True, require_clean=True)
    source = Path(patch_path)
    try:
        info = source.lstat()
    except OSError as exc:
        raise WorktreeError("winner patch is unavailable") from exc
    if source.is_symlink() or not stat.S_ISREG(info.st_mode):
        raise WorktreeError("winner patch must be a regular non-symlink file")
    patch = source.read_bytes()
    if hashlib.sha256(patch).hexdigest() != expected_sha256:
        raise WorktreeError("winner patch digest changed before propagation")
    if patch:
        environment = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        completed = subprocess.run(
            (
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "apply",
                "--index",
                "--binary",
                "--whitespace=nowarn",
                "--",
            ),
            cwd=candidate.path,
            env=environment,
            input=patch,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0:
            raise WorktreeError("winner patch could not be applied to a fresh worktree")
    propagated = export_candidate_patch(base, candidate, verification_dir)
    if propagated.patch_sha256 != expected_sha256:
        raise WorktreeError("propagated worktree does not match the winner snapshot")
    return propagated
