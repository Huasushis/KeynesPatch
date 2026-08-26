"""Retired legacy tool-smoke workspace validation helpers.

The former CLI launched ``codex app-server`` without an explicit isolated OAuth
profile. It is intentionally unavailable because that could mutate credentials
used by unrelated Codex sessions on the host.
"""

from __future__ import annotations

import sys
from pathlib import Path

RETIRED_MESSAGE = (
    "oauth-tool-smoke is retired: it did not require an isolated OAuth profile and must not be "
    "run. Use `python -m runner.v3_pilot ... --oauth-profile <dedicated-profile>` instead."
)


def validate_candidate_workspaces(workspaces: list[Path], *, expected: int) -> None:
    """Validate recorded workspace layouts without performing model or auth I/O."""
    if len(workspaces) != expected:
        raise ValueError(f"expected {expected} candidate workspaces")
    resolved = [path.resolve(strict=True) for path in workspaces]
    if len(set(resolved)) != len(resolved):
        raise ValueError("candidate workspaces must be unique")
    for index, left in enumerate(resolved):
        if not left.is_dir():
            raise ValueError(f"candidate workspace is not a directory: {left}")
        for right in resolved[index + 1 :]:
            if left in right.parents or right in left.parents:
                raise ValueError("candidate workspaces must not be nested")


def main(argv: list[str] | None = None) -> int:
    """Refuse every invocation before parsing flags or touching host state."""
    del argv
    print(RETIRED_MESSAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
