#!/usr/bin/env python3
"""Retired legacy raw-capture proxy.

The previous development helper persisted complete model requests and
responses. That behavior conflicts with KeynesPatch's public artifact policy
because prompts, tool arguments, summaries, or provider details could be
written outside the repository with weak lifecycle controls.
"""

from __future__ import annotations

import sys


def main() -> int:
    print(
        "cap_fwd.py is retired: KeynesPatch does not persist raw model traffic.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
