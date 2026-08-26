"""Load .env into os.environ without printing values."""

import os
import re
from pathlib import Path

_ENV_FILE = Path(__file__).resolve().parent / ".env"
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def load_env(path: str | os.PathLike[str] | None = None) -> None:
    source = Path(path) if path else _ENV_FILE
    if not source.exists():
        return
    with source.open(encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, value = line.split("=", 1)
            key = key.strip()
            if not _ENV_NAME.fullmatch(key):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                value = value[1:-1]
            os.environ.setdefault(key, value)


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)
