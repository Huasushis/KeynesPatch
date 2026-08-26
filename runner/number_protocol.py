"""Frozen same-turn prompts and output schemas for KeynesPatch experiments."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

DEFAULT_MAXIMUM = 1000
SUPPORTED_MAXIMA = (100, 1000, 10000)

FROZEN_SELF_RISK_PROMPT_SHA256 = MappingProxyType(
    {
        100: "241731da0eb22e6a016a45ab38be40ce4aea89589b9b4aba5ce45d9fb53d1fa9",
        1000: "2a2814c44b4f6134a1616486e15835903cf4ccd0bcf4bf3e3f95aca7710ee1a1",
        10000: "89724cf6b468833f498bc2056bf971a4b7d541fc352d2ead59b70ed34b6d5a3b",
    }
)
FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256 = MappingProxyType(
    {
        100: "3a8e9165af84af47dcc34fbef8dd485969926d6c926de8fb79f3da4b145bace7",
        1000: "430c7f381cdd4e5e59ca44fc411319cb710f08a4050f5304fd1213451039a4d7",
        10000: "55f3c92f13f641c0d3545491b9c85df8a981080f05bb5297cd6872beca0c4947",
    }
)


def _number_schema(maximum: int) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"number": {"type": "integer", "minimum": 0, "maximum": maximum}},
        "required": ["number"],
        "additionalProperties": False,
    }


def _summary_number_schema(maximum: int) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "number": {"type": "integer", "minimum": 0, "maximum": maximum},
        },
        "required": ["summary", "number"],
        "additionalProperties": False,
    }


# Default-M aliases keep existing diagnostic callers working. Consumers that vary M
# must use schema_for_protocol() instead of mutating these dictionaries.
NUMBER_SCHEMA = _number_schema(DEFAULT_MAXIMUM)
PROBE_SCHEMA = _summary_number_schema(DEFAULT_MAXIMUM)
SUMMARY_ONLY_SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
    "additionalProperties": False,
}

PROTOCOLS = ("primary", "self-risk", "transport", "probe")


def summary_only_schema() -> dict[str, Any]:
    """Return the frozen structured control with no integer field."""

    return SUMMARY_ONLY_SCHEMA


def _validate_candidate_count(n: int) -> None:
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ValueError("n must be a positive integer")


def _validate_maximum(maximum: int) -> None:
    if isinstance(maximum, bool) or not isinstance(maximum, int):
        raise ValueError("maximum must be one of 100, 1000, or 10000")
    if maximum not in SUPPORTED_MAXIMA:
        raise ValueError("maximum must be one of 100, 1000, or 10000")


def number_prompt(
    n: int,
    protocol: str,
    maximum: int = DEFAULT_MAXIMUM,
) -> str:
    """Return the frozen instruction suffix for one same-turn candidate.

    ``n`` is validated for experiment configuration compatibility but deliberately
    omitted from the text so candidate-count arms receive the same instruction.
    """
    _validate_candidate_count(n)
    _validate_maximum(maximum)

    if protocol == "transport":
        return (
            '<keynespatch_transport version="1">\n'
            "This is a structured-output transport test, not a coding task. "
            "Return a valid response using the provided structured output. Do not call tools.\n"
            "</keynespatch_transport>"
        )
    if protocol == "primary":
        # The primary treatment is schema-only: the task input is byte-for-byte
        # identical to vanilla.  The ordered output schema is the entire probe.
        return ""
    if protocol == "probe":
        # Historical two-turn smoke compatibility.  New experiments use
        # ``primary`` and never append this suffix to the coding task.
        return (
            '<keynespatch_probe version="legacy-1">\n'
            "Complete the requested coding task. Use tools as needed and validate the result. "
            "In the final response, summarize only completed changes and validation results. "
            "Do not put reasoning in the final response. Return the final response using the "
            "provided structured output.\n"
            "</keynespatch_probe>"
        )
    if protocol == "self-risk":
        return (
            f"Set number so that number / {maximum} is your predicted probability that the "
            "submitted patch would fail the frozen benchmark grader for this task. "
            f"0 means 0% and {maximum} means 100%. Do not explain number."
        )
    raise ValueError(f"unknown number protocol: {protocol}")


def schema_for_protocol(
    protocol: str,
    maximum: int = DEFAULT_MAXIMUM,
) -> dict[str, Any]:
    """Build the ordered output schema for ``protocol`` and integer maximum ``M``."""
    _validate_maximum(maximum)

    if protocol == "transport":
        if maximum == DEFAULT_MAXIMUM:
            return NUMBER_SCHEMA
        return _number_schema(maximum)
    if protocol in {"primary", "probe", "self-risk"}:
        if maximum == DEFAULT_MAXIMUM:
            return PROBE_SCHEMA
        return _summary_number_schema(maximum)
    raise ValueError(f"unknown number protocol: {protocol}")


def prompt_sha256(prompt: str) -> str:
    """Hash the exact UTF-8 prompt bytes sent to a candidate."""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def schema_sha256(schema: Mapping[str, Any]) -> str:
    """Hash compact JSON while preserving the schema's intentional key order."""
    encoded = json.dumps(
        schema,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
