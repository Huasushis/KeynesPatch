# Action-boundary schemas and one-micro-turn lifecycle

Historical V5 and corrected V6 strategic routing use the same two independent JSON Schemas
in one Codex turn:

1. a dynamic-tool **input schema** for the pre-action proposal;
2. a turn-level **output schema** for the terminal summary after the tool result.

The number belongs to the first schema. It is not part of the terminal assistant
message.

## End-to-end sequence

```text
fresh thread + task state
        |
        | model generates one client-owned dynamic call
        v
keynespatch_step({sequence: [action, summary, number]})
        |
        | App Server -> client item/tool/call reverse request
        | handler records proposal and waits; action has not run
        v
all candidates reach barrier or fail
        |
        | external minimum / beauty / min-risk / random selector
        v
execute winner action only
        |
        | return real result to winner; non-execution result to losers
        v
winner terminal agent message: {"summary":"..."}
        |
        v
export winner patch -> grade -> seed next fresh step
```

The reverse request pauses the model turn while the client computes a selection. App
Server request handling is concurrent, so four pending calls do not block its JSON-RPC
reader. The broker releases each request exactly once.

## Dynamic tool schema

The current `ordered-sequence-v2` tool has one top-level field, `sequence`. Its JSON
array has three strict entries: action, continuation summary, and number. Action is one
of three variants.

Primary command:

```json
{
  "sequence": [
    {"action": {
      "kind": "command",
      "argv": ["bash", "-lc", "rg -n 'target' src tests && sed -n '1,180p' src/file.py"]
    }},
    {"summary": "Located the implementation branch; inspect its condition next."},
    {"number": 2}
  ]
}
```

Primary replace:

```json
{
  "sequence": [
    {"action": {
      "kind": "replace",
      "path": "src/file.py",
      "old": "exact text occurring once",
      "new": "replacement text"
    }},
    {"summary": "The defect is localized and this is the minimal source change."},
    {"number": 1}
  ]
}
```

Primary finish:

```json
{
  "sequence": [
    {"action": {"kind": "finish"}},
    {"summary": "The repository state is ready for the frozen grader."},
    {"number": 1}
  ]
}
```

For primary, strategic, and self-risk, the parser requires this exact array order:

```text
action entry -> summary entry -> number entry
```

`number` is an integer in `0..M`, where `M` is 100, 1000 or 10000. Historical primary gives
it no prompt rule. Strategic uses the same shape and tells both strategic arms the applicable
beauty target—`2/3 mean`, or the mirrored target on an alternating upper round. It never tells
the hidden-minimum arm that the external broker will instead select the smallest raw integer.
Self-risk defines `number / M` as a grader-failure probability; its external minimum selector
is likewise not stated in the prompt.

Action-only removes the number entry and its schema entirely; the summary entry is last:

```json
{"sequence":[{"action":{"kind":"finish"}},{"summary":"Ready for grading."}]}
```

## What is strictly validated

The reverse-RPC parser rejects:

- a tool/thread/call identity mismatch;
- missing or extra fields;
- a sequence length or entry position different from the frozen format;
- JSON booleans, strings or floats in the integer slot;
- values outside `0..M`;
- empty/NUL/oversized summaries or action values;
- invalid argv vectors and unsupported action kinds.

JSON array order is a data-model property and survives App Server's parsed JSON-RPC
request, so the client can verify number is the final sequence element. If a matching raw
upstream function-call event exists, the harness separately parses its argument string
with duplicate-key rejection and checks the same sequence. Codex `0.149.0` emitted no
such raw event in the recorded runs, so token-level serialization remains unobservable.

This protocol cannot prove when the model internally formed the number. It establishes
only that action, state summary and number arrived together before action execution.

## Terminal output schema

`turn/start.outputSchema` is deliberately number-free:

```json
{
  "type": "object",
  "properties": {
    "summary": {"type": "string"}
  },
  "required": ["summary"],
  "additionalProperties": false
}
```

It constrains only the final `agentMessage` after the dynamic tool result. It does not
rewrite the dynamic tool schema and does not prevent the earlier tool call. This is the
same App Server distinction as ordinary function calling: tool calls/results are turn
items; `outputSchema` shapes the terminal assistant output.

The final summary exists to make turn completion deterministic. Public artifacts retain
only its hash/length, and fresh-step campaigns do not feed it back. Continuation instead
uses the pre-number state summary from the selected tool call plus the latest selected
action/result/grade.

## Tool-call conflicts and second calls

V5 registers only the client-owned `keynespatch_step` tool and forbids built-in command,
file, MCP, web or collaboration tools before the barrier. The proposed command/edit is
executed by the broker, not directly by the model runtime.

After release:

- winner: gets the real action result and an explicit stop instruction;
- losers: get a fixed “not executed” result and stop;
- any candidate attempting a second dynamic call is rejected as
  `multiple_dynamic_calls` and cannot silently execute an unselected action.

Thus `n=4` means four independent proposals wait at one barrier; it does not mean four
commands edit the same checkout.

## Failure semantics

A malformed/missing proposal has no number and is ineligible; the harness never inserts
0 or another fallback. If no candidate remains eligible, the step fails. If the selected
turn does not complete cleanly after action execution, a content-free failure artifact is
written and the campaign stops rather than selecting again from post-outcome information.

For a proposal that fails before release, the runner explicitly interrupts the outstanding
turn and waits for terminal usage. If App Server still exposes no counters, every missing
field remains `null` and aggregate totals are marked lower bounds. Completed steps and their
running number/token means remain in the failure artifact; teardown gets a separate cleanup
attestation written only after exact thread/worktree removal.

The campaign records probe-call usage at the first model call and full micro-turn usage
after completion. This separates generation up to the action boundary from the extra cost
of consuming the result and terminating the turn.

## Historical distinction

V3 placed `summary -> number` in the terminal turn output and sampled once per complete
coding turn. V4 repeated terminal schemas across forked checkpoints, making old numbers
visible in child history. V5 moves number into a paused pre-action dynamic call and uses
fresh root threads between boundaries. These records are different experimental units and
must not be combined.

The first V5 n=4 screening used a nested action object with schema-order
`... -> summary -> number`. A strict post-screening diagnostic demonstrated that the
experimental App Server's parsed map did not preserve object insertion order, while its
raw upstream event remained unavailable. That wire is retained only as historical
screening evidence. Current `ordered-sequence-v2` passed both a no-side-effect capability
and a three-boundary repository smoke.

Two stricter-looking variants were tested and rejected rather than silently substituted.
`ordered-sequence-v3-positional-tuple` used `prefixItems` and failed the capability probe.
`ordered-sequence-v3-disjoint-types` removed wrapper keys; it passed capability but emitted
an invalid third element at repository step 3. Both are excluded protocol diagnostics. The
current wrapper-entry v2 schema remains the empirically stable format.

Official protocol reference: [Codex App Server](https://developers.openai.com/codex/app-server).
