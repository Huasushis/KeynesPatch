# Prompt and injection audit

> Historical note: the 2026-08-24 V5 `primary` protocol below had no model-visible
> selection rule. That was later identified as a mismatch with the intended
> p-beauty-contest experiment. The corrected `strategic` protocol is specified first; V5
> text remains here so old artifacts stay reproducible.

## Corrected strategic protocol

`strategic` uses the same task wrapper, neutral step instructions, dynamic tool schema,
ordered `action -> summary -> number` call, barrier, and isolation described below. Unlike
legacy `primary`, it appends a frozen p-beauty routing suffix. Exact text and limitations are
frozen in [EXPERIMENT_V6.md](EXPERIMENT_V6.md).

| Protocol | Number text visible to the model | Selection |
|---|---|---|
| `strategic / beauty` | `n`, `M`, same-model/common-rule condition, exact two-thirds-mean passing rule, random ties | exact 2/3 mean |
| `strategic / minimum` | exactly the same two-thirds-mean prompt | minimum |

The strategic prompt builder does not accept a selector-policy parameter, so the external
minimum policy cannot leak into candidate generation. It requires only nominal candidate
count and range. Non-strategic protocols reject that candidate-count prompt parameter.

For the frozen eight-task comparison, both strategic arms use the same
`alternating-mirrored` schedule. Odd boundaries contain the two-thirds-mean text; even
boundaries replace only that target with `M - 2/3 * (M - mean)`. Policy is still not a prompt
builder input. The beauty broker follows the disclosed per-boundary target, while the minimum
broker keeps selecting the smallest raw integer. See [EXPERIMENT_V6.md](EXPERIMENT_V6.md).

Audited: 2026-08-24
Current scope: corrected strategic routing plus the historical V5 action-boundary protocol.
V2–V4 prompts remain historical.

## Audit conclusion

V5 has three generation protocols. Each protocol gets its own candidate pool, threads,
worktrees and run directory.

| Protocol | Task text | Dynamic action schema | Number text | Selection |
|---|---|---|---|---|
| `primary` | frozen task + neutral step instruction | action + summary + integer | none | minimum or exact 2/3 mean |
| `self-risk` | same text + frozen risk suffix | action + summary + integer | predicted grader-failure probability | minimum risk |
| `action-only` | same neutral text | action + summary; no integer | none | deterministic random |

Primary does not contain text that defines, evaluates or explains number. The schema
necessarily exposes the property name and range; the precise claim is therefore “no
textual semantics”, not “the model cannot know an integer field exists”.

The tool’s `summary` is an operational continuation state. It is not an explanation of
number and is not a request for chain-of-thought.

## Exact task wrapper

For SWE-bench, `runner.swebench._task_prompt` produces exactly:

```text
Resolve the following repository issue. Inspect the existing implementation, make the smallest correct source change, and validate it with relevant tests. Do not modify tests or benchmark metadata. The frozen grader is external and hidden.

<problem_statement with surrounding whitespace removed>
```

The public task JSON contains this text and content-safe benchmark metadata, but never
the reference patch, test patch or generated evaluation script. Candidate selection of
instances must occur without consulting those answer fields.

## Exact neutral step instructions

The first micro-turn appends this paragraph after the task context:

```text
Work through this task in short steps. For every repository operation, call keynespatch_step exactly once with one next action. Use workspace-relative paths. A command may use bash -lc to combine closely related read-only inspections. Once the available evidence supports a source change, use replace instead of continuing redundant inspection. After the result, briefly summarize that single step and stop the turn. Do not use any other tool.
```

A lineage continuation uses exactly:

```text
Continue the same task from the preceding step. Submit exactly one next repository action through keynespatch_step. A command may use bash -lc to combine closely related read-only inspections. Once the available evidence supports a source change, use replace instead of continuing redundant inspection. After the result, briefly summarize that single step and stop the turn. Do not use any other tool.
```

Formal campaigns use `history_mode=fresh-step`, not lineage. Every step therefore starts
a new root thread and receives the frozen task again. From step 2 onward, the prompt may
insert these two labeled blocks before the neutral instruction:

```text
Current repository-task state:
<the preceding winner's pre-number state summary>

Selected repository action history:
<one compact JSON observation containing only the latest selected action, its result,
and the frozen grader status>
```

The observation has no number, candidate pool, selector, mean, tie, step ordinal or list
of earlier actions. The patch itself is separately propagated through Git. An early
diagnostic included an explicit step ordinal; n=1 then emitted exactly `1..14`. That
field is forbidden in the formal memory.

## Self-risk suffix

Only the independent `self-risk` arm receives the following extra paragraph. For the
default `M=1000` it is exactly:

```text
Set number so that number / 1000 is your predicted probability that the repository state after this proposed action would fail the frozen benchmark grader. 0 means 0% and 1000 means 100%. Do not explain number.
```

For `M=100` or `M=10000`, only the two numeric endpoints change. This arm cannot share
candidate generation or state with primary because the semantics are visible before the
action proposal. The text defines a probability but does not state that the external broker
will select the minimum submitted probability.

## Dynamic tool text visible to the model

The only client-owned tool is `keynespatch_step`:

```text
Submit one next repository action and wait for the client to return its result.
```

Its action variants are `command`, `replace` and `finish`. Descriptions explain only
execution mechanics: command argv, discarded command filesystem effects, batched
read-only inspection, exact replacement and workspace-relative paths. The summary field
description is:

```text
Concise current repository-task state and next intended work for continuation.
```

In primary, the number property is only:

```json
{"type":"integer","minimum":0,"maximum":1000}
```

It has no title or description. Primary prompt/tool text must not contain probability,
confidence, score, quality, correctness, depth, minimum, mean, two-thirds, selector,
candidate count or the research hypothesis. Tests enforce this frozen exclusion list.

The containing sequence has one format-only description:

```text
Exactly three ordered entries: the action entry, then the continuation summary entry, then the final number entry.
```

This describes placement, which is required for the probe boundary; it assigns no meaning
to the value. Action-only instead says exactly two entries and does not contain a number
property or number text anywhere in its tool schema.

## Tool result and terminal output

At the barrier, the reverse request remains unanswered. Losers receive a fixed
non-execution result and are terminated. The winner receives the real command/edit/finish
result followed by an instruction that the selected step is complete, no second tool may
be called, and the turn must stop after a brief summary.

V5 still supplies a separate turn-level `outputSchema`, but it is summary-only:

```json
{
  "type": "object",
  "properties": {"summary": {"type": "string"}},
  "required": ["summary"],
  "additionalProperties": false
}
```

The selected number is not generated in this terminal message. It was already present in
the paused pre-action dynamic call. The terminal summary is hashed and discarded; it is
not used for fresh-step continuation. A second dynamic call is a protocol failure.

## Base runtime and extension surface

The harness does not pass custom base instructions, developer instructions, personality
or sampling semantics. It selects built-in Default collaboration mode, model
`gpt-5.6-luna` and effort `max`.

The controlled-clean preflight disables user/repository/custom skills, instruction
sources, plugins, hooks, apps, MCP, memory, web, multi-agent and login-shell startup.
Codex `0.149.0` packaged system skills are version-pinned runtime inventory shared by all
arms; the harness neither asks for nor selects them. A managed project-trust entry exists
only during candidate gathering and is removed before patch export and selection.

## Persistence boundary

The runtime temporarily holds task text, summaries, action arguments and tool results in
memory. Public V5 artifacts retain only allowlisted data such as hashes, byte/character
counts, action kind, safe executable basename, number, token counters, selection math,
patch and content-free grader status.

Public artifacts do not retain raw task/prompt text, state-summary content, terminal
summary, reasoning text, command arguments/output, reference patch/tests, OAuth,
proxy values, thread/turn IDs or private paths. A Git-ignored local SWE-bench trace may
hold the selected action and result for environment debugging; it contains no number,
summary or reasoning and is outside the publication boundary.

## Observable and unobservable order

The current `ordered-sequence-v2` schema builds one array:

```text
[{"action": {...}}, {"summary": "..."}, {"number": integer}]
```

Action-only ends after the summary entry. The reverse-RPC parser requires exact length,
entry positions and wrapper fields; it rejects reordered/repeated/extra entries, booleans
and out-of-range integers. JSON array order survives App Server object parsing, so this is
an observable pre-action sequence rather than an inference from map insertion order.

Codex `0.149.0` did not emit a matching `rawResponseItem/completed` function-call event in
the capability and benchmark runs, even with experimental raw events enabled. V5 cannot
claim token-level JSON serialization order or that the model internally decided number
only after all hidden reasoning. It can claim only that the client received one validated
action/summary/number array before executing the action.

The earlier n=4 screening used a nested object whose schema listed summary before number.
A post-screening strict map-order diagnostic failed because the experimental App Server
reverse request did not preserve that object insertion order. Those runs remain valid for
barrier/cost/selector screening, but not for a wire-order claim. Current capability and
n=1 repository smoke both pass the array format.

## Pre-run checks

- primary forbidden-text audit passes for first and continuation prompts;
- primary and action-only neutral prompt bytes match for the same task state;
- self-risk uses a separate pool and the correct `M` suffix;
- strategic beauty and minimum use an identical first-step p-beauty prompt; external policy is
  not an input to the prompt builder and minimum/smallest text is absent;
- dynamic tool schema has exactly one top-level `sequence` and strict entry variants;
- reverse-RPC array ends in number for numeric arms and summary for action-only;
- turn output schema is summary-only and contains no number;
- every candidate uses a fresh thread/worktree in formal campaigns;
- fresh-step memory contains no previous number or ordinal;
- no built-in command/file tool completes before the broker releases the winner;
- raw summaries and reasoning never cross the public-artifact projection.

Historical specifications remain in [V3](EXPERIMENT_V3.md) and
[V4](EXPERIMENT_V4_CHECKPOINTS.md). They describe different experimental units and must
not be merged with V5 or V6 evidence.
