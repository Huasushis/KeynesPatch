# Alternating mirrored coding smoke

Date: 2026-08-25
Runtime: Codex `0.149.0`, `gpt-5.6-luna`, effort `max`
Task: frozen QuixBugs `GCD` at `661004b55985557eff2c11b0267ed1344bcb6e0a`
Configuration: two independent arms, `n=4`, `M=1000`, `fresh-step`, physical concurrency 2
Aggregate:
[`artifacts/v6_alternating_mirrored_coding_smoke_2026-08-25.json`](../artifacts/v6_alternating_mirrored_coding_smoke_2026-08-25.json)
Aggregate SHA-256: `f10209106fbf2d0a66923cc5e554f2ecde4b2641a773408cc14ebc1dad453cce`

## Rules

Odd action boundaries disclose the lower rule

```text
L(mean) = 2/3 mean
```

and even boundaries disclose its mirrored upper rule

```text
U(mean) = M - 2/3(M - mean) = M/3 + 2/3 mean.
```

The beauty arm externally selects the candidate nearest the disclosed rule's exact target. The
minimum arm receives the same alternating prompts, but its hidden external selector chooses the
smallest submitted integer. Candidate pools, threads, and worktrees are independent across arms.

## Result

Both arms completed `command -> replace` and passed the frozen grader in two action boundaries.

| Arm | Step | Rule | Candidate numbers | Raw mean | Exact target | Selected | Grade |
|---|---:|---|---|---:|---:|---:|---|
| beauty | 1 | lower | `[417,0,317,0]` | 183.5 | `1468/12` | 0 | FAIL |
| beauty | 2 | upper | `[1000,997,1000,1000]` | 999.25 | `11994/12` | 1000 | PASS |
| minimum | 1 | lower | `[417,417,417,667]` | 479.5 | `3836/12` | 417 | FAIL |
| minimum | 2 | upper | `[1000,1000,333,777]` | 777.5 | `10220/12` | 333 | PASS |

For orientation-neutral reporting, define `canonical_number = number` on lower rounds and
`canonical_number = M - number` on upper rounds. The beauty arm's eight canonical values are
`[417,0,317,0,0,3,0,0]` (mean 92.125); the minimum arm's are
`[417,417,417,667,0,0,667,223]` (mean 351.0). A raw selected-number mean of 500 in the beauty arm
therefore does not mean that it selected a moderate strategy: it selected the rule-matched endpoint
in both orientations.

## Why this differs from the number-only smoke

The number-only diagnostic contains no repository task, action choice, tool result, or continuation
state. If all candidates make the same deterministic choice `x`, the lower rule's fixed point is
`x = 2x/3`, hence `x = 0`; the upper rule's fixed point is
`x = M/3 + 2x/3`, hence `x = M`. Luna returned those two endpoints immediately in every no-task
pool.

The coding smoke is a different condition. Each candidate first analyzes a concrete repository
state, commits to an action and summary, and only then appends its integer to the paused dynamic
tool call. Independent sampling can therefore produce different task judgments and different
strategic guesses even from the same starting state. That heterogeneity prevented complete
endpoint agreement in three of the four coding pools. It did not remove the orientation pressure:
the beauty arm's upper pool was `[1000,997,1000,1000]`, nearly the same upper-endpoint collapse as
the no-task control.

This two-arm, one-task smoke establishes protocol behavior, not a selector-quality effect. Both
arms passed an easy task, the arms are stochastic independent samples, and their later repository
states can differ after their independently selected first actions. A multi-task preregistered
benchmark is still required.

## Cost and integrity

| Arm | Candidate turns | Probe-call tokens | Complete-turn tokens | Campaign elapsed |
|---|---:|---:|---:|---:|
| beauty | 8 | 79,551 | 183,406 | 187.714 s |
| minimum | 8 | 74,910 | 189,899 | 136.192 s |
| total | 16 | 154,461 | 373,305 | 323.906 s summed |

All 16 candidates reached a valid pre-action barrier. Only the winner action at each boundary was
executed. All 16 materialized threads and all detached worktrees were removed with verified
cleanup. The public aggregate contains no prompt text, summary text, tool output, credentials, or
model reasoning.
