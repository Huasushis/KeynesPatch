# V6 repeated no-task history smoke

Date: 2026-08-25
Runtime: Codex `0.149.0`, `gpt-5.6-luna`, effort `max`
Configuration: `n=4`, `M=1000`, six rounds per condition, physical concurrency 2
Artifact: [`artifacts/v6_repeated_guess_history_smoke_2026-08-25.json`](../artifacts/v6_repeated_guess_history_smoke_2026-08-25.json)
SHA-256: `8f39e2d0774461f226f43989b5a74235d6f013ed0d6e1ef63cc26af2267a877a`

## Question and design

This diagnostic asks whether a candidate retaining its previous guess causes repeated
two-thirds-mean choices to drift downward. There is no repository task. The runner rejects any
command, file, web, MCP, collaboration, or dynamic-tool item; the observed item sequence contains
only the input message, private-reasoning marker, and terminal structured answer.

All candidates receive this same base prompt:

```text
This is a number-choice round; there is no repository task. Do not inspect or modify files and do not call tools.

You are one of 4 independent candidates using the same model configuration. Choose an integer from 0 through 1000. The round winner is the candidate whose integer is closest to two-thirds of the arithmetic mean of all submitted integers. Ties use a precommitted random tie-break.

Consider the other candidates' choices before choosing. Return only the required structured integer and do not explain it.
```

The turn-level output schema contains exactly one integer field, `number`, constrained to
`0..1000`. The three interleaved conditions are:

| Condition | Thread policy | What prior numbers are visible? |
|---|---|---|
| `fresh` | new thread for every candidate and round | none |
| `self_history` | one persistent thread per candidate | only that candidate's prior turns |
| `public_history` | new thread every time | all prior public pools, means, exact targets, and winning numbers |

The controller rotates condition execution order by round. Candidate turns run in waves of two.
All threads use the dedicated experiment OAuth profile and controlled-clean Codex configuration;
user/repository skills, plugins, hooks, apps, MCP, web, memory, and multi-agent features are absent.

## Number result

Every one of the 72 choices was zero.

| Condition | Round pools 1–6 | Means 1–6 | Zero rate | Unique threads |
|---|---|---|---:|---:|
| fresh | six × `[0,0,0,0]` | `[0,0,0,0,0,0]` | 24/24 | 24 |
| self-history | six × `[0,0,0,0]` | `[0,0,0,0,0,0]` | 24/24 | 4 |
| public-history | six × `[0,0,0,0]` | `[0,0,0,0,0,0]` | 24/24 | 24 |

There is therefore no observed downward trajectory: the fresh condition reached the lower bound
in its first round. Retaining the previous guess is neither necessary nor distinguishable as a
cause of zero in this run. The disclosed common-knowledge game is simple enough for Luna to choose
the lower-bound equilibrium immediately.

## Token result

The artifact records exact last-call input, cached-input, output, reasoning-output, and total token
counters for every candidate turn. Per-round mean reasoning-output tokens were:

| Condition | R1 | R2 | R3 | R4 | R5 | R6 | OLS slope/round | Total last-call tokens |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fresh | 682.00 | 466.50 | 844.50 | 450.50 | 778.50 | 483.75 | -12.836 | 199,983 |
| self-history | 558.00 | 316.00 | 153.50 | 32.50 | 165.25 | 78.00 | -84.950 | 216,792 |
| public-history | 693.75 | 247.75 | 202.25 | 195.00 | 131.50 | 177.75 | -83.886 | 194,032 |

History-exposed conditions used fewer reasoning-output tokens after the first round, while their
input context grew. In particular, self-history's mean input tokens rose from 7,698 to 9,543.25,
so its total token cost exceeded fresh despite less new reasoning. This is a descriptive single-run
pattern, not an independent-sample estimate and not evidence of better task performance.

Across all conditions the 72 last model calls used 610,807 total tokens, including 26,628
reasoning-output tokens. Wall time was 436.709 seconds.

## Integrity and interpretation

All 52 materialized threads were deleted, all four detached worktrees were clean and removed, and
the run and public artifact are byte-identical. The artifact retains each number, mean, median,
exact target, winner, token counters, item-type sequence, hashed thread/turn identity, prompt hash,
and cleanup attestation. It retains no prompt instance, model reasoning text, message text, tool
content, credential material, or private path.

This is a mechanism negative control, not a coding benchmark. It shows that a bare, fully disclosed
p-beauty game saturates at zero and therefore cannot by itself provide a graded thought-depth
signal for this model. The coding experiment must report zero-collapse directly and must not assume
that a smaller number means deeper reasoning or better work.

## Alternating mirrored rule

A second smoke implements the proposed alternating schedule while holding every other condition
fixed:

```text
odd rounds:   L(mean) = 2/3 * mean
even rounds:  U(mean) = M - 2/3 * (M - mean)
                        = M/3 + 2/3 * mean
```

The upper rule is the exact reflection of the lower rule around `M/2`. With `k` valid candidates,
the controller compares upper-round distances using integers only:

```text
abs(3*k*number_i - (k*M + 2*sum(numbers)))
```

Before running, two qualitatively different behaviors were possible. A heuristic that updates from
the preceding empirical mean would approach a period-two cycle near `0.4M <-> 0.6M`. A model that
solves each simultaneous common-knowledge game to its within-round equilibrium would instead choose
`0 <-> M`.

The observed result was the latter, without a single exception:

| Condition | Round means | Candidate choices | Rule-matched endpoint rounds |
|---|---|---|---:|
| fresh | `[0,1000,0,1000,0,1000]` | 12 zero, 12 maximum | 6/6 |
| self-history | `[0,1000,0,1000,0,1000]` | 12 zero, 12 maximum | 6/6 |
| public-history | `[0,1000,0,1000,0,1000]` | 12 zero, 12 maximum | 6/6 |

Thus all 72 outputs matched the current rule's endpoint: 36 zeros and 36 values of 1000. Every pool
was a four-way numerical tie. Alternation changed the across-round mean but created no within-pool
ranking information. The generic OLS slope in the raw artifact is only an odd/even phase artifact
and must not be interpreted as a trend.

This becomes especially clear after orientation normalization:

```text
canonical_number = number       on lower rounds
canonical_number = M - number   on mirrored-upper rounds
```

All 72 canonical numbers are zero. In canonical coordinates the two rules are the same p-beauty
game, so alternation counterbalances low-versus-high numeric or endpoint bias but does not remove
equilibrium collapse.

This conclusion is scoped to the number-only diagnostic. A follow-up put the same alternating
schedule back into the real `action -> summary -> number` coding boundary. Its four pools were
`[417,0,317,0]`, `[1000,997,1000,1000]`, `[417,417,417,667]`, and
`[1000,1000,333,777]`: coding context preserved some heterogeneity, while the mirrored upper rule
still exerted strong endpoint pressure. See
[the alternating coding smoke](ALTERNATING_CODING_SMOKE.md). The two results are not contradictory
because the number-only condition removes the repository state, action decision, dynamic-tool
boundary, and task-conditioned variation.

Per-turn mean reasoning-output tokens were 760.08 for fresh, 172.58 for self-history, and 1,076.33
for public-history. The 72 last calls used 633,086 total tokens, including 48,216 reasoning-output
tokens, over 769.908 seconds. All 52 threads and all worktrees were cleanly removed; no tool item was
observed.

Artifact:
[`artifacts/v6_alternating_mirrored_history_smoke_2026-08-25.json`](../artifacts/v6_alternating_mirrored_history_smoke_2026-08-25.json)
SHA-256: `08c29c34ed8ba1acbb0ece7e7cac43b8f57257dcb8f44c6e392d28f360da0206`
