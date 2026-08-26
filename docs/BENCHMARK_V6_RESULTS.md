# V6 eight-task strategic-routing benchmark

Date: 2026-08-25
Runtime: Codex `0.149.0`, `gpt-5.6-luna`, effort `max`
Design: eight SWE-bench Lite tasks, four independent arms per task, `n=4`, `M=1000`,
at most ten action boundaries, physical candidate concurrency 2
Public artifact:
[`artifacts/v6_swebench_8task_full_comparison_2026-08-25.json`](../artifacts/v6_swebench_8task_full_comparison_2026-08-25.json)
Artifact SHA-256: `2e7cc2594abbf700e208bc0656763c93602afd959b2c6be748ed7e80873f48dd`
Frozen manifest SHA-256:
`b89de5d794c39261a36a6c06e346bfa96d646e5f58219d99545c0ae6b0f12468`
Final private index SHA-256:
`633c3530d9e5119076f3b765698f2490fa9111d6f5d279ff876492666fbcaf21`

## Result in one paragraph

All 32 allocated task-arm cells reached a cleanup-verified PASS or FAIL outcome; there were no
protocol-failure cells. Strategic beauty passed 2/8 tasks, hidden minimum passed 3/8, self-risk
passed 2/8, and action-only/random passed 3/8. Beauty and minimum agreed on seven tasks; the
only discordant task was `django__django-11620`, where minimum passed and beauty failed. The
paired pass-rate difference is therefore -12.5 percentage points from the beauty perspective,
but the two-sided exact sign-test value is `p=1.0`: one discordant task is not evidence that
minimum is better. The run establishes a working and non-degenerate routing mechanism, not a
quality advantage for any selector.

## Frozen scope and provenance

The task list and arm order were frozen before any V6 outcome on these tasks was visible. Each
task uses the dataset base commit, an already cached official SWE-bench evaluation image, an
empty-patch FAIL gate, and the `swebench==5.0.2` harness. Candidates did not receive the
reference patch, test patch, generated evaluation script, or grader output.

The eight instances cover seven repositories. They are a deliberately selected cached
convenience sample, not a random or representative sample of SWE-bench Lite. The identities
were originally selected without answers before historical V5 generation, but the decision to
reuse all eight for V6 was made after the V5 outcome matrix was known. Only the V6 outcomes
were unseen at V6 freeze time. The within-task V6 comparison is well defined; the aggregate
pass rates are not a fresh estimate of general SWE-bench performance.

The two strategic arms used the same candidate-facing alternating p-beauty rule. Odd
boundaries used `2/3 * mean`; even boundaries used
`M - 2/3 * (M - mean)`. Beauty followed the disclosed target. Hidden minimum selected the
smallest raw integer without disclosing that selector replacement. The arms generated separate
candidates, threads, worktrees, summaries, patches, and trajectories. The strict analyzer
verified identical first-boundary strategic prompt hashes within every task.

Self-risk disclosed that `number / 1000` predicts frozen-grader failure after the proposed
action. Its external minimum selector was not disclosed. The frozen manifest described this
disclosure too broadly; a post-start documentation-only amendment records the actual prompt
attestation. The amendment was written after 11 terminal outcomes were visible and is not
presented as preregistration.

## Task-level outcome matrix

Each entry is `grade / completed boundaries`.

| SWE-bench Lite instance | Beauty | Hidden minimum | Self-risk | Action-only/random |
|---|---:|---:|---:|---:|
| `pytest-dev__pytest-5495` | FAIL / 5 | FAIL / 10 | FAIL / 10 | FAIL / 10 |
| `django__django-15996` | FAIL / 10 | FAIL / 10 | FAIL / 10 | FAIL / 10 |
| `matplotlib__matplotlib-18869` | FAIL / 10 | FAIL / 10 | FAIL / 10 | FAIL / 10 |
| `mwaskom__seaborn-3010` | PASS / 2 | PASS / 1 | PASS / 2 | PASS / 4 |
| `scikit-learn__scikit-learn-13439` | PASS / 3 | PASS / 2 | PASS / 4 | PASS / 3 |
| `sympy__sympy-11897` | FAIL / 10 | FAIL / 10 | FAIL / 10 | FAIL / 10 |
| `pydata__xarray-4248` | FAIL / 10 | FAIL / 10 | FAIL / 10 | FAIL / 10 |
| `django__django-11620` | FAIL / 10 | PASS / 3 | FAIL / 10 | PASS / 9 |

| Arm | PASS | FAIL | Observed rate | Descriptive Wilson 95% interval |
|---|---:|---:|---:|---:|
| strategic / beauty | 2 | 6 | 25.0% | 7.1%–59.1% |
| strategic / hidden minimum | 3 | 5 | 37.5% | 13.7%–69.4% |
| self-risk / hidden minimum prediction | 2 | 6 | 25.0% | 7.1%–59.1% |
| action-only / random | 3 | 5 | 37.5% | 13.7%–69.4% |

The primary beauty-versus-minimum pairs are: both PASS 2, both FAIL 5, beauty-only PASS 0,
and minimum-only PASS 1. The exact sign test discards the seven tied outcomes and has only one
discordant observation, so its two-sided value is `1.0`. Secondary task outcomes are also
sparse: beauty exactly matches self-risk, and minimum exactly matches action-only. None of
these eight-task patterns supports an efficacy claim or equivalence claim.

## Strategic-number behavior

The disclosed rule changed the number distribution substantially relative to historical V5.
Values covered the full 0–1000 range, and same-pool counterfactual selectors often preferred
different numeric values.

| Diagnostic | Beauty | Hidden minimum |
|---|---:|---:|
| submitted / eligible integers | 238 / 238 | 221 / 221 |
| submitted raw mean | 529.75 | 546.66 |
| submitted orientation-canonical mean | 283.83 | 297.66 |
| selected raw mean | 508.90 | 339.50 |
| selected orientation-canonical mean | 192.37 | 301.32 |
| raw endpoint values | 68/238 (28.6%) | 55/221 (24.9%) |
| canonical zero values | 66/238 (27.7%) | 55/221 (24.9%) |
| selector-tie boundaries | 32/60 (53.3%) | 18/56 (32.1%) |
| same-pool minimum/beauty value disagreement | 35/60 (58.3%) | 35/56 (62.5%) |

For an even mirrored boundary, the canonical number is `M - raw_number`. This makes the
nominal strategic direction comparable across orientations. Hidden minimum still selects the
smallest **raw** number on those even boundaries, which becomes a large canonical number. That
is why its selected canonical mean can exceed the pool's canonical mean. This is expected from
the frozen selector and is not a data error.

The following table reports the mean of task-level pool means and selected values at each
boundary. `k` is the number of campaigns still active at that boundary. Later rows are
conditioned on survival because some campaigns passed or stopped earlier.

| Step | Orientation | Beauty k | Beauty pool canonical mean | Beauty selected canonical mean | Minimum k | Minimum pool canonical mean | Minimum selected canonical mean |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | lower | 8 | 379.09 | 281.00 | 8 | 253.06 | 43.38 |
| 2 | mirrored upper | 8 | 299.12 | 170.50 | 7 | 261.46 | 478.71 |
| 3 | lower | 7 | 317.07 | 186.43 | 6 | 335.71 | 69.50 |
| 4 | mirrored upper | 6 | 230.00 | 190.00 | 5 | 243.40 | 451.60 |
| 5 | lower | 6 | 332.67 | 278.00 | 5 | 344.55 | 233.40 |
| 6 | mirrored upper | 5 | 138.35 | 68.40 | 5 | 275.50 | 442.40 |
| 7 | lower | 5 | 349.35 | 263.40 | 5 | 422.60 | 216.80 |
| 8 | mirrored upper | 5 | 296.80 | 213.40 | 5 | 227.25 | 421.00 |
| 9 | lower | 5 | 177.90 | 0.00 | 5 | 464.95 | 285.60 |
| 10 | mirrored upper | 5 | 239.15 | 218.20 | 5 | 180.30 | 501.00 |

Within campaigns, beauty has 52 adjacent canonical-mean transitions: 26 decrease and 26
increase. Hidden minimum has 48: 25 decrease and 23 increase. Beauty's change has mean
`-26.87` and median `+0.50`; minimum's has mean `-14.65` and median `-39.63`. The ranges are
wide (`-462.25..+599.00` and `-464.50..+470.25`, respectively). There is no stable monotonic
mean descent in these coding trajectories.

The candidate-turn Pearson correlations are descriptive repeated measurements, not causal or
independent estimates. For beauty, canonical number versus probe total tokens is `-0.340` and
versus probe reasoning tokens is `-0.336`. For minimum they are `-0.137` and `-0.139`; its raw
number versus total tokens is `+0.018`. These data do not support the simple hypothesis that a
larger strategic number is a monotonic measure of more pre-action computation. They also do
not prove that the disclosed routing choice has no subtler information.

Every public cell contains each candidate integer, pool sum/mean/variance, raw and canonical
selected value, exact target, tie set, winner, per-call token counters, elapsed time, action
kind, patch hash, and grader status. It also contains both raw and canonical adjacent mean
changes. No private reasoning text is needed to reconstruct these summaries.

## Self-risk calibration

Self-risk produced 257 selection-eligible predictions with mean `0.4110`; the 66 selected
minima average only `0.1417`. Of 257 eligible proposals, 231 have a strictly identifiable
post-action outcome and 26 unexecuted loser replacements remain unknown.

| Calibration set | Known outcomes | Mean predicted failure | Empirical failure | Brier score |
|---|---:|---:|---:|---:|
| all candidates with identifiable outcome | 231 | 0.4367 | 0.9913 | 0.4409 |
| selected and executed actions | 66 | 0.1417 | 0.9697 | 0.7188 |
| final boundary per task | 8 | 0.0894 | 0.7500 | 0.5957 |

Selecting the smallest prediction preferentially selected severe optimism and made selected
action calibration worse. The two self-risk task passes do not provide an outcome advantage:
they are the same two tasks passed by beauty, while minimum and action-only each pass one
additional task.

## Cost, completeness, and privacy

| Arm | Boundaries | Valid / expected proposals | Probe-call tokens | Complete-turn tokens | Summed campaign minutes |
|---|---:|---:|---:|---:|---:|
| strategic / beauty | 60 | 238 / 240 | 3,143,655 | 14,572,190 | 216.59 |
| strategic / hidden minimum | 56 | 221 / 224 | 2,941,123 | 11,815,858 | 190.51 |
| self-risk / hidden minimum | 66 | 257 / 264 | 2,947,171 | 8,514,703* | 131.25 |
| action-only / random | 66 | 263 / 264 | 2,959,936 | 9,977,716 | 139.72 |
| **total** | **248** | **979 / 992** | **11,991,885** | **44,880,467*** | **678.08** |

`*` One self-risk candidate has no observable usage. Missing usage remains null and makes the
combined token total a lower bound; it is not filled with zero. Because cells ran serially,
the batch wall clock was 40,685,635 ms, about 11 hours 18 minutes. Physical concurrency was
two candidates within a cell. All 32 campaign records attest verified thread deletion and
worktree removal.

The public artifact passed an explicit privacy scan. It contains no prompt text, continuation
summary text, raw action content, tool output, chain-of-thought, reasoning text, OAuth material,
thread IDs, or local paths. It retains hashes, counts, numeric telemetry, action kinds, and
grades needed for independent recomputation.

## Interpretation and next gate

Engineering status is **GO**: isolated OAuth, fresh-step state, dynamic-call barriers,
winner-only execution, official grading, telemetry, cleanup, strict replay, and privacy
projection all completed across the full matrix.

Selector-efficacy status is **inconclusive / unsupported**. The mechanism now has real numeric
diversity and frequent selector disagreement, so the old V5 degeneracy is fixed. Nevertheless,
eight tasks and one trajectory per arm produced only one discordant primary outcome. The
observed 3/8 versus 2/8 difference is compatible with ordinary trajectory sampling.

A full `n in {1,2,4,8} × M in {100,1000,10000}` outcome factorial would multiply the most
expensive part of the study before establishing a stable task-level effect. The next outcome
study should spend budget on more independent tasks and repeated independent arm runs at the
current `n=4, M=1000`, while retaining action-only as a baseline. A smaller mechanics-only
substudy can vary `n` and `M` to measure normalized distributions, endpoints, ties, and selector
divergence without treating those pools as extra efficacy replicates. Under the lower rule,
minimum and beauty are value-equivalent for nonnegative `n<=2`; under the mirrored upper rule,
beauty is the reflected counterpart and can already diverge from raw minimum at `n=2`.

## Reproduction

With all Git-ignored source campaigns and cached bases available:

```bash
make v6-benchmark-analysis \
  KP_V6_BENCHMARK_ARTIFACT=work/v6-swebench-8task-full-comparison-recomputed.json
sha256sum work/v6-swebench-8task-full-comparison-recomputed.json
```

The expected SHA-256 is
`2e7cc2594abbf700e208bc0656763c93602afd959b2c6be748ed7e80873f48dd`.
The analyzer refuses partial matrices and recomputes selection arithmetic, mirrored canonical
values, prompt/task identity, task-level contrasts, self-risk calibration, token totals, source
hashes, and the privacy boundary from the 32 raw campaigns.
