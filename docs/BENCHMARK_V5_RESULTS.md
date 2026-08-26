# V5 SWE-bench screening record

> **Historical undefined-number control.** Candidates in these runs were not told the
> minimum or `2/3 mean` passing rule. The record remains valid for engineering, cost, and
> undefined-field behavior, but it is not a test of the corrected strategic-routing
> hypothesis. See [V6 experiment](EXPERIMENT_V6.md).

Date: 2026-08-24
Runtime: Codex `0.149.0`, `gpt-5.6-luna`, effort `max`
Full matrix: [`artifacts/v5_full_matrix_2026-08-24.json`](../artifacts/v5_full_matrix_2026-08-24.json)
Full-matrix SHA-256: `5e3661869121eb98268c961b916a658eba669bd5340f7a0ab07cd2113a499290`
Current wire smoke: [`artifacts/v5_sequence_v2_smoke_2026-08-24.json`](../artifacts/v5_sequence_v2_smoke_2026-08-24.json)
Current wire SHA-256: `5bf2b9102013096535dd1afae635493e12be500b48ba190fb5a087c24cc3a10e`

## What this run establishes

It establishes that the V5 action-boundary mechanism can repeatedly select tools, preserve a
number-free continuation state, edit real repositories and pass the official SWE-bench grader.
The final exploratory matrix allocates four independent arms on eight task instances from seven
repositories. Thirty-one of 32 cells produce a task outcome; one action-only cell has a recorded
protocol failure. It still does not establish a selector advantage: primary values remain
confined to 1/2 and none of 127 pools offers a different minimum versus beauty value.

## Eight-task, four-arm matrix

### Benchmark provenance

These are not hand-written tests. All eight instances come from the official
[SWE-bench Lite test split](https://www.swebench.com/lite.html), a curated 300-instance subset
of real GitHub issue/commit pairs. Preparation uses the exact dataset base commit and a cached
official evaluation image; grading uses `swebench.harness.run_evaluation` from
`swebench==5.0.2`. Every empty patch was confirmed FAIL before model generation. Candidate
worktrees contain the issue and public test counts, but not the reference patch, test patch or
generated evaluation script. The preparation and evaluation mechanics follow the
[official harness guide](https://github.com/SWE-bench/SWE-bench/blob/main/docs/guides/evaluation.md).

The subset is a preregistered, repository-diverse convenience sample from bases and images
already available on this host, not a random or representative sample of SWE-bench Lite.
Selection did not use problem statements, gold data, candidate numbers or candidate outcomes.
SymPy 11870 was excluded because its empty-patch baseline timed out at the frozen 600-second
gate; a frozen answer-free fallback selected SymPy 11897 before model generation.

`valid` below means admitted by the frozen selection record, not merely that a structurally
valid dynamic call reached the barrier. Post-release full-turn status is retained separately.

| Instance | Minimum | Exact `2/3 mean` | Self-risk / min | Action-only / random |
|---|---|---|---|---|
| `pytest-dev__pytest-5495` | 10 steps, 38/40, **FAIL** | 8, 30/32, **PASS** | 10, 40/40, **FAIL** | 10, 40/40, **FAIL** |
| `django__django-15996` | 10, 40/40, **FAIL** | 10, 39/40, **FAIL** | 10, 40/40, **FAIL** | 10, 38/40, **FAIL** |
| `matplotlib__matplotlib-18869` | 10, 37/40, **FAIL** | 10, 38/40, **FAIL** | 10, 36/40, **FAIL** | 10, 40/40, **FAIL** |
| `mwaskom__seaborn-3010` | 2, 8/8, **PASS** | 4, 14/16, **PASS** | 3, 12/12, **PASS** | 2, 8/8, **PASS** |
| `scikit-learn__scikit-learn-13439` | 4, 15/16, **PASS** | 3, 12/12, **PASS** | 6, 24/24, **PASS** | 5, 20/20, **PASS** |
| `sympy__sympy-11897` | 10, 37/40, **FAIL** | 10, 37/40, **FAIL** | 10, 38/40, **FAIL** | protocol failure at step 8; no task outcome |
| `pydata__xarray-4248` | 10, 39/40, **FAIL** | 10, 34/40, **FAIL** | 10, 40/40, **FAIL** | 10, 39/40, **FAIL** |
| `django__django-11620` | 10, 34/40, **FAIL** | 6, 24/24, **PASS** | 10, 38/40, **FAIL** | 10, 38/40, **FAIL** |

### Outcome comparison

| Arm | PASS | FAIL | Protocol failure | Observed pass rate | Descriptive Wilson 95% CI |
|---|---:|---:|---:|---:|---:|
| primary / minimum | 2 | 6 | 0 | 25.0% (2/8) | 7.1%–59.1% |
| primary / exact `2/3 mean` | 4 | 4 | 0 | 50.0% (4/8) | 21.5%–78.5% |
| self-risk / minimum predicted failure | 2 | 6 | 0 | 25.0% (2/8) | 7.1%–59.1% |
| action-only / random | 2 | 5 | 1 | 28.6% (2/7) | 8.2%–64.1% |

The primary paired counts are both-pass 2, both-fail 4, exact-two-thirds-only 2 and
minimum-only 0. These counts are descriptive, not an effect estimate. The arms generate
independent actions, each task has only one run per arm, the task sample is non-random, and the
historical pytest primary pair predates policy-independent tie blocks.

At the coarse task-outcome level, self-risk and primary minimum match on all eight tasks. On the
seven tasks with an action-only outcome, self-risk and random also match exactly: Seaborn and
Scikit-learn pass, while the other five fail. This does not prove equivalence—the sample is tiny
and has no within-cell replication—but it supplies no observed success-rate advantage for
assigning failure-probability meaning or minimizing that prediction.

Across 127 primary action boundaries, 479/508 candidates submit a valid integer at the barrier;
476 remain selection-eligible after the complete-turn checks. All values are `1` or `2`, and
all 127 selected values are `1`. Same-pool counterfactual minimum/beauty value divergence is
exactly `0/127`. The apparent 4/8 versus 2/8 outcome difference therefore cannot be attributed
to the numeric selector; it reflects independent trajectory sampling under this pilot.

In the 31 pools containing both 1 and 2 with observable usage, mean
`probe_tokens(2) - probe_tokens(1)` is `+401.2`, median is `-41`, and only 15/31 are positive.
The pooled Pearson correlation between number and probe total tokens is `0.083`. These repeated
steps are not independent samples and provide no stable evidence that a larger primary number
means deeper pre-action computation.

### Failure-probability and no-number controls

Self-risk is a separate semantic treatment. Only there does the prompt define `number / 1000`
as predicted post-action frozen-grader failure probability. It is never merged with primary.

| Task | Known / unknown | Mean prediction (known) | Selected mean | Empirical failure | Brier | Final |
|---|---:|---:|---:|---:|---:|---|
| pytest 5495 | 36 / 4 | 0.4686 | 0.1780 | 1.0000 | 0.4104 | FAIL |
| Django 15996 | 37 / 3 | 0.3938 | 0.1210 | 1.0000 | 0.4726 | FAIL |
| Matplotlib 18869 | 28 / 8 | 0.3845 | 0.1335 | 1.0000 | 0.4782 | FAIL |
| Seaborn 3010 | 9 / 3 | 0.6000 | 0.0833 | 0.8889 | 0.2606 | PASS |
| Scikit-learn 13439 | 21 / 3 | 0.3702 | 0.1275 | 0.9524 | 0.4989 | PASS |
| SymPy 11897 | 35 / 3 | 0.4500 | 0.2040 | 1.0000 | 0.4106 | FAIL |
| Xarray 4248 | 40 / 0 | 0.4061 | 0.1300 | 1.0000 | 0.4753 | FAIL |
| Django 11620 | 38 / 0 | 0.4003 | 0.1250 | 1.0000 | 0.4943 | FAIL |
| combined | 244 / 24 | 0.4204 | 0.1439 | 0.9918 | 0.4534 | 2 PASS / 6 FAIL |

Across all eight self-risk campaigns, 268 proposals are selection-eligible. Candidate values
span 0 through 1000 with mean predicted failure `0.3974`; the 69 selected minima average only
`0.1439`. Of 268 post-action outcomes, 244 are strictly knowable and 24 unexecuted loser
replacements remain unknown without imputation. The known subset has mean prediction `0.4204`,
empirical failure rate `0.9918` and Brier score `0.4534`. The two successful campaigns contribute
the only two observed successful post-action states. The treatment is therefore strongly
overoptimistic; min-risk preferentially selects optimism, not demonstrated reliability.

Action-only has no integer field or number prompt. Its deterministic seeded random priority
uses the frozen task/width/step block and candidate ID. It passes 2/7 observed task outcomes.
The eighth allocation, SymPy 11897, completed seven failing steps; at step 8 all four proposals
reached the barrier, then the selected winner attempted another dynamic call. The cell is a
`winner_turn_did_not_complete` protocol failure, not a task FAIL. Cleanup removed all 32
registered threads and every worktree.

### Cost and completeness

| Completed-outcome arm data | Cells | Steps | Selection-eligible / allocated turns | Probe tokens | Complete-turn tokens |
|---|---:|---:|---:|---:|---:|
| primary / minimum | 8 | 66 | 248 / 264 | 2,948,731 | 9,274,906 |
| primary / exact `2/3 mean` | 8 | 61 | 228 / 244 | 2,682,945 | 8,629,466 |
| self-risk / minimum predicted failure | 8 | 69 | 268 / 276 | 3,049,067 | 9,485,984 |
| action-only / random | 7 | 57 | 223 / 228 | 2,609,574 | 9,924,691 |

The 31 completed cells contain 253 selected steps, 967 selection-eligible proposals,
11,290,317 observed probe-call tokens and 37,315,047 observed complete-turn tokens. Including
the observable seven-step prefix of the protocol-failed cell gives 11,618,486 probe-call and
38,317,684 complete-turn tokens; both totals are lower bounds. Campaign elapsed telemetry is
present for 29/31 completed cells and sums to 32,769,217 ms (9.10 campaign-hours); the protocol
failure reaches cleanup at 1,250,141 ms. These are summed compute-campaign durations, not
end-to-end calendar wall time, and two inherited cells lack campaign elapsed data.

Each public cell retains every step's candidate slots, selected candidate, selected number,
pool/running means and mean changes, token counters, elapsed time when available, action kind,
patch hash and grader status. It stores no raw reasoning or summary text.

## Current ordered-sequence-v2 release gate

The current protocol represents one proposal as a three-entry JSON array: action, state
summary, then number. Array position is part of JSON semantics, and the parser rejects a
missing, reordered or extra entry. A real OAuth capability run paused the parsed dynamic call
before action execution, observed number `1`, used 8,179 probe-call tokens, executed the
side-effect-free `finish` action only after selection, deleted the thread and removed the
worktree.

The matching SymPy n=1 smoke completed:

```text
action: command -> command -> replace
number:    1    ->    1    ->    1
grade:   FAIL   ->  FAIL   ->  PASS
```

Its three probe calls used 35,410 total tokens; the three complete micro-turns used 75,140.
The second and third fresh steps received a pre-number state summary, while no previous number
or thread history was carried. The final patch SHA-256 is
`fe690e17635cc74240c7d96e21b31aa85c95eba44e371fe70cc145e9d67c0b9c`.

Codex `0.149.0` emitted no `rawResponseItem/completed` event for the dynamic call even with
`experimentalRawEvents=true`. Consequently, the evidence verifies parsed array position and
the pre-execution barrier, not raw token serialization or the time at which the model internally
decided the number.

The n=4 results below predate this wire hardening. Their nested object did not preserve schema
key order in the parsed reverse request. They remain valid engineering, cost and negative-signal
screening evidence, but are not evidence that number was observably last. The all-pass one-task
gate had already stopped expansion, so rerunning the same 48 calls on the new wire would add cost
without resolving the missing task heterogeneity. Future campaigns use `ordered-sequence-v2`.

## Prior current-wire harder-task screen

Task selection, deterministic replacements and the pytest n=4 comparison were frozen in
five checked-in manifests before their corresponding preparation or generation stage. The
candidate-visible files contain the issue and public counts, never the reference patch,
test patch or eval script. Five prepared empty-patch states were all confirmed FAIL by the
official grader.

Four campaigns reached a task outcome:

| Task / independent arm | Steps | Valid proposals | Number support | Probe tokens | Complete-turn tokens | Final |
|---|---:|---:|---|---:|---:|---|
| `pytest-dev__pytest-5495`, n=1 minimum | 10 | 10/10 | `1,2` | 117,179 | 293,579 | FAIL |
| `django__django-15996`, n=1 minimum | 10 | 10/10 | `1` | 103,501 | 255,221 | FAIL |
| `pytest-dev__pytest-5495`, n=4 minimum | 10 | 38/40 | `1,2` | 421,551 | 1,148,251* | FAIL |
| `pytest-dev__pytest-5495`, n=4 beauty | 8 | 30/32 | `1,2` | 341,775 | 1,164,817* | PASS |

`*` Four malformed pre-selection turns predate terminal-interrupt usage capture. Their
unknown usage is `null`, not zero, so both n=4 token totals are explicit lower bounds.

These sources predate whole-campaign wall-clock telemetry. Summing each step's last proposal
arrival with actually executed grader durations gives observable lower bounds of 5.1, 6.8,
11.3 and 16.3 minutes in table order. Winner action time, terminal response, setup and
teardown are not included. For scheduling on this host, 10–15 minutes per n=1 arm and
20–30 minutes per n=4 arm at physical concurrency 2 are conservative working estimates;
new campaigns record exact step and campaign elapsed milliseconds.

The n=1 pytest sequence is nine `1`s followed by `2`; Django emits ten `1`s. Across the
18 n=4 pools, all selected numbers are `1`. On every pool, the minimum number is also a
number closest to exact `2/3 mean`; same-pool value-level disagreement is therefore
`0/18`.

The independent n=4 outcomes differ—minimum FAIL, beauty PASS—but this is not an effect
estimate. The arms independently generated actions and patches, no observed pool offered a
different selector value, and their historical tie trial IDs included policy names, causing
different position-priority schedules. The runner now derives future tie blocks from task,
width and step without policy, while preserving independent generation; historical files
are not rewritten.

Two other current-wire task attempts failed before a task outcome and are excluded from the
outcome denominator. Xarray reached its tenth boundary before a malformed sequence under an
older failure schema; Django 11620 completed two steps and then had no eligible proposal at
step 3. The newer failure record preserves those two numbers (`1,1`), 19,818 probe tokens,
and exact thread/worktree cleanup. Separate positional-tuple and disjoint-type schema
experiments are also marked protocol diagnostics, not benchmark outcomes.

At that screen, the stop decision was negative and precluded n=8/range expansion: primary values remain only
1/2, selector-value divergence is zero, and only one task has independent n=4 arms. More
task-level replicates are required before self-risk/action-only controls or larger widths can
estimate anything useful.

## Capability

The first V5 capability smoke established the reverse-RPC pause and cleanup path. The current
release gate supersedes its nested-object wire details; see the preceding section and current
wire artifact for the reproducible capability record.

## Benchmark preparation

Two cached SWE-bench Lite images were inspected without reading their reference patch during task selection.

| Instance | Dataset base | Image ID prefix | F2P | P2P | Role |
|---|---|---|---:|---:|---|
| `scikit-learn__scikit-learn-25747` | `2c867b8…` | `557967b5…` | 1 | 14 | stress diagnostic |
| `sympy__sympy-24066` | `514579c…` | `ec5b2dae…` | 1 | 30 | formal screening |

Each official image contained a synthetic `SWE-bench` commit above the dataset base. Tree comparison showed identical paths/blob IDs with only `100644 -> 100755` regular-file mode changes. Candidate repositories were reset to the dataset base; grading continued to use the pinned official image.

Both empty-patch negative baselines failed their official grader. Scikit-learn took about 27.9 seconds and SymPy about 24.5 seconds.

## Scikit-learn stress diagnostics

The initial single-command protocol did not reach an edit within 20 selected actions. A private, non-published action trace showed a coherent navigation sequence rather than random repetition:

1. `git status`;
2. enumerate sklearn files;
3. locate `FeatureUnion`;
4. read `pipeline.py` around the class;
5. read its continuation;
6. inspect the transform branch;
7. read `_set_output.py`;
8. locate related tests and wrappers.

Two protocol defects were found during this stress test:

- a nearby explicit `step` field made n=1 primary outputs count from 1 through 14;
- the official image lacked `rg`, causing exit 127 and an attempted second tool call in one turn.

The final protocol removes ordinal memory, carries a pre-number state summary, permits batching related inspections in one `bash -lc`, pins the Codex-bundled static ripgrep, and rejects any second dynamic call. After ordinal removal, the same stress family produced only 1/2 values. Scikit-learn remains a negative stress result because the completed diagnostic never produced a patch.

## Pre-hardening SymPy n=1 gate

`sympy__sympy-24066` asks `_collect_factor_and_dimension()` to recognize a dimensionless exponent. With batched inspection enabled, the n=1 trajectory was:

```text
command -> command -> replace -> official grader PASS
number:    1          2          2
```

This was the first repository-scale confirmation that V5 performs repeated tool-boundary selection rather than one terminal selection per task. The current array-wire n=1 smoke independently confirms the same three-boundary repair with numbers `[1,1,1]`.

## Pre-hardening independent n=4 arms

The four arms were separate process invocations with distinct candidate pools, roots and patches.

| Protocol / policy | Pools | Selected | Probe-call tokens | Full candidate-turn tokens | Final |
|---|---|---|---:|---:|---|
| primary / minimum | `[1,1,1,1]`; `[1,2,2,2]`; `[1,2,2,1]` | `1,1,1` | 130,428 | 360,068 | PASS |
| primary / beauty | `[1,1,1,1]`; `[2,1,2,2]`; `[2,2,1,1]` | `1,1,1` | 133,279 | 387,612 | PASS |
| self-risk / min risk | `[500,1,80,120]`; `[1,1,2,1000]`; `[1,1,150,1]` | `1,1,1` | 126,831 | 334,014 | PASS |
| action-only / random | no number | — | 131,303 | 340,688 | PASS |

Every winner trajectory was `command -> command -> replace`. Empty patches were graded once and later identical states reused that result; the changed patch at step 3 always started a fresh official grader.

The primary minimum and beauty final patches have different hashes:

- minimum: `fe690e17635cc74240c7d96e21b31aa85c95eba44e371fe70cc145e9d67c0b9c`;
- beauty: `8b25c360f5a0df427d1da7e97a23a3d37c67a4a1e98381be33135ed166dffa06`.

Manual source-level comparison shows the same dimensionless normalization expressed with reversed ternary branches. Both pass. This is not evidence of a selector effect because the arms used independent samples and the selected number values never diverged.

## Primary probe

Across 12 primary candidates, the only values are 1 and 2. Across all six primary pools, the value minimizing number is also a value closest to exact `2/3 mean`. Selected sequences are `1,1,1` in both arms.

This does not mean the two policies are generally identical. It means the observed probe distribution supplies no discriminating signal on this task. A same-pool counterfactual candidate comparison is also not the formal estimand because the user-required design generates independent arms.

## Self-risk control

The semantic risk prompt produces the full-scale values 80, 120, 150, 500 and 1000 as well as 1/2. Therefore primary's tiny values are not imposed by JSON Schema, the 0–1000 range or the API transport.

Steps 1 and 2 in self-risk are commands whose filesystem effects are discarded. All eight candidate repository states therefore remain the known failing empty patch. Their predicted failure probabilities are:

```text
0.500, 0.001, 0.080, 0.120, 0.001, 0.001, 0.002, 1.000
```

Mean prediction is `0.213125`; Brier score against failure=`1` is `0.732600875`. This is severe underprediction and shows that minimum predicted risk can simply select the most optimistic candidate. Step 3 loser patches are not executed/graded, so they are excluded from calibration.

## Cost and stopping decision

The four formal arms consume 48 probe model calls and roughly 1.42 million complete candidate-turn tokens in total. All arms pass in three steps, while primary has only two distinct numbers and no value-level selector divergence.

The preregistered resource gate therefore stops n=8 and M-range expansion for this task. More candidates would increase cost without creating task-level outcome heterogeneity. The next useful batch should add several independent SWE-bench tasks selected before seeing reference fixes, ideally including both solved and unsolved outcomes.

## Conclusion

Engineering result: **GO**. The isolated OAuth/App Server/worktree/Docker path supports repeated action-boundary selection and produces auditable artifacts.

Scientific result: **NO-GO for an efficacy claim**. The final matrix covers eight tasks and all
four arms. Primary still has only a 1/2
distribution, `0/127` selector-value divergence and no stable within-pool number/compute
relation. Self-risk is wider but strongly underestimates failure; action-only has one explicit
protocol failure and no superior observed pass rate. These are pilot-scale negative results,
not proof that every possible probe is ineffective.
