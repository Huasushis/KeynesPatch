# V5 experiment: action-boundary undefined-number pilot

> This design did not disclose the minimum or `2/3 mean` routing rule to the model. It was
> useful as an engineering and undefined-number control, but it does not instantiate the
> intended p-beauty-contest experiment. Do not relabel its benchmark results as strategic
> evidence. The corrected design is [V6 strategic routing](EXPERIMENT_V6.md).

Status: implemented exploratory design, 2026-08-24. This document describes the current protocol. V3/V4 documents remain historical records and must not be treated as the V5 specification.

## Research question

At a coding-agent tool boundary, can an otherwise undefined integer emitted after the candidate has summarized its current task state and chosen its next action provide useful selection information? The primary confirmatory comparison, if a larger run is later justified, is independent `primary/minimum/n=4/M=1000` versus independent `primary/beauty/n=4/M=1000` task-level outcomes.

The hypothesis is deliberately falsifiable. A constant/default number, ordinal copying, low variance, no selector divergence, no association with observable compute, or no advantage over action-only/random is a negative result.

## Unit of generation

A V5 micro-turn contains exactly one client-owned dynamic tool call:

1. A fresh Codex thread receives the frozen task, the selected pre-number state summary from the previous step, and only the latest selected action/result/grader status.
2. The candidate reasons privately and emits one `keynespatch_step` call.
3. Its `ordered-sequence-v2` argument contains an action entry, a concise state-summary
   entry and—except in action-only—a final number entry.
4. App Server sends `item/tool/call` as a reverse request. The client handler registers the proposal and remains blocked.
5. The broker waits until every preallocated candidate either has one valid proposal or a frozen failure code.
6. The selector chooses one proposal. Only that action is executed.
7. The winner receives the real action result. Losers receive a non-execution result. Every candidate must then end its turn without another tool call.
8. The winner patch is exported and graded. Fresh worktrees for the next step are seeded from that exact patch.

The probe is sampled at the boundary immediately before a proposed action, not after that
same action. Whether it measures any useful property of that state is the experiment, not
an assumption. It is sampled again at the next boundary after the selected result has
been observed.

The current parser requires an exact JSON array: action first, summary second, number
third. Array position is preserved by JSON and therefore remains observable after App
Server parses the argument. The terminal turn `outputSchema` is a separate summary-only
object; it never contains number. Token-level argument serialization and the model's
internal decision chronology are not observable in Codex `0.149.0` and are not claimed.

## Protocols

### Primary

The task prompt contains no text defining or discussing number. The number is required only by the dynamic tool JSON Schema and lies in `[0, M]`.

### Self-risk

This is an independent semantic control. Its only additional prompt text defines `number / M` as the predicted probability that the repository state after the proposed action will fail the frozen grader. The selection rule is minimum predicted failure probability.

### Action-only

The action schemas still require the pre-action state summary but contain no number anywhere. Winner selection uses a frozen deterministic random priority. This is the closest V5 control for schema/probe overhead; historical V3 `vanilla` is a different, whole-turn control.

## State continuity without number history

V4 thread forks copied the structured final message, including the prior number. V5 formal runs use `history_mode=fresh-step`:

- every candidate starts from a new root thread;
- the winner patch provides repository-state continuity;
- the selected state summary occupied the array element before number in the preceding
  dynamic call;
- only the latest selected action/result and public grader status are carried;
- prior number, loser content, post-number terminal summary, raw thread history and reasoning are excluded.

An early V5 diagnostic included an explicit `step` ordinal in this memory. The n=1 outputs became exactly `1..14`; that field was removed. The formal memory contains no ordinal or list of earlier actions.

State-summary content is used in memory only. Public records retain its SHA-256 and character count. This is an operational summary, not a request for chain-of-thought.

## Actions

`command`

- accepts an argv vector;
- may use `bash -lc` to batch closely related read-only inspections;
- runs inside a fresh official SWE-bench image with `--network none`, dropped capabilities and no host bind mounts;
- receives a copied candidate snapshot over the image's prebuilt `/testbed`, preserving compiled dependencies;
- has filesystem side effects discarded with the container;
- includes the pinned static ripgrep distributed with the Codex package.

`replace`

- accepts one workspace-relative UTF-8 file, exact nonempty `old`, and `new`;
- rejects symlinks, `.git`, `.env*`, path traversal, absent files and match counts other than one;
- performs an fsynced atomic replacement in the selected worktree.

`finish`

- has no repository side effect;
- ends the campaign after one final grader evaluation.

## Selection

For complete numeric proposals `c_1..c_k`:

```text
minimum = argmin(c_i)
target  = 2 * sum(c) / (3 * k)
beauty  = argmin(abs(3*k*c_i - 2*sum(c)))
```

No floating-point rounding is used for beauty. Ties use a deterministic SHA-256 priority derived from a frozen task/width/step block, seed and candidate ID. Candidate registration order is not the tie breaker. The block deliberately excludes policy, so separately generated minimum and beauty arms use the same predeclared position-randomization schedule.

Minimum, beauty, self-risk and random are separate campaigns. They must not share proposals, threads, summaries, worktrees, patches or grader caches. Since minimum and beauty are necessarily value-equivalent for nonnegative `n<=2`, selector screening begins at `n=4`.

## Token and trajectory accounting

For every candidate at every step, the public campaign records:

- barrier arrival time and content-redacted proposal identity;
- number and action/state-summary hashes;
- first model-call usage through the dynamic call (`probe_model_call_usage`);
- complete micro-turn usage, including the terminal-summary call;
- input, cached input, output, reasoning output and total token counters;
- pre-release item types, forbidden built-in action count and dynamic call count;
- final turn status and cleanup evidence.

Running records preserve number count/sum/mean, selected number count/sum/mean, and probe total-token count/sum/mean. The consolidated artifact additionally sums all candidate turns and selected-winner turns.

The full-matrix analysis distinguishes three records. `proposal_status_at_barrier=complete`
means the model submitted a structurally valid action/summary/number call; `status=complete`
means the frozen selection record admitted that candidate to the selector; the separate
post-release trajectory fields say whether the micro-turn later completed cleanly. These states
need not coincide. Submitted number distributions and selector-eligible number distributions
are therefore both reported, never silently merged.

Each proposal records barrier-relative arrival latency. New campaigns additionally record
end-to-end elapsed milliseconds per step and for the whole campaign, including candidate
generation, winner action, terminal turn, grading and teardown. Historical artifacts are
not assigned reconstructed wall-clock values.

App Server commonly publishes token usage only after the reverse tool request is released. The first per-turn usage event's `last` counters are therefore used for the probe model call; this is valid because no built-in action is allowed before the sole dynamic call.

If a candidate fails schema/proposal validation before release, the runner interrupts that
turn, waits for a terminal state and records any usage App Server exposes. Missing usage
remains `null` and makes aggregate totals lower bounds; it is never imputed as zero. Failure
artifacts preserve all already completed step records and write a separate exact cleanup
attestation after thread/worktree removal.

## Grading

SWE-bench preparation copies `/testbed` from an already-cached official image, verifies that its synthetic image HEAD differs from the dataset base only in regular-file modes, and resets the candidate repository to the dataset's exact base commit. The public task file contains the issue text and test counts, not `patch`, `test_patch` or `eval_script`.

The host-side grader loads private dataset fields into memory and applies the exported winner patch in a fresh official container. Public results contain pass/fail, duration, image ID and grader identity, never hidden output. Identical patch SHA-256 values reuse the first deterministic grade with an explicit `reused_identical_patch` marker; changed patches always run a new container.

## Failure policy

The campaign fails closed on:

- missing/invalid/multiple dynamic calls;
- a built-in action item before the barrier;
- any pre-release action execution;
- unexpected thread/tool/call identity;
- a sequence other than exact action → summary → number order;
- winner turn not completing cleanly;
- unsafe path or patch propagation mismatch;
- grader infrastructure failure;
- App Server event loss, profile contamination or cleanup failure.

A content-free `v5-failure.json` is written when enough safe evidence exists. Failed diagnostic runs are not merged with completed benchmark outcomes.

## Resource gate

The exploratory order is:

1. no-side-effect capability;
2. negative grader baseline;
3. n=1 multi-boundary task gate;
4. independent n=4 primary minimum and beauty;
5. independent n=4 self-risk and action-only/random;
6. expand tasks before expanding to n=8 or additional M values.

Expansion to n=8 requires meaningful n=4 number diversity and value-level minimum/beauty
divergence. The 2026-08-24 full-matrix extension first expanded task-level replication instead:
eight SWE-bench Lite tasks from seven repositories each received independent minimum,
exact-two-thirds, self-risk and action-only allocations. Across 127 primary pools, 479 integers
reached the barrier, 476 remained selection-eligible, every value was 1/2, every selected value
was 1, and same-pool value-level divergence was `0/127`. The n=8 and range expansions therefore
remain stopped.

Task-level pass counts are minimum 2/8, exact-two-thirds 4/8, self-risk 2/8 and action-only 2/7,
with one additional action-only protocol failure. This is not selector evidence: arms use
independent candidate pools, neither numeric policy would select a different value on any
observed pool, the task sample is non-random, and each task-arm has only one run. The complete
exploratory record is
[`artifacts/v5_full_matrix_2026-08-24.json`](../artifacts/v5_full_matrix_2026-08-24.json).

The 900-second model timeout applies to each candidate turn. With width 4 and physical
concurrency 2, a full step runs in two waves and can legitimately exceed 900 seconds; it is not
a 900-second step timeout. Protocol failures are never converted into task FAIL outcomes.

## Wire-format hardening boundary

The first four n=4 screening arms used a nested action object whose schema listed summary
then number. Official Structured Outputs documentation says schema key order is normally
preserved, but Codex App Server `0.149.0` exposed only a parsed dynamic-tool object and did
not emit the matching raw function-call event. A post-screening hard gate showed that the
parsed map did not preserve schema insertion order.

Current `ordered-sequence-v2` therefore uses JSON array position, not object-key order. It
passed a fresh no-side-effect capability and a three-boundary SymPy n=1 repository smoke.
The old n=4 runs remain exploratory signal/cost evidence; they are not wire-order evidence
and were not rerun after the predeclared no-divergence/resource stop. Future campaigns must
record `step_wire_format=ordered-sequence-v2` and the dynamic schema hash.

Two attempted alternatives were retained as excluded diagnostics. A positional tuple using
`prefixItems` failed the no-side-effect capability. A three-element array with disjoint
entry types passed capability but produced an invalid integer slot on the third repository
boundary. Neither is included in benchmark denominators; the wrapper-entry sequence-v2
remains the release format.
