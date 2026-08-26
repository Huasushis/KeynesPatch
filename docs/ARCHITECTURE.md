# Architecture

This document specifies the hardened action-boundary runner. V2–V4 implementations remain
for historical reproduction. The runner now supports both historical V5 `primary`
(undefined number) and corrected V6 `strategic` routing. They share transport and isolation
code but have distinct design identities and must never be merged as one prompt treatment.

For `strategic`, campaign construction passes candidate width, but never external policy, into
the prompt builder. Every candidate in both arms is told the same p-beauty routing rule before
it submits the ordered `action -> summary -> number` call. The broker alone receives the
external beauty or minimum policy. Public run records set
`selection_rule_disclosed_to_model=true` and
`number_prompt_role=p-beauty-game`, plus model-facing and external-policy disclosure fields.
Historical `primary` records use
`number_prompt_role=undefined-legacy-control`.

The frozen V6 eight-task run selects `alternating-mirrored`: odd boundaries disclose the
lower `2/3 mean` target and even boundaries disclose the mirrored upper target. Both arms see
the same rule for a given boundary. This schedule is candidate-generation metadata, not an
external selector policy. Public analysis retains raw integers and also canonicalizes upper
rounds as `M-number` for orientation-neutral diagnostics.

## System view

```text
frozen task document + exact Git base + pinned grader
                         |
               controlled-clean preflight
                         |
        one isolated OAuth profile + one App Server
                         |
             create n detached worktrees
                         |
      start n fresh threads (physical concurrency <= 2)
                         |
           each emits keynespatch_step once
                         |
       concurrent reverse-RPC handlers pause calls
                         |
              StepBroker barrier + selector
                         |
            execute only the winner action
                         |
            release all calls; finish turns
                         |
          export winner patch + frozen grader
                         |
       fresh worktrees seeded from winner patch
      carry pre-number summary + latest observation
                         |
              repeat until PASS / finish / cap
                         |
        delete threads/worktrees; write public run
```

The experiment is an external orchestrator around Codex. It is not an API relay and does
not expose ChatGPT OAuth as an OpenAI-compatible service.

## 1. Frozen inputs

A campaign binds:

- benchmark and task ID;
- public task prompt hash and exact base commit;
- candidate width, protocol, policy, `M`, tie seed and step/time budgets;
- model, reasoning effort, Codex version/binary hash and companion hash;
- grader/runtime identity and candidate order.

SWE-bench preparation loads one frozen dataset instance on the host, verifies its cached
official image, copies `/testbed`, and resets the candidate repository to the dataset base
commit. The image's synthetic head is accepted only when normalized tree content matches
the base and differences are limited to regular-file executable modes.

The public task file contains the issue and test counts, not `patch`, `test_patch`, the
generated eval script or grader output. The base Git object database is inspected to make
sure the candidate is really at the frozen base rather than merely hiding answer files in
the working tree.

## 2. OAuth and runtime isolation

Formal V5 uses a repository-external, persistent experiment `CODEX_HOME` created through
the official device login wrapper. It never reuses daily `~/.codex` or the current Codex
session. A whole-run exclusive `flock` ensures only one KeynesPatch App Server can refresh
that profile at a time.

Each App Server process receives temporary `HOME`/XDG roots and a strict environment
allowlist. Lowercase `http_proxy` and `https_proxy` are allowed only for OpenAI transport;
they are removed from model command environments. Credentials are managed by Codex. The
harness checks ownership/mode/provenance metadata but does not read, copy, hash or print
credential bytes.

The binary must be an absolute canonical path outside the repository, work outputs,
experiment profile and daily Codex home. V5 currently pins:

```text
Codex 0.149.0        bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827
code-mode host       ba0f620a1d242a7555750e96c30c4c03b8b89ec0d4cff987e21bcd79fa18a363
bundled static rg    e62198eb19b136b88c330af83647b5a962cb99b6b1f066758568f12de1974849
```

## 3. Controlled-clean preflight

Before model generation, the runner audits App Server and rejects unexpected:

- user/repository/custom skills or instruction sources;
- hooks, plugins, apps, MCP servers, memory, web or multi-agent extensions;
- provider/model/effort mismatch;
- unsafe permission or binary/runtime identities.

Codex's six packaged system skills are pinned version inventory, shared by every arm and
not selected by the harness. A controller installs exactly one frozen-base project-trust
entry only for candidate gathering. Every started thread is re-audited against its actual
workspace before `turn/start`; after all workers settle, the exact config is removed and
verified before public patch/export boundaries.

Any extension or observable-event-stream mismatch fails closed. The runner does not
silently downgrade to a less isolated configuration.

## 4. Worktree and thread isolation

Every candidate gets a detached sibling worktree rooted at the same base commit. Roots
must be distinct, non-nested and outside the main checkout. The candidate permission
profile grants its own root write access, necessary common Git metadata read access and
denies `.env*`, credentials, sibling roots, grader-private data and network.

Formal `fresh-step` starts a new root thread for every candidate at every boundary. Thus a
candidate cannot see a prior structured response or old number through thread history.
The optional `lineage` mode exists only for diagnostics and is explicitly labeled as
number-history-visible.

Physical concurrency limits simultaneous model generation without changing logical pool
membership. Candidates in later waves are preallocated and the broker waits for all
members; completion order cannot change the selector input or tie priority.

## 5. Concurrent App Server reverse requests

`runner.appserver.AppServerClient` has a dedicated reader loop. On an incoming
`item/tool/call` request it starts an independent handler task and immediately continues
reading JSON-RPC traffic. This is necessary because every dynamic call waits at the same
barrier; handling one inline would deadlock the remaining candidates.

Handler outcomes are serialized back by request ID. Cancellation and handler exceptions
produce bounded failure responses rather than orphaning requests. Shutdown cancels and
joins outstanding handlers before reaping App Server.

## 6. Proposal and barrier

`runner.v5_protocol` registers exactly one client-owned tool, `keynespatch_step`. Current
`ordered-sequence-v2` contains:

```text
[
  {action: command | replace | finish},
  {summary: continuation state},
  {number: integer}
]
```

Action-only omits the third entry. JSON array position, unlike object-key insertion order,
survives App Server parsing. The parser binds tool/thread/turn/call identity, validates
exact length/entry positions/fields, and keeps raw action/state content only in memory. Its
public projection contains action kind/hash/size, summary hash/length, safe command
basename and number.

`StepBroker` accepts at most one proposal per preallocated candidate. It reaches readiness
only after every candidate has a valid proposal or a frozen failure. Before release,
trajectory audit rejects any built-in command, file, web, MCP or collaboration tool item;
the only allowed pending operation is that candidate's dynamic call.

## 7. Selection

For numeric proposals `c_1..c_k`:

```text
minimum = argmin(c_i)
target  = 2 * sum(c) / (3 * k)
beauty  = argmin(abs(3*k*c_i - 2*sum(c)))
```

The integer expression preserves exact rational distance. Self-risk minimizes its
semantically defined value. Action-only uses deterministic random priority. All ties use
SHA-256 priority derived from a frozen task/width/step block, seed and stable candidate ID.
The block excludes policy, so independent arms share a predeclared position-randomization
schedule without sharing candidate generations.

Minimum and beauty are independent campaigns: they do not reuse one pool for both
outcomes. Counterfactual same-pool disagreement may be reported only as a diagnostic, not
as the formal treatment comparison.

## 8. Winner-only action execution

`command` executes against a fresh snapshot in the pinned official SWE-bench image:

- `--network none`;
- dropped Linux capabilities and `no-new-privileges`;
- no host bind mount;
- candidate files copied over the image's prebuilt `/testbed`;
- command-side filesystem changes discarded at container exit;
- stdout/stderr clipped before returning to the model.

The pinned static `rg` is copied into the container because some official images omit it.

`replace` is the only persistent source mutation. It accepts one workspace-relative UTF-8
path and one exact, nonempty occurrence, rejects symlinks/path traversal/`.git`/`.env*`,
and uses an fsynced atomic replacement. `finish` has no side effect.

The winner gets the actual action result. Losers get a fixed non-execution result. The
tool response tells every candidate that no second call is allowed; a second call is a
protocol failure rather than an unselected side effect.

## 9. Continuation state

After the winner turn completes, the runner exports its full Git diff and grades it. The
next step creates new worktrees from the frozen base and applies that exact patch, which
separates repository continuity from thread history.

Fresh-step prompt memory contains only:

- the winner's pre-number state summary;
- a single latest selected action/result/public grade observation.

It contains no old number, step ordinal, pool statistic, loser data, terminal summary,
thread transcript or reasoning. The summary content is never persisted publicly; only its
hash/character count appears in the proposal record.

## 10. Grading and cache

Every selected patch state is graded before the next step. For SWE-bench, the host-only
runtime constructs the official test specification and calls `swebench==5.0.2` evaluation
inside the pinned image. Logs/eval script/test output remain in a mode-0700 sibling private
directory excluded by Git.

The deterministic grade cache key is the exact winner patch SHA-256. An identical patch
can reuse a prior result and records `reused_identical_patch`; any changed patch always
starts a fresh grader. Public status is only pass/fail/timeout/infra plus duration and
runtime identity.

## 11. Telemetry and artifacts

Each step in `v5-campaign.json` records:

- every proposal's number and content-safe action/summary metadata;
- sum, mean, population variance, range, unique count, exact target/distances, ties and
  winner;
- token usage at the first probe model call and over the complete micro-turn;
- barrier-relative proposal latency plus per-step and whole-campaign wall-clock for new runs;
- pre-release item audit and raw-order observability;
- winner action execution hash/status, exported patch identity and grader result;
- cumulative number, selected-number and probe-token means;
- seed propagation, thread-surface evidence and cleanup counts.

Patch bytes are stored per step under `patches/`; seed verification records bind every
fresh worktree to the preceding winner patch. The final public file is written exclusively
and never overwrites a nonempty output directory.

Raw reasoning, summaries, prompt text, command arguments/output, OAuth, proxy values,
thread/turn identifiers and private paths are outside the public schema. This is a data
minimization boundary, not a claim that arbitrary source patches are automatically free of
secrets; publication still requires a diff and sensitive-data review.

## 12. Failure and cleanup

Missing/invalid proposal values are never imputed. A pre-release failed proposal turn is
explicitly interrupted and awaited so any terminal token usage can be collected; unavailable
usage stays `null` and aggregated totals become lower bounds. No eligible candidate, barrier
timeout, pre-release action, selected-turn failure, patch-export mismatch, grader
infrastructure failure or cleanup mismatch stops the campaign with a frozen code. A failure
artifact preserves already completed step records and running number/token statistics; it
never promotes a different action after seeing the selected outcome.

On every exit path the broker is cancelled, materialized threads and matching shell
snapshots are deleted, detached worktrees are removed and the managed trust file is
verified absent. Private grader diagnostics may remain only in their explicit Git-ignored
sibling directory.

Failure cleanup is attested in a separate `v5-failure-cleanup.json` written after teardown,
so an early failure record cannot claim cleanup that had not yet happened.

## Historical boundaries

- V2: Chat Completions gateway, per-action injection, shared downstream trajectory;
- V3: independent complete coding turns, one terminal number per task;
- V4: repeated terminal checkpoints with lineage/patch-only controls;
- V5: repeated paused pre-action dynamic calls with fresh-step continuation.

See [V5 experiment design](EXPERIMENT_V5.md), [prompt audit](PROMPT_AUDIT.md),
[schema lifecycle](OUTPUT_SCHEMA.md) and [V5 results](BENCHMARK_V5_RESULTS.md).
