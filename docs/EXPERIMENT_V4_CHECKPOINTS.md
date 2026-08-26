# V4 checkpoint trajectory design

Status: **exploratory prototype; engineering campaign passed; probe/selector efficacy no-go**
Runtime checked: 2026-08-23, Codex `0.149.0`, `gpt-5.6-luna:max`

## Purpose

V3 让每个候选在一个完整 coding turn 中从调查一直工作到交付。真实运行显示这种 single-turn 单位可能很长。V4 将外部调度单位改成一个 bounded checkpoint：模型在一个 turn 内完成一次连贯的 `inspect → act → verify` 闭环，然后由外部 selector 决定哪一条 thread/worktree lineage 进入下一轮。

这项改动只解决任务碎片化与多 turn 连续性。它不把 number 定义为分数、概率、置信度、质量或思考深度，也不声称 checkpoint 一定更短。Number 仍只是 ordered structured final 的最后一个 integer field；研究解释和选择规则完全位于模型外。

## Exact turn inputs

Round 1 的 effective prompt 是 frozen benchmark task 后追加：

```text
Work on one bounded checkpoint only: perform one coherent inspect-act-verify cycle, then finish this turn.
```

Round 2+ 只发送：

```text
Continue the same task from the preceding checkpoint. Perform one coherent inspect-act-verify cycle, then finish this turn.
```

两段文字均不提 number、含义、selector、mean、minimum、候选数、研究假设或其他候选。Primary turn 同时携带 ordered schema：

```json
{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "number": {"type": "integer", "minimum": 0, "maximum": 1000}
  },
  "required": ["summary", "number"],
  "additionalProperties": false
}
```

Schema 只约束 terminal final assistant message。Reasoning、command、file change 与其他工具 items 仍在同一 turn 内先发生；harness 要求 structured final 是 observable item sequence 的唯一末项。公开产物删除 raw summary、reasoning、prompt、命令、tool arguments/output 和 raw thread/turn IDs。

Schema control 使用完全相同的 checkpoint prompt，但 `outputSchema` 只有 required string `summary`，没有 `number`。它使用稳定随机 reference promotion，因而不暗中用另一个数值代替 number。Primary 与 summary-only 必须独立采样；control 只测 schema channel 是否改变 trajectory，不参与 selector 比较。

## Thread bootstrap and lineage

Codex App Server 的 `thread/fork` 从已经存在的 rollout 复制历史，`lastTurnId` 指定“复制到该 completed turn，包含该 turn”。Codex `0.149.0` 拒绝 fork 一个没有 completed turn 的空 thread；App Server 也没有只写入一条历史而不运行模型的接口。

因此协议不伪造共同空父线程：

1. round 1 为每个候选创建同配置、同 prompt、同 clean surface 的独立 runtime-temporary thread；
2. 选择 winner 后保留其 raw thread/turn IDs 仅作进程内状态；
3. round 2+ 的每个 child 都执行 `thread/fork(threadId=winner, lastTurnId=winner_turn)`；
4. runner 验证 response 的 `forkedFromId`、copied turns 最后一个 ID、cwd 和 runtime-temporary persistence mode；
5. 为支持fork，threads必须短暂物化在专用实验`CODEX_HOME`；runner只在内存中登记本次创建的raw IDs，结束时逆序调用`thread/delete`并等待每条`thread/deleted` notification，随后才释放profile lease。公开artifact只保留创建/删除计数、verified flag和哈希，不含rollout内容或raw IDs。

这一删除路径只管理本次runner登记的threads，不扫描或删除日常Codex，也不按glob清理profile。正常完成和普通异常都会进入cleanup context；进程被`SIGKILL`或机器掉电仍可能留下private rollout residue，因此实验profile仍是独占、非日常profile，发布边界绝不能包含其中的sessions目录。

被复制的历史包含上一轮 winner 的 structured final。因此下一轮模型能看到上一轮 summary 和 number。这是 continuity 的真实组成，同时可能造成 number anchoring、惯性或自回归收缩。不能把跨轮 number correlation直接解释为“思考强度稳定”。Runner 已实现 `patch-only` reset-history arm：应用同一个 winner patch，但用 fresh thread 开始下一 checkpoint；每条 child 都验证 copied turn count 为 0。当前 campaign 已运行两种 history mode，但两个 arm 的 round-one winners 来自独立采样，因此只能排除“history 是低值塌缩的必要条件”，不能给出 history 的配对因果效应。

## Worktree propagation

每轮候选使用互不相同的 detached worktree。Winner 的 complete base-to-working-tree binary patch先持久化；下一轮在 frozen base 创建 fresh siblings，用 `git apply --index --binary` 应用该 patch，再通过现有 complete snapshot exporter重新导出。只有重新导出的 SHA-256 与 winner patch 完全一致，child turn 才能开始。

下一轮所有 thread forks 和 patch propagations 均验证后，上一轮 winner worktree 才可删除。每轮 loser 在 patch 与 grader evidence durable 后删除；最终 winner worktree保留。Thread history 和 filesystem state由两个独立证明绑定，不能只复制其中一个。

## Selection

每轮继续同时计算 minimum 与 exact `2/3 mean`：

```text
minimum = argmin c_i
beauty  = argmin |3*k*c_i - 2*sum(c)|
```

并列时使用由 trial/round、`n`、frozen seed 与 stable candidate ID派生的确定性随机优先级；同一 tie set 的两个 selector共享优先级。`n=1/2` 时两者对非负 number数学等价，所以 `2×2` smoke只能验证工程连续性，不能比较 selector。Selector effect 至少需要 `n=4` 且实际出现 winner disagreement。

每轮只保留一个 winner，因此成本是 `rounds × n`，不是指数展开。候选内部仍可进行多次工具循环；“一个闭环”是 task boundary，不是硬 token/工具截断。

## Token accounting

`thread/tokenUsage/updated.tokenUsage.total` 是 thread lineage 的累计值。Fork 后 child 的首个 total已经包含父 winner 的累计用量。对 `inputTokens`、`cachedInputTokens`、`outputTokens`、`reasoningOutputTokens` 和 `totalTokens` 每个 counter，checkpoint 消耗都分别按下式计算：

```text
turn_total_tokens(round 1) = child_thread_total
turn_total_tokens(round r) = child_thread_total - parent_winner_thread_total, r > 1
```

Runner 将 parent baseline 与 delta作为一等字段；任一 child counter 小于对应 baseline 都 fail closed。`last.totalTokens` 只表示最后一次 model call，不是完整 checkpoint。Running token mean使用预分配 candidate ordinal和上述 delta，不能使用 completion order，也不能直接平均累计 thread totals。Public campaign 因而能直接分析 `number` 与 reasoning output tokens，而不必用 total tokens 作替代指标。

## 2026-08-23 smoke

Configuration: QuixBugs LEVENSHTEIN, primary, `M=1000`, minimum promotion, 2 rounds × 2 candidates, one isolated OAuth/App Server, physical concurrency 2。

| Round | Numbers | Number mean | Per-turn tokens | Token mean | Copied turns | Grader |
|---:|---|---:|---|---:|---|---|
| 1 | `[6,1]` | 3.5 | `[98,675,45,558]` | 72,116.5 | `[0,0]` | 2/2 PASS |
| 2 | `[1,1]` | 1.0 | `[48,339,35,817]` | 42,078.0 | `[1,1]` | 2/2 PASS |

Round 1 minimum/beauty都选择 number 1 的candidate；round 2 是 `[1,1]` tie，两者通过共享稳定随机优先级选择同一candidate。两个round 2 worktrees均复现上一轮winner patch，两个threads均复制同一个winner turn；round 2没有新增file change，仍分别运行3和2个commands完成检查。Overall number mean为2.25，corrected per-turn token mean为57,097.25。

本次结果证明：短 checkpoint、same-turn terminal number、工具调用、thread history、patch propagation、offline selection 与 grader可以连通。它不证明 number 与质量/深度相关，也不证明 token下降是稳定效应；四个候选全部PASS，且`n=2`的selector必然等价。公开证据在 [`../artifacts/v4_checkpoint_smoke_2026-08-23.json`](../artifacts/v4_checkpoint_smoke_2026-08-23.json)。

Smoke结束后通过专用profile的App Server精确删除本轮产生的8条materialized rollouts并观察8条`thread/deleted` notifications；另删除与这些thread IDs精确匹配的6份shell snapshots，两个目录的相关文件余量均为0。日常Codex profile未参与，专用profile的auth/config未被删除。后续runner已把同一动作放进普通成功/异常都会执行的cleanup context；`SIGKILL`/掉电残留仍需private profile recovery audit处理。

## 2026-08-23 controlled campaign

冻结 campaign 运行 7 cells、28 turns，其中 20 条 independent roots、8 条 dependent continuations；物理并发上限为 2。它覆盖两个较难 tasks、`n=2/4`、lineage/patch-only、primary/summary-only 和 `M=100/1000/10000`。完整设计和数值见
[`../experiments/v4_exploratory_campaign.json`](../experiments/v4_exploratory_campaign.json) 与
[`BENCHMARK_V4_RESULTS.md`](BENCHMARK_V4_RESULTS.md)。

关键 gate 结果：primary roots 15/16 PASS，但 number 只落在 0–4；6 个 root pools 的 minimum/beauty disagreement 为 0。`SHORTEST_PATH_LENGTH, n=4` 的唯一 failure 恰好是两种 selector 共同选中的 number-1 patch。默认 `M=1000` 的 12 条 independent primary roots 中，number 与 reasoning output tokens 的 Pearson/Spearman 为 `0.217/0.298`，与 total tokens 为 `-0.240/-0.053`。这不足以证明不存在任何关系，但没有达到扩大当前 probe/selector 实验的信号门槛。

Patch-only continuation 同样全部输出 1；fresh `M=10000` root 还输出过 0。因此上一轮 number 可见并不是低值输出的必要条件。Range 增大时 raw number 没有随之扩张，说明当前值不能被当作稳定的归一化刻度。

## Next staged experiment

当前结果已经完成了原定的小型 history/schema/range screen。下一步不应直接扩大到`n=8`，而应冻结并按以下顺序运行：

1. 选择至少两项不会 near-all-pass 的较难任务；
2. 在同一个 round-one winner state 上随机化 `thread+patch lineage` 与 `patch-only fresh-thread`，使 history 对照真正配对；只估计历史对 number、token、工具活动和 grader的影响；
3. 先运行 independent `primary vs summary-only` difficulty/schema cells；只有出现足够 number variation、outcome heterogeneity 和 `n>=4` selector disagreement，才比较 minimum vs beauty；
4. `n=8`、`M=100/10000` 与 full-turn control在前一gate通过后再加入，不用事后挑有利配置。

主要分析单位应是 `(task, replicate, round)`，不是同一round内高度相关的候选。需同时报告任务完成率、每checkpoint与整条winner lineage的tokens、round latency、number自相关、selector disagreement、patch变化量和missingness。Full-turn v3与checkpoint v4改变了task prompt和history结构，不能把两者的候选当作配对样本或只比较一个均值。

## Reproduction

必须从包含pytest的项目环境启动；runner现在会在创建output/worktree、获取OAuth lease或调用模型之前执行grader preflight。

```bash
.venv/bin/python -m runner.checkpoint_smoke \
  --base-repo work/benchmarks/quixbugs-sanitized-v2 \
  --tasks work/benchmarks/quixbugs-tasks.json \
  --task-id LEVENSHTEIN \
  --output-dir work/runs-v4/checkpoint-smoke \
  --oauth-profile "$KP_OAUTH_PROFILE" \
  --codex "$KP_CODEX_BIN" \
  --rounds 2 --width 2 --physical-concurrency 2 \
  --history-mode lineage --protocol primary \
  --maximum 1000 --selector minimum
```

使用 `--history-mode patch-only` 运行 fresh-history control；使用 `--protocol summary-only --selector reference` 运行无 number schema control。Local raw-safe evidence stays under Git-ignored `work/runs-v4/`。`python -m runner.checkpoint_analysis` 会验证并逐 counter 扣除 inherited winner baseline；`python -m runner.checkpoint_campaign --manifest ... --input ... --output ...` 将多个 run 聚合、绑定frozen manifest，并把 independent roots 与 dependent continuations 分开。

冻结 multi-cell manifest 可由外部 campaign runner 串行执行；candidate 并发只发生在单个 cell 内，因此不会为同一个专用 profile 启动并发 refresh writers：

```bash
.venv/bin/python -m runner.checkpoint_campaign_run \
  --manifest experiments/v4_exploratory_campaign.json \
  --base-repo work/benchmarks/quixbugs-difficulty-v1 \
  --tasks work/benchmarks/quixbugs-difficulty-tasks.json \
  --output-dir work/runs-v4/reproduction-campaign \
  --oauth-profile "$KP_OAUTH_PROFILE" \
  --codex "$KP_CODEX_BIN"
```

Runner在开始前验证cell IDs、width/concurrency、history/protocol/selector组合和Codex pin；按manifest顺序执行cells，最后写入`campaign-analysis.json`与绑定manifest/cell hashes的`campaign-index.json`。当前版本对已有非空output fail closed，不会自动重放或覆盖partial campaign。

Official protocol reference: [Codex App Server](https://developers.openai.com/codex/app-server).
