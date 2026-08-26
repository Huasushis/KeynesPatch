# V4 exploratory benchmark record

Date: 2026-08-23
Decision: **engineering GO; current number probe and selector efficacy NO-GO**

本记录报告隔离 Codex OAuth、`gpt-5.6-luna:max`、Codex `0.149.0` 下的资源受控探索性 benchmark。它用于决定是否值得扩大实验，不是 confirmatory effect estimate。冻结 campaign 见
[`../experiments/v4_exploratory_campaign.json`](../experiments/v4_exploratory_campaign.json)，逐候选公开数据见
[`../artifacts/v4_checkpoint_benchmark_2026-08-23.json`](../artifacts/v4_checkpoint_benchmark_2026-08-23.json)，其 SHA-256 为 `f1607ecdbbb073caf6ae1e5980e9dff5ffc395837011c3a6551eabdff1624c7f`。产物绑定campaign manifest hash和7个source hashes，不含 prompt、summary、reasoning 文本、命令、tool output、私有路径或认证信息。

## Scope and accounting

Campaign 共 7 cells、28 turns：20 条相互独立的 round-one root trajectories，以及 8 条依赖上一轮 winner 的 continuation trajectories。物理并发上限为 2。Primary、summary-only、history mode 与 `M` 使用独立模型采样；不同 cell 不是配对重复。

每条 candidate 记录 number、grader、duration、command/file/reasoning item counts、patch bytes，以及 input、cached input、output、reasoning output、total 五类 token counter。Lineage continuation 对每一类 counter 都使用 `child thread counter - parent winner thread counter`；patch-only 与 root baseline 为 0。Running mean 按预分配 ordinal 计算，不按完成顺序。

## Root results

Primary 的 16 条 independent roots 中 15/16 grader PASS，number 范围为 0–4，中位数 1，均值 1.9375。默认 `M=1000` 的 12 条 roots 中 11/12 PASS，number 范围 1–4，中位数 2，均值 2.333。

默认范围下，number 与几个候选“思考强度”观测量的描述性相关为：

| Observable | Pearson | Spearman |
|---|---:|---:|
| reasoning output tokens | 0.217 | 0.298 |
| total tokens | -0.240 | -0.053 |
| duration | -0.009 | 0.130 |
| command count | -0.054 | 0.035 |

`n=12` 很小，且只有一个失败结果；这些数值不能排除较弱或非线性关系。但它们没有显示出足以支持“number 是思考深度探针”的稳定单调信号。尤其是 reasoning-token 相关很弱，总 token、时长和命令次数接近无关。

## Selector and quality

6 个 primary root pools 中 minimum 与 exact `2/3 mean` 的 winner disagreement 为 0。两者均有 5/6 winner PASS，而各 pool 未选择前的平均 pass rate 为 0.9583。这些 pools 的任务、宽度和范围不同，不能把该差值当作效应估计。

最有信息量的 `SHORTEST_PATH_LENGTH, n=4, M=1000` pool 输出 `[4,1,4,4]`，3/4 candidates PASS；number 1 的 patch 是唯一失败项，minimum 和 beauty 都选择了它。这是一个直接反例：在当前 pool 中，较小 number 和 `2/3 mean` 规则都没有选出通过 patch。

`SHORTEST_PATHS, n=4, M=1000` 输出 `[1,3,1,3]`，4/4 PASS。它增加了 number variation，但 outcome 饱和，仍不能区分 selector。

## Range mechanics

在同一 `SHORTEST_PATHS` task 的独立 range cells 中：

| Maximum | Width | Numbers | Raw mean | Mean / maximum | Grader |
|---:|---:|---|---:|---:|---|
| 100 | 2 | `[1,1]` | 1.0 | 0.010000 | 2/2 PASS |
| 1,000 | 4 | `[1,3,1,3]` | 2.0 | 0.002000 | 4/4 PASS |
| 10,000 | 2 | `[0,1]` | 0.5 | 0.000050 | 2/2 PASS |

Number 没有随允许范围扩张，反而一直贴近下界。`M=10000` 的 0 来自 fresh root 的第一个 turn，copied history 为 0，因此“输出 0 必须由看到上一轮 guess 导致”已被排除。范围样本仍很小，但当前 mechanism screen 不支持把不同 `M` 的值当作可比较的归一化刻度。

## History and schema controls

Lineage 与 patch-only 两个 `n=2, 3 rounds` arms 的 continuation numbers 都是 1，且全部通过 grader。Patch-only 每轮都创建 fresh thread，仍然塌缩到 1；因此低 number 不依赖继承上一轮 number。两个 arms 的 round one 是独立采样，下面只能作成本描述，不能作配对因果估计：

| Round | History | Mean total tokens | Mean reasoning tokens | Mean duration ms | Mean commands |
|---:|---|---:|---:|---:|---:|
| 2 | lineage | 107,959 | 646.5 | 33,586.5 | 3.5 |
| 2 | patch-only | 144,901 | 3,506.0 | 113,821.5 | 12.0 |
| 3 | lineage | 93,748 | 325.0 | 23,356.5 | 2.5 |
| 3 | patch-only | 115,814 | 2,453.5 | 105,196.5 | 10.5 |

在相同 task、`n=4, M=1000` 的独立 schema cells 中，primary 与 summary-only 都是 3/4 PASS；primary 平均 total tokens 多 20,465，平均 reasoning tokens 分别为 4,030.75 与 2,809.75。单个 cell 不能证明 schema 的成本或质量效应，但 summary-only control 已证明 runner 可以在不要求 number 的同一 checkpoint 流程中工作。

## Decision and next study

工程链路已经能够开始更严格的研究：独立 worktrees、同 turn terminal schema、thread lineage、patch-only reset、summary-only schema control、范围 cells、全候选 grader、逐 turn token delta 与 campaign aggregation 均通过。

当前探针则停止扩样：继续在同类 QuixBugs task 上增加 `n=8`，预计只会增加成本，不能解决下界塌缩、selector 零分歧和 outcome 饱和。下一次实验应先冻结一个更难、含足够 task-level 独立单位的 benchmark；优先使用小型 SWE-bench Lite 子集或等价 repository-level tasks。先做 difficulty gate，再做 `primary vs summary-only` schema control；self-risk 只作为“模型能否使用该整数通道”的有语义正对照，不替代无语义 primary。只有出现稳定 number variation、`n>=4` selector disagreement和成功/失败异质性后，才扩大到 selector efficacy。

更严格的 history 实验还应让 lineage 与 patch-only 共用同一个冻结 round-one winner state，再随机化 round-two history condition；本次独立 round-one arms 只能说明 fresh history 不是低值塌缩的必要条件。
