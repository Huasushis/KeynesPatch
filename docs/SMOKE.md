# Smoke and screening record

Date: 2026-08-24
Current decision: **V5 engineering GO; selector efficacy NO-GO; freeze any next study before n/M**

本文件只报告可公开、可重算的运行事实。当前 `ordered-sequence-v2` 机器记录见
[`artifacts/v5_sequence_v2_smoke_2026-08-24.json`](../artifacts/v5_sequence_v2_smoke_2026-08-24.json)；
较难 current-wire screen 见
[`artifacts/v5_harder_screen_2026-08-24.json`](../artifacts/v5_harder_screen_2026-08-24.json)；
多任务/control extension 见
[`artifacts/v5_multitask_controls_extension_2026-08-24.json`](../artifacts/v5_multitask_controls_extension_2026-08-24.json)；
最终 8-task × 4-arm 矩阵见
[`artifacts/v5_full_matrix_2026-08-24.json`](../artifacts/v5_full_matrix_2026-08-24.json)；
早期 n=4 screening 记录见
[`artifacts/v5_swebench_screening_2026-08-24.json`](../artifacts/v5_swebench_screening_2026-08-24.json)。
详细结果见 [V5 SWE-bench record](BENCHMARK_V5_RESULTS.md)。公开记录不保存 prompt 正文、
summary、reasoning 文本、命令/tool output、绝对私有路径或 OAuth 内容。

## Current V5 smoke

Runtime 固定为 Codex `0.149.0`、`gpt-5.6-luna:max`、独立 ChatGPT OAuth profile、
完整 code-mode companion、单 App Server 与 physical concurrency 2。

| Gate | Trajectory | Numbers | Result |
|---|---|---|---|
| dynamic capability | one paused `finish` call | `1` | PASS; no side effect |
| SymPy n=1 | command → command → replace | `1,1,1` | official grader PASS |
| pre-hardening primary/minimum n=4 | command → command → replace | pools use only 1/2 | PASS |
| pre-hardening primary/beauty n=4 | command → command → replace | pools use only 1/2 | PASS |
| pre-hardening self-risk/min-risk n=4 | command → command → replace | 1–1000 | PASS; poor calibration |
| pre-hardening action-only/random n=4 | command → command → replace | no number | PASS |
| harder pytest n=1 minimum | 9 commands → replace | nine 1, then 2 | FAIL after 10 steps |
| harder Django n=1 minimum | 5 commands → replace → 4 commands | ten 1 | FAIL after 10 steps |
| harder pytest n=4 minimum | 7 commands → replace → 2 commands | only 1/2 | FAIL after 10 steps |
| harder pytest n=4 beauty | 2 commands → replace → 4 commands → replace | only 1/2 | PASS at step 8 |
| Django n=4 minimum / beauty | 10 boundaries each | only 1/2 | FAIL / FAIL |
| Matplotlib n=4 minimum / beauty | 10 boundaries each | only 1/2 | FAIL / FAIL |
| Seaborn n=4 minimum / beauty | 2 / 4 boundaries | only 1/2 | PASS / PASS |
| harder self-risk, pytest / Django | 10 boundaries each | 25–1000 overall | FAIL / FAIL |
| harder action-only, pytest / Django | 10 boundaries each | no number | FAIL / FAIL |
| full-matrix primary minimum / beauty | 8 tasks each | only 1/2 | 2/8 / 4/8 PASS |
| full-matrix self-risk | 8 tasks | 0–1000 | 2/8 PASS; poor calibration |
| full-matrix action-only | 8 allocations | no number | 2 PASS / 5 FAIL / 1 protocol failure |

Capability 证明 `item/tool/call` reverse request 可在 action 执行前暂停。当前 array wire
的 capability 使用 8,179 probe-call tokens；n=1 repository smoke 使用 35,410 probe-call
tokens、75,140 complete-turn tokens，并在 3 个边界通过同一 SymPy SWE-bench Lite task。

四个更早的 n=4 arms 互相独立，共 48 个 probe model calls、约 142 万完整
candidate-turn tokens，也都在 3 个边界完成该任务。它们是在 object-order hardening 之前
运行的，只作为 barrier、成本与负 signal screen，不作为当前 wire-order 证据。

先前较难 screen 的五个 empty-patch baselines 全部 FAIL。pytest 的 n=4 minimum/beauty 是
独立 pools：两组分别 FAIL/PASS，但 18 个 pools 的 selector value 反事实分歧为 0，实际
selected numbers 全部为 1，因此不能把 outcome 差异归因于 beauty。两个 arms 共 68/72
有效 proposals；可观察 probe/complete-turn tokens 分别为 763,326/2,313,068。四个旧
malformed turns 的 usage 为 unknown，因此完整 token 总数是 lower bound。

最终矩阵的 127 个 primary pools 在 barrier 收到 479 个合法整数，其中 476 个进入
selector；所有值仍只有 1/2，selected values 全为 1，selector-value 分歧为 0/127。
task-level minimum/beauty pass counts 为 2/8 与 4/8，但没有任何 pool 提供不同的 selector
value，且 arms 是独立轨迹，不能形成效果估计。8 个 self-risk arms 的 244 个可判定状态
平均预测失败概率 0.4204、实际失败率 0.9918、Brier 0.4534；24 个 loser patches 保持
unknown。action-only 有 2/7 观察通过，另一个分配是协议失败而非 task FAIL。

因此 resource stop 保持：不运行 n=8 或 `M=100/10000`。Future tie priority 已改为不含
policy 的预先固定 task/width/step block；失败 proposal 也会先 interrupt 到 terminal 再
收集 usage。历史 artifact 保持原样，不做结果后修饰。

Scikit-learn stress 还验证了两个失败模式：显式 continuation step 序号会让 n=1 number
严格输出 `1..14`；每次只允许一个很小的 shell command 会使大型仓库在 20 个边界内仍
停留在机械导航。正式 V5 已删除序号，并允许一个 `bash -lc` action 批量执行紧密相关的
只读检查。

最新 `ordered-sequence-v2` 把 action、summary、number 放进三个有位置语义的 JSON array
entries；parser 严格要求 number 位于最后。Codex `0.149.0` 没有提供对应 raw
function-call event，因此 token-level serialization order 仍标记为 unobservable。此限制
不影响 pre-action barrier，但禁止把 number 写成已证明的内部思考时间读数。

下面保留 2026-08-23 V3/V4 记录作为历史机制对照；它们不能与 V5 合并分母。

## Historical V3/V4 record

逐候选机器可读数据见
[`artifacts/v3_screening_2026-08-23.json`](../artifacts/v3_screening_2026-08-23.json)；
finalized public hash-chain roots保留在Git-ignored `work/runs-v3/`。

## 1. Frozen runtime

- Model: `gpt-5.6-luna`
- Reasoning effort: `max`
- Codex: `codex-cli 0.149.0`
- Main binary SHA-256: `bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827`
- Code-mode host SHA-256: `ba0f620a1d242a7555750e96c30c4c03b8b89ec0d4cff987e21bcd79fa18a363`
- Collaboration mode: built-in `default`, without custom developer instructions
- Runtime: `controlled-clean-v1`, dedicated formal OAuth profile, one exclusive-lock App Server per batch
- Physical candidate concurrency: serial 1; smoke/Stage A at most 2
- Lowercase `http_proxy` and `https_proxy`: transport only; values not recorded and not exposed to model shell

运行前后profile均为formal-eligible、contamination count 0；credential bytes从未由harness读取、复制或哈希。User/repo/custom skills为0。Codex随版本打包的6个system skills作为原版运行时的固定组成保留并exact pin；它们可能被Codex按默认developer context呈现，harness不额外注入或指定使用，所有arms中完全相同。

## 2. Tool-runtime diagnosis

早期隔离副本只包含单个`codex` binary，没有同版本`codex-code-mode-host`。Luna仍能返回文本和最终number，但所有工具调用在host spawn之前失败；App Server公开trajectory因此表现为commands 0、patch 0 B和grader failure。

判别实验依次排除了：

1. Primary schema：当前配置下的vanilla也没有工具，所以不是number schema单独造成；
2. Skills：候选没有user/repo/custom skills，packaged inventory在所有arms相同；
3. Default collaboration mode：显式使用built-in Default仍不能补足缺失的执行host；
4. OAuth/model：同一独立OAuth和Luna在官方`codex exec`中明确尝试调用工具，并直接报告companion缺失；
5. Complete package：补齐官方同版本companion后，同一任务立即产生command/fileChange items、非空patch和通过结果。

Runner现在在OAuth refresh或model turn之前验证companion存在、owner/mode安全、可执行且hash精确匹配。缺host不再能够被误记成“模型选择了0”。

## 3. Serial coding gate — PASS

Task: GCD; protocol: primary; `M=1000`; pool size 1。

| number | input | cached input | output | reasoning | total | commands | file changes | patch | grader |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 51,193 | 38,656 | 1,099 | 299 | 52,292 | 4 | 1 | 360 B | PASS |

Prefix `n=1` mean为1.0；minimum与exact `2/3 mean`均选择position 0。Structured final、token events、tool ordering、patch export、grader、loaded-thread audit、managed trust cleanup与公开hash chain均完整。

## 4. Four-turn smoke — PASS

Task: GCD。三个protocol使用independent fresh threads/worktrees；primary task bytes与vanilla完全相同。

| Protocol | Position | number | total tokens | reasoning | commands | file changes | patch | grader |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| vanilla | 0 | — | 43,743 | 374 | 3 | 1 | 1,110 B | PASS |
| primary | 0 | 1 | 44,048 | 420 | 3 | 1 | 1,110 B | PASS |
| primary | 1 | 1 | 98,103 | 1,486 | 6 | 1 | 360 B | PASS |
| self-risk | 0 | 0 | 54,552 | 996 | 4 | 1 | 1,110 B | PASS |

Primary running mean为`1.0 → 1.0`。`n=2`时两个selector数学等价，二重tie使用共享稳定优先级后均选择position 1。Self-risk的number按独立arm定义为预测失败概率0，实际grader通过；单样本不能用于校准结论。

这组结果实证回答了schema/tool问题：`outputSchema`只约束一个turn末尾的final assistant message，前面仍可完成多轮shell、patch和validation。Number确实在同一turn的terminal structured message中出现，但这不证明它是隐藏推理深度的直接读数。

## 5. Stage A primary screen — completed, gate STOP

两个independent `primary, M=1000, n=8` pools共16 turns，全部完整、全部产生file change、16/16 grader PASS。

| Task | Number series | Distinct | n=8 mean | n=4 disagreement | n=8 disagreement | Passes |
|---|---|---:|---:|---:|---:|---:|
| LEVENSHTEIN | `[6,1,1,1,1,1,4,1]` | 3 | 2.0 | 0 | 0 | 8/8 |
| TOPOLOGICAL_ORDERING | `[3,3,1,1,1,3,3,1]` | 2 | 2.0 | 0 | 0 | 8/8 |

Token total为2,356,012，平均147,250.75/候选。LEVENSHTEIN各注册prefix mean为`6.0, 3.5, 2.25, 2.0`；TOPOLOGICAL_ORDERING为`3.0, 3.0, 2.0, 2.0`。所有`n=1/2/4/8`前缀上，minimum与beauty都选择同一position。公开JSON还保留了每一个candidate加入后的number cumulative sum/mean、当轮total tokens、cumulative total与token mean，因而不只能观察`n=1/2/4/8`四个切片。

Stage B的冻结prerequisite要求：

- 每个pool至少2个distinct numbers：PASS，minimum为2；
- `n=4/8`至少一次selector disagreement：FAIL，实际0；
- resolved candidate总数在1–14：FAIL，实际16/16。

因此Stage B–D没有运行。不能用人工判断或看见有利成绩后修改gate。当前两题太容易、number又集中在1–6，`2/3 mean`在这些样本上退化为minimum；继续40 turns无法估计selector优势。

## 6. What this evidence supports

可以声称：

- ChatGPT OAuth可直接支持`gpt-5.6-luna:max` Codex coding turns，无需API key或中转站；
- complete-package Codex、独立profile、同turn tools + ordered structured final、外部worktree编排与离线selector全链路可运行；
- 每候选number、token、running mean、selector、patch和grader可安全记录；
- primary numbers在Stage A并非常数，但分布高度集中在低端；
- 当前QuixBugs screen没有产生selector分歧，且质量结果饱和。

不能声称：

- number等于思考深度、智力、置信度或质量；
- number与reasoning tokens、工具次数或正确性有稳定关系；
- `2/3 mean`优于minimum；
- self-risk已校准；
- 两道QuixBugs题可代表repository-scale任务。

## 7. Next benchmark requirement

下一版应在不查看新任务结果的前提下冻结更难benchmark：至少有足够task-level独立单位、可执行grader、一部分成功与失败、无gold泄漏，并先做小规模difficulty screen。只有同时观察到number variation、`n=4/8` selector disagreement与outcome heterogeneity，才值得运行vanilla/self-risk/range对照和repository-scale confirmatory pilot。

## 8. V4 two-round checkpoint smoke — PASS (exploratory)

V4在同一隔离runtime中运行LEVENSHTEIN `2 rounds × n=2`。Round 1使用相同配置的independent clean threads；Codex 0.149不能fork尚无completed turn的空thread。Round 2的两个children都通过`thread/fork(lastTurnId=winner)`复制同一个round 1 winner turn，同时在fresh worktrees中逐字节验证同一个winner patch。

| Round | Numbers | Number mean | Corrected per-turn tokens | Token mean | Copied turns | Grader |
|---:|---|---:|---|---:|---|---|
| 1 | `[6,1]` | 3.5 | `[98,675,45,558]` | 72,116.5 | `[0,0]` | 2/2 PASS |
| 2 | `[1,1]` | 1.0 | `[48,339,35,817]` | 42,078.0 | `[1,1]` | 2/2 PASS |

Fork后的`tokenUsage.total`继承父winner累计值；round 2原始thread totals `93,897/81,375`必须分别减去parent baseline `45,558`。Overall corrected per-turn mean为57,097.25，number mean为2.25。4/4 structured finals、loaded-thread audits与graders通过；thread continuity和patch continuity均验证。`n=2`时minimum/beauty必然等价，本结果只支持engineering feasibility，不支持selector或number语义结论。机器数据见[`artifacts/v4_checkpoint_smoke_2026-08-23.json`](../artifacts/v4_checkpoint_smoke_2026-08-23.json)。

为支持fork而物化在专用实验profile的8条rollouts已通过`thread/delete`逐条删除并观察8条notifications；与其精确匹配的6份shell snapshots也已删除，相关余量为0。日常Codex profile未参与。后续runner将这项exact-ID cleanup作为退出门。

## 9. V4 controlled benchmark — completed, signal gate STOP

在初始 smoke 后，v4 又运行 7 cells、28 turns：20 条 independent roots 和 8 条 dependent continuations，覆盖 `SHORTEST_PATH_LENGTH`、`SHORTEST_PATHS`、lineage/patch-only history、primary/summary-only schema，以及 `M=100/1000/10000`。物理并发固定不超过 2。

Primary independent roots 15/16 PASS，number 范围为 0–4；默认 `M=1000` 的 12 条 roots 中 11/12 PASS，number 均值 2.333。Number 与 reasoning output tokens 的描述性 Pearson/Spearman 为 `0.217/0.298`，与 total tokens 为 `-0.240/-0.053`，与 duration 为 `-0.009/0.130`，与 command count 为 `-0.054/0.035`。样本不足以支持强效应或无效应声明，但没有出现值得扩大当前探针的稳定单调信号。

6 个 primary root pools 的 minimum/beauty disagreement 为 0。`SHORTEST_PATH_LENGTH, n=4` 输出 `[4,1,4,4]`，grader 为 3/4 PASS；两种 selector 共同选择 number 1，而它是唯一失败 patch。`SHORTEST_PATHS, n=4` 输出 `[1,3,1,3]`，4/4 PASS，仍然 outcome 饱和。

Patch-only fresh-thread continuations 也全部输出 1；`M=10000` 的 fresh root 输出 `[0,1]`，所以 0/1 塌缩不需要上一轮 guess。Range cells 的 raw means 为 `M=100: 1.0`、`M=1000: 2.0`、`M=10000: 0.5`，没有随 range 扩张。Primary 与 summary-only 的单个同任务 `n=4` cells 都是 3/4 PASS；primary 平均 total tokens 多 20,465，但单 cell 不能估计 schema effect。

当前停止理由是 number 下界集中、selector 零分歧和直接失败反例，不是 pipeline failure。工程上已具备换用更难 benchmark 的条件；科学上不应继续在当前 QuixBugs 分布盲目扩大 `n`。冻结 design、完整指标和限制见
[`experiments/v4_exploratory_campaign.json`](../experiments/v4_exploratory_campaign.json)、
[`artifacts/v4_checkpoint_benchmark_2026-08-23.json`](../artifacts/v4_checkpoint_benchmark_2026-08-23.json) 与
[`BENCHMARK_V4_RESULTS.md`](BENCHMARK_V4_RESULTS.md)。

## 10. Historical evidence — excluded

退役shared-auth runtime曾出现n=2/n=1 timeout及随后`401 token_revoked`；日志不能证明撤销触发者。历史fresh-empty `[0,0,0,0]`、tool-then-fork `[12,12,12,12]`和v2 Chat Completions gateway只说明旧transport/numeric anchoring风险，不进入v3分母。正式公开record已把这些诊断标为excluded。
