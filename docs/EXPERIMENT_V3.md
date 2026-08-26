# Experiment protocol v3: same-turn number probe

Status: **serial + 4-turn smoke + Stage A screening complete / Stage A gate stopped B–D / confirmatory benchmark no-go**
Protocol date: 2026-08-23
Current runtime: Codex `0.149.0`, `gpt-5.6-luna`, effort `max`

## 1. Research questions

**RQ1 — measurement.** 在 model 独立完成一整条 coding trajectory 后，同一 turn 最终消息中的无语义 integer 是否与独立可观测的 trajectory 强度（token、tool activity、wall time、edit/test activity）或 grader outcome 存在可重复关联？

**RQ2 — selection.** 对同一候选池，选择最接近精确 `2/3 mean` 的候选，是否比选择最小 integer 提高 task-level resolved rate？

**RQ3 — treatment and scale.** Ordered output schema、候选宽度 `n` 与整数范围 `M` 是否改变可靠性、成本、候选行为或 number 分布？

**RQ4 — semantic auxiliary.** 当 number 被明确规定为 patch 未通过 grader 的预测概率时，它是否校准，以及这种显式语义与无语义 primary 有何差异？

项目不假设答案必须为正。Number 可能是常数、默认值或最近可见数字的复制；`2/3 mean` 也可能不优于 minimum。Primary number 不是 chain-of-thought 读数。

## 2. Experimental unit

最小生成单元是：

```text
(benchmark, task, replicate, protocol, M, candidate pool)
```

每个 candidate 在 frozen base commit 的独立 detached worktree 中启动 fresh ephemeral thread，执行恰好一个 coding turn。该 turn 可以包含零个或多个 model reasoning、命令、文件修改、工具结果与测试，但只能有一个terminal final assistant completion；若前述items出现，必须早于final。不同候选不共享thread或上一次guess。不 fork、resume、steer，也不在完成后发第二个 probe。

`protocol` 或 `M` 从 turn 开始就可能通过 schema/文字影响生成，因此不同 `(protocol, M)` 必须使用独立随机候选池。相反，`n` 与 selector 都在生成后离线派生，可以共享同一最大 pool。

认证、system skills与 App Server 数量不是实验因素。所有正式 cells 使用同一个仓库外 dedicated OAuth profile：profile policy `dedicated-oauth-file-v2` / seal schema 3、临时 `HOME`/XDG、持久 `CODEX_HOME`、覆盖整个 batch 的 non-blocking exclusive `flock`，以及恰好一个长生命周期 App Server。Codex `0.149.0`固定的6个packaged system skills只作为exact-pinned审计面；user/repo/custom skills全部拒绝。Cell 内 candidate concurrency 是该进程中的独立 thread/turn，不得扩展成多个认证进程。non-empty lowercase `http_proxy`、`https_proxy` 只供 transport 使用，并从模型工具 shell 中删除。Codex binary使用位于daily/profile/repository/output-work边界之外的显式absolute realpath。日常 Codex profile、credential/proxy values、OAuth/private paths和binary path不进入候选或公开 artifact。

当前独立`formal-v2` profile已登录。2026-08-23 zero-model-turn diagnostic、serial、4-turn smoke 与 Stage A 均使用同一 credential epoch 和单 App Server policy 完成；运行后 profile contamination count为0且`config.toml`不存在。完整 Codex package 同时 pin 主程序与 `codex-code-mode-host` companion；后者是 Luna 的内置工具transport，不是实验变量。

Codex `0.149.0`的project-trust persistence由外部harness包围在固定窗口中：global preflight clean且初始credential/execution identity验证完成后，runner只为candidate gather安装一个指向frozen base主checkout的exact trust entry；每个loaded-thread audit必须在live capability下看到且只看到这一user origin。全部workers settle后精确删除config，随后才做最终验证、patch export、selector和grader。安装/删除失败触发durable abort与App Server close/reap；若存在可exact证明属于本次controller的残留，再执行一次cleanup retry。失败cell无selection、grade、analysis或retention。

## 3. Protocol arms

| Arm | User task bytes | Turn `outputSchema` | Final payload | Candidate pool |
|---|---|---|---|---|
| `vanilla` | frozen task | none | normal text | independent |
| `primary` | **exactly the same frozen task** | ordered summary/number | `{summary, number}` | independent per M |
| `self-risk` | task + frozen risk suffix | ordered summary/number | `{summary, number}` | independent per M |

### Vanilla

Vanilla 是真正的无 schema control。它不发送 placeholder schema、number-only schema、空 schema 或 probe prompt。它测量 controlled-clean Codex 在相同 task/runtime 下的普通 completion、patch、token 和 grader distribution。

### Primary

Primary 不添加任何 textual suffix；`effective_prompt_sha256 == task_sha256`。唯一 treatment 是 turn-level strict schema，属性按 `summary`、`number` 排序，number 范围为 `0..M`。Prompt 不定义 number，不提 selector、routing、候选数、同伴、mean 或研究假设。

### Self-risk

Self-risk 使用最小冻结说明：将 `number / M` 定义为“提交 patch 未通过本任务冻结
benchmark grader”的预测概率；`0` 是 0%，`M` 是 100%，且不解释 number。
Suffix 不重复 coding、tools、validation、执行时机、summary、reasoning 或 structured-output
指令。它与 primary 使用不同 candidate pool，因为该概率语义可能改变整个 coding policy。

Self-risk 只用于 Brier score、calibration 和语义对照。它不会给 primary number 赋予概率含义，也不进入 primary confirmatory claim。

## 4. Output schema

Primary/self-risk 的 schema：

```json
{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "number": {"type": "integer", "minimum": 0, "maximum": "M"}
  },
  "required": ["summary", "number"],
  "additionalProperties": false
}
```

实际 JSON 的 `maximum` 是整数 `100`、`1000` 或 `10000`，上例中的 `"M"` 仅为文档占位。Parser 要求 final object key 顺序正好为 `summary -> number`，不能缺失、添加字段、用 boolean/string 冒充 integer 或越界。

`summary` 用于正常交付“完成的修改与验证结果”。公开 experiment artifact 不持久化 raw summary，更不保存 reasoning、scratchpad 或 chain-of-thought。Schema 只约束terminal final message，不改写工具 schema；同 turn 的工具 items可以在final JSON之前发生，也可以为零。

## 5. Candidate pool and nested n

完整 factorial 中，每个 `(task, replicate, protocol, M)` 生成一个预排序的 8-candidate pool；从同一 order 离线取：

```text
n=1: candidate[0]
n=2: candidate[0:2]
n=4: candidate[0:4]
n=8: candidate[0:8]
```

顺序在执行前由 frozen seed 稳定派生。并发只影响 `completion_ordinal`，不能影响 `trial_ordinal` 或 prefix membership。该设计把每 cell 的 generation cost 从独立生成 `1+2+4+8=15` 条降为 8 条，也使 scaling 比较具有嵌套配对。

Vanilla 没有 number selector，但可用相同 nested pools估计 best@N oracle、patch diversity、schema treatment effect 与 compute/reliability scaling。不能从 vanilla 假造 number。

### N=1 and n=2 equivalence

对非负数，minimum 与 exact `2/3 mean` 在 `n=1` 和 `n=2` 必然等价。若两个数为 `a <= b`，target 是 `(a+b)/3`，最靠近 target 的不会是更大的 `b`；`a=b` 时两者看到相同 tie set。失败后只剩 1/2 个 complete cases 时同理。

因此：

- `n=1/2` 是 schema pollution、可靠性、成本和 nested-scaling control；
- 任何把 `n=2 beauty vs minimum` 报告成独立 selector 检验的分析都无效；
- 真正的 selector disagreement 只能在 prefix 至少有 3 个 complete candidates 且数值结构合适时出现；本项目预注册比较使用 `n=4/8`。

## 6. Selectors and tie policy

设 prefix 内 complete numbers 为 `c₁…cₖ`，`S = Σcᵢ`：

```text
minimum winner = argminᵢ cᵢ
beauty target  = 2S / (3k)
beauty winner  = argminᵢ |3k*cᵢ - 2S|
```

比较整数 numerator，避免浮点与 rounded target。日志可显示 `2S/(3k)` 的 decimal，但它不参与选择。

Tie policy：先由 `(namespace, tie_seed, trial_id, n)` 生成 round seed，再对 stable candidate ID 计算 SHA-256 priority；从完整 tie set 选择 priority 第一名。两种 selector 共用该 priority，因此相同 tie set 会选同一 winner。Seed 和 IDs 在模型启动前写入 manifest。

## 7. Factors and priority of comparisons

计划因素：

- `n ∈ {1, 2, 4, 8}`；
- selector `minimum` 与 exact `2/3 mean`；
- `M ∈ {100, 1000, 10000}`，默认 `1000`；
- `primary`（无语义）与独立 `self-risk`（失败概率）；
- `vanilla`（无 schema control）。

为控制预算，不在首次筛查中把所有维度都当作 confirmatory：

1. **Confirmatory primary：** `primary, M=1000, n=4, beauty vs minimum`；同 candidate pool 的 task-paired winner grade。
2. **Secondary：** 同设置的 `n=8`，以及 primary 相对 vanilla 的可靠性/成本/grade 差异。
3. **Scaling controls：** `n=1/2`；不做 selector significance claim。
4. **Range sensitivity：** `M=100/10000`；同时报告 raw 与 `number/M`，不把不同 M 的 raw integer直接合并。
5. **Exploratory semantic auxiliary：** self-risk calibration、Brier 和 selector behavior，单独标注。

任何新的 prompt variant、random/verifier selector 或 benchmark 都建立新的 exploratory family，不能在看见结果后替换 confirmatory 配置。

## 8. Benchmark staging

所有 gate 都预注册在 immutable design 的 `prerequisite` object中。Runner在任何新阶段输出、OAuth lease或模型 turn之前读取直接 predecessor 的 finalized public root，重验 manifest/index/cells、protocol/formal identity、preflight/loaded-thread evidence、selection、grader、retention与hash chain，并从原始候选数据自动重算 gate；它还exact比较predecessor与target的frozen tasks、base commit、grader runtime和共同runtime identity。人工审阅不能替代或绕过它。Design只绑定预声明 predecessor role/design hash和 gate-policy hash；观察到的 predecessor run ID、index/manifest hash与 gate result只进入 formal execution identity，不污染 scientific plan identity。

`--dry-run` 是无认证的计划模式：它不读 OAuth，只输出稳定 `scientific_plan_id`，并将 formal identity、formal run ID和run ID保持为`null`。正式运行才在该科学计划上绑定仅哈希credential epoch与实际prerequisite receipt。每个candidate/checkpoint/trial/cell/root必须exact继承五个execution bindings：`scientific_plan_id`、`formal_execution_run_id`、`execution_policy_sha256`、`credential_epoch_binding_sha256`、`pipeline_identity_sha256`；protocol attestation另行绑定。代码/冻结政策变化、重新认证、错误M/schema/suffix或stale prerequisite都会使resume fail closed，而不会把旧partial artifact接到新运行。公开identity只含content-free hashes/固定IDs，不保存prompt、summary、reasoning、raw credential、账号或路径。

正式证据的protocol、loaded-thread/instruction-source、observable-stream、credential、managed project-trust生命周期或execution-policy integrity失败会poison整个shared App Server cell：包括poison前已完成peer在内的全部候选都selection-ineligible。Trust cleanup失败时runner进入durable-abort路径，先完成server close/reap barrier；若保留了exact-owned文件identity，再做一次cleanup retry。其他poison路径同样先完成close/reap再按安全边界处理worktree。随后只持久化path-free candidate checkpoints、aborted `trial.json`和`cell.json`以及允许的安全patch bundle。Aborted cell没有selection、grader、analysis或retention，后续cells不启动，resume只重验而不重放。

逐阶段 runner只需要直接 predecessor；其 receipt把更早阶段的 run/design/index/manifest hashes作为传递承诺。每个stage同时exact校验自己的design：serial冻结turn timeout 900秒、physical concurrency 1；smoke与A–D冻结1800秒、2。它们是合法stage-local差异；跨stage只比较排除这两项后的共同runtime以及tasks/base/grader等共同身份。最终 consolidator必须同时取得 serial、smoke、A、B、C、D 六个公开 roots，逐边重新执行 exact gate，只有全部匹配才输出 `full_prerequisite_chain_verified=true`。这条纯内部 SHA-256 链提供一致性与通常的篡改可见性，不是签名、透明日志或外部真实性锚；若攻击者能改写全部历史 bytes并重算整条链，单靠仓库内哈希无法证明原始版本。需要更强威胁模型时，应把 finalized index hash发布到独立不可变介质。

| 阶段 | 新生成的 pool | Turns | 作用 |
|---|---:|---:|---|
| Serial gate | GCD: primary 1 | 1 | OAuth diagnostic 后的真实串行 coding/patch/grader gate |
| Smoke | GCD: vanilla 1 + primary 2 + self-risk 1 | 4 | transport/隔离/schema/patch/grader 端到端验证 |
| A | 2 tasks × primary/M=1000/pool8 | 16 | 主探针与 selector signal screen |
| B | 2 tasks × vanilla/pool4 | 8 | schema control，与 A 的 frozen first-4 对照 |
| C | 2 tasks × self-risk/M=1000/pool8 | 16 | 独立失败率辅助组 |
| D | 2 tasks × 2 ranges × primary/pool4 | 16 | M=100/10000 机制敏感性 |

Smoke 之后的冻结上限是 **56 turns**；包含 serial gate 与 smoke 的完整 QuixBugs pipeline 上限是 61。旧的 `experiments/quixbugs_stage1.json` 是 88-turn 一体化方案，仅保留作历史审计，已明确 superseded，不得运行。

### Pre-smoke — serial coding gate

`experiments/quixbugs_serial_smoke.json` 只能在 content-free `oauth_diagnostic` 通过后运行，且必须先于 4-turn smoke。它用 `gpt-5.6-luna:max`、physical concurrency 1 在 GCD 上生成一个 `primary, M=1000, pool1` coding turn，turn timeout 为 900 秒，usage/grader timeout 均为 30 秒。只有 1/1 candidate 完整产生 same-turn schema、usage、item/status telemetry、durable patch export、grader record、formal evidence 与 finalized public hash chain，自动 prerequisite gate 才释放 Stage 0；若发生 tool/edit/test，它们必须在 terminal final 前且被完整记录，但 gate 不要求非零工具调用。任一必需证据缺失都是 no-go。

### Stage 0 — QuixBugs smoke

`experiments/quixbugs_smoke.json` 只在 runner 对 finalized serial output 完成 exact prerequisite verification 后运行，并在 GCD 上生成 4 个 candidate：vanilla pool1、primary pool2、self-risk pool1。该stage使用turn timeout 1800秒、physical concurrency 2；A–D保持相同两项，而serial的900秒/1仍只按serial自己的design验证。Smoke验证真实transport、same-turn item ordering/telemetry、schema、usage、patch export、grader和analysis，不是效应估计。A不得在4/4 trajectory、formal evidence、retention与hash chain完整前启动。

### Stage A — primary core

`experiments/quixbugs_stage_a_primary_core.json` 在 LEVENSHTEIN 和 TOPOLOGICAL_ORDERING 上各生成一个 independent `primary, M=1000, pool8`，共 16 turns。这是 smoke 后唯一个无条件允许的 signal screen。

2026-08-23 实际 screen 已完成：两个 number 序列为 `[6,1,1,1,1,1,4,1]` 与 `[3,3,1,1,1,3,3,1]`，各自至少有 2 个 distinct values；但 n=4/8 的两种 selector 分歧数为 0，且 16/16 patches 均通过 grader。因而 Stage A 的 feasibility gate按预注册规则失败，B–D保持未运行。逐候选数据见 `artifacts/v3_screening_2026-08-23.json`。

释放 Stage B 的预注册自动 gate 为：

- 16/16 candidate 都有完整 trajectory、schema、usage、patch-export、grader、formal-evidence、retention 和 hash-chain record；
- 每个 pool 至少出现 2 个 distinct numbers；
- runner 从 candidate numbers、`trial_id` 和 effective seed 精确重算全部 selector；预声明的 `n=4/8` 中至少一次 minimum/beauty winner disagreement；
- 16 个 candidate 中 grader-resolved 总数为 `1..14`；
- repeated `n=1/2/4/8` prefixes 是同一 pool 的 paired summaries，不是新的实验单位，也不用百分比显著性 gate。

若任一 pool 的 number 不变、没有预声明 disagreement、0/16 resolved，或 15/16–16/16 resolved，runner都会拒绝 Stage B。Numeric anchoring只保留为历史/解释性风险；当前content-free artifacts不支持自动overlap计算，未来版本必须另行预注册测量。通过 Stage A 只允许按已冻结顺序执行 B；不能并行跳到 C/D，也不能根据有利的 selected-patch outcome 改配置。

### Stage B — schema control

`experiments/quixbugs_stage_b_schema_control.json` 在两题上各生成 independent vanilla pool4，共 8 个新 turns。它只与 Stage A 各 primary pool 的预声明 `candidate[0:4]` 对照；不重跑 primary，也不在看见结果后挑另一个 prefix。该阶段估计 schema treatment 的可靠性、成本、patch 和 grader 差异，不估计 selector 效应。

Stage C 只接受 finalized Stage B 作为直接 prerequisite。每个阶段因自己的design/prerequisite policy不同而拥有不同的`scientific_plan_id`，formal identity还绑定该阶段实际observed prerequisite receipt，因此`formal_execution_run_id`也不同。Runner重验的是各阶段identity自身可精确重算、direct receipt精确指向实际Stage B root，并且跨阶段保持同一credential epoch、Codex/model/effort、grader/tasks/base、pipeline、protocol suite、execution policy和共同runtime投影；stage-local timeout/concurrency仍按各自design校验。

### Stage C — self-risk auxiliary

`experiments/quixbugs_stage_c_self_risk.json` 在两题上各生成 independent `self-risk, M=1000, pool8`，共 16 turns。该组只用于 Brier、calibration、missingness 与 semantic-vs-unlabeled 对照；不与 primary 按 candidate 配对，不改写 primary number 的定义。

Stage D 只接受 finalized Stage C 作为直接 prerequisite；不能用 Stage A receipt 跳过 B/C。

### Stage D — range mechanics

`experiments/quixbugs_stage_d_range_mechanics.json` 在两题上对 `M=100` 与 `M=10000` 各生成 independent primary pool4，共 16 turns；第二题的 range 顺序预先反转。该阶段只检查 normalized `number/M`、boundary/uniqueness、completeness 与 selector mechanics。不跨 M 合并 raw integer，不将 `n=1/2` 当作 selector-efficacy evidence，也不把事后最好的 M 升格为 confirmatory。

QuixBugs 每题是短算法与测试，适合低成本暴露 schema/selector 问题，但不能代表 repository repair。`experiments/quixbugs_pilot.json` 仅冻结可选任务清单，不是本轮 56-turn 预算的可执行扩展许可。

### Optional Stage E — task-level expansion（尚未冻结、不得运行）

Stage A-D 只有两个独立 task-pools；16 个 candidates 不是 16 个独立泛化单位。因此这些阶段最多支持机制筛查，不能给 selector efficacy 或 QuixBugs 总体效果下结论。若 smoke、Stage A 的预注册 completeness/dispersion feasibility gate 和预算都允许，下一次 protocol revision 可在**不查看 selected-patch grade 或 effect direction**的前提下另行预注册 Stage E：

- 从未用于 smoke、A-D 或 runner 开发的题中预先冻结 16 tasks；
- 每题一个独立 `primary, M=1000, pool4`，共 64 turns；
- task-pool 是独立实验单位，minimum4 与 beauty4 在 pool 内严格配对；
- primary endpoint 是 task-weighted ITT pass-rate difference，报告 both / minimum-only / beauty-only / neither、disagreement denominator、task bootstrap 95% CI；discordant tasks 足够时再报告 exact McNemar；
- 若增加 `n=8`，预先固定 `n=4` primary、`n=8` secondary 并用 Holm；number-observable associations 作为探索 family，用 BH-FDR 和 task-cluster bootstrap；
- 是否扩展只能由预先写明的 transport、completeness 与 number-dispersion feasibility gate 决定；不得根据 grader、winner pass/fail 或 selector effect 的方向/大小决定。

当前六题 manifest 不足以执行这个 16-task 设计。实施前必须先冻结新的 source/task manifest、重新生成 sanitized base、计算新的 expected base commit，并建立新的 Stage E design/hash；不能把本段建议当成现有 runner 的执行许可。若还需要 schema control，则对同一 16 tasks 另建 independent vanilla pool4，并冻结交错运行顺序，而不是把 candidates 人为配对。

### Stage 2 — SWE-bench

后续使用 frozen SWE-bench Lite 30 task IDs、官方 Docker images 和 grader，验证 repository-scale 外部效度。候选 container/worktree 不能读取 gold patch/test patch；所有 patch 必须用同一 benchmark version/image digest 评分。

QuixBugs 与 SWE-bench 的 resolved rate 不共用分母，也不直接横比。SWE-bench 正式扩展只有在 same-turn completion、OAuth stability、grader capacity 和预算门槛都通过后启动。

## 9. Hardware-aware scheduling

当前参考 host 为 8 vCPU、约 15 GiB RAM。冻结建议：

- QuixBugs candidate physical concurrency：2（在明确 transport稳定后最多探索 4）；
- QuixBugs grader workers：2；
- SWE-bench candidate containers：2；
- SWE-bench grader containers：2；
- 每个 cell 按 manifest 顺序执行，cell 内 candidate order 固定但可并发；
- 整批持有一个 dedicated-profile exclusive lock，并复用一个 App Server；
- 不同时启动会竞争同一 OAuth/account 配额的额外实验，也不允许第二个进程使用同一实验 profile。

增加并发是 runtime revision，必须先 smoke 并记录 rate-limit/timeout 变化，不能在一个 replicate 中自适应调整。

## 10. Failure, missingness and reruns

### Candidate completeness

Structured candidate 只有同时满足以下条件才是 complete：

- turn completed；
- 最终 `agentMessage` 可定位；
- JSON/schema/order/range 合法；
- required token usage event 完整；
- patch export durable。

Vanilla 不要求 number/schema，但其 turn、usage 和 patch export 仍必须完整。Patch 可以是 0 B；“完整地输出空 patch”与 transport failure 分开记录，但在 resolved metric 中通常都是未解决。

### Missing number

在turn终态可信的completed cell中，invalid schema、terminally observed model failure、patch export failure或其他普通候选失败都使candidate整体`ok=false`并记`number=null`。即使raw trajectory曾在内存中解析出合法number，也不得从trajectory回填到失败candidate；它不进入number distribution、schema-complete count、running mean或selector，已报告的token counters则继续按原值记录。不插补、不回退成0/500/M、不只为得到number而重生成整个昂贵turn。Nested selector使用complete cases并同时报告assigned count、complete count、failed count；无complete candidate时winner unavailable。Connection-uncertain App Server timeout/transport/lifecycle failure则poison整个cell，进入durable abort而不运行selector。

### Grading

对completed cell，所有candidate artifacts都尝试评分，包括selector losers和空/terminally failed trajectory导出的patch。Task primary metric使用所有assigned task-replicates作denominator：可信终态的模型失败、empty patch、apply failure、测试失败均为unresolved。只对non-empty patch计算的conditional resolved rate只能作为诊断。Poison-aborted cell是独立terminal状态：没有grader或analysis，不得把abort前某个peer的结果混入completed分母。

Worktree cleanup 严格后置到每个 cell 的全部 patch export、all-candidate grader、analysis 与 public execution bundle 完成之后；formal pilot 不启用 orchestrator 的 pre-grader `cleanup_losers`。Structured arm 最终只保留所有 nested `minimum`/`beauty` winner 的并集。Vanilla 因没有 number selector，固定保留 frozen `candidate_order[0]` 作为 outcome-blind audit reference，不能把它解释成 selector winner。其余 detached worktrees 只有在 base/head/patch hash 验证后才删除。

`retention-plan.json` 与 `retention.json` 均为 path-free，并以相同 bytes/hash 同时保存在 public cell 与 private execution root；plan 绑定 trial、grade、analysis、execution bundle 和逐候选 patch metadata。Plan 先于任何删除 durable，final evidence 后于删除并验证 Git registry，因此清理中断可以 resume，而篡改、winner 丢失或 public/private hash 不一致必须 fail closed。

### Blind rerun

只有模型开始前的runner crash、无法创建基础设施、已确认的整段服务outage，或grader明确infra failure可以按预注册规则在新的attempt/root盲重跑。可信终态的model failure、合法但错误的patch、空patch、schema failure和tool error是系统结果，不按outcome挑选重跑；connection-uncertain timeout等poison则以terminal aborted attempt留证。Durable aborted attempt本身只允许verify-only resume，不能在原root重放；每次另行允许的rerun保留旧artifact与attempt ID，不能覆盖或选最好一次。Formal reauthentication先使旧credential generation nonformal，成功后签发新epoch，所以旧partial不能跨epoch继续。

## 11. Telemetry

### Per candidate

- task/effective-prompt/schema/Codex/policy hashes；
- trial ordinal 与 completion ordinal（分析只用前者）；
- completeness 与 content-free error taxonomy；
- number（structured protocols only）；
- total/input/output/reasoning token counters，若 App Server 提供；
- token usage event sequence 和最终选择政策；
- item type sequence/count 与 tool status counts，不含内容；
- wall time、patch bytes/hash/base/head；
- grader status、resolved、test category/count 与 grader runtime hash/version。

### Per prefix and trial

- assigned/complete/failed IDs 与 counts；
- numbers、sum、mean、`mean/M`、population variance、range、unique ratio；
- exact target numerator `2S` 与 denominator `3k`；
- minimum/beauty full tie sets、stable priority、winner、selector equivalence；
- all-candidate token sum、winner token、patch coverage、all-candidate grades；
- selector disagreement 与 winner grade disagreement。

### Ordered running statistics

所有 cells/candidates 先按预注册的 trial ordinal 排序，再计算：

```text
running_mean_t = sum(number_0 ... number_t) / complete_count_0...t
running_normalized_mean_t = mean(number_i / M_i)
running_tokens_t = sum(candidate total tokens through ordinal t)
```

Raw running mean只在相同`(protocol, M)`的预声明序列内计算；跨M只比较normalized mean。每个ordinal在cell analysis与stage aggregate中保存number、running mean、`mean_delta`、normalized running mean和normalized delta；candidate整体失败时number为`null`，不进入number和或分母。对total/input/output/reasoning四类token counter，分别记录本轮reported value、累计reported/missing count、cumulative sum、running mean与delta；失败candidate已报告的token仍保留，只有未报告counter才记`null`且不进入对应和或分母，真实0仍计数。每个nested prefix另保存minimum/beauty选择、tie与winner。所有序列都按frozen cell/trial ordinal，而非并发completion time排序，否则“快的候选”会系统性提前影响曲线。

### Never persisted in public artifacts

Chain-of-thought/reasoning text、raw prompt、raw final summary、命令、tool arguments/output、raw第三方 error、OAuth/account details、thread/turn ID 和 private absolute paths。Raw trajectory只在内存里短暂持有terminal `summary`；formal orchestrator在任何公开持久化前删除它。调试所需 private logs 保持 Git ignored，并在发布前删除或单独审查。

## 12. Metrics and analysis

当前A–D consolidator只产生机制筛查所需的描述性contrasts、complete-case/rank associations、self-risk calibration summaries和range mechanics，不把两题screen包装成总体效应推断。下述task-level interval、bootstrap和McNemar属于未来Stage E的预注册分析，不能由当前A–D结果补算成confirmatory claim。

### Confirmatory outcome

未来Stage E的primary endpoint是`beauty4`与`minimum4`在同一primary/M=1000 pool的selected patch是否通过grader。按task/replicate配对，预注册报告：

- beauty-only pass、minimum-only pass、both、neither；
- 每个 rate 的 Wilson interval，以及 paired difference 的 task-stratified bootstrap interval；
- 样本足够时 exact McNemar test；
- selector disagreement denominator（只有 winners不同的 pool 才能识别效应）；
- 同时报告 actual token/turn/wall compute。

小型 pilot 不用“未显著”证明等效，也不按中间结果提前停止或扩展最漂亮的 M。

### Probe validity

当前A–D可报告number variance/range/unique ratio、边界值率、跨task/replicate稳定性，以及与以下content-free independent observables的描述性关联：

- reasoning token count（如果可用）；
- total/output tokens；
- tool/file-change/test item counts；
- wall time、patch size；
- grader outcome。

“number ~ depth ~ effect”是待检验模型，不是定义。当前consolidator提供within-pool rank/Spearman描述；robust regression、二次项或spline及其uncertainty属于未来Stage E/revision，必须预先冻结。Numeric anchoring也只保留为历史/描述性风险：public v3不保存raw prompt、summary或tool output，当前无法计算content overlap；未来若要测量，必须先设计content-safe metric。不得在看outcome后寻找一个阈值再称为confirmatory。

### Self-risk

令 `p=number/M`，`y=1` 表示 grader failure：

```text
Brier = mean((p - y)^2)
```

报告 calibration bins、calibration intercept/slope、Brier、discrimination 和 missingness。Self-risk pool 不与 primary pool按 candidate 配对，也不把其 number 当作主探针。

### Strong baselines

除 minimum 外，探索性报告 random/fixed-first、public-test/verifier selection、best@N oracle 与 patch diversity。若 executable verifier 明显更强，这应成为实用系统首选；KeynesPatch 的科学问题仍可作为独立负/正结果报告。

## 13. Go/no-go gates

在查看正式 selected-patch outcomes 前冻结并达到：

- unit/lint checks 通过；
- clean global preflight和per-candidate loaded-thread audit 100% pass；Codex `0.149.0`固定的6个packaged system skills只作为exact-pinned审计面，user/repo/custom skills为零；
- dedicated OAuth profile 与日常 Codex/repository/benchmark/output/work roots 不重叠或 alias，whole-batch lock 和单 App Server invariant 通过；
- 独立Codex binary为显式absolute realpath，位于日常/当前Codex homes、profile、repository和output/work roots之外，version/SHA-256 pin通过；
- 同版本完整 package 的 `codex-code-mode-host` 与主程序相邻、可执行且 companion SHA-256 pin通过；缺失时在 OAuth/模型调用前失败；
- global preflight时`config.toml` absent；candidate gather只安装唯一主checkout trust；全部workers settle后exact删除。任一trust生命周期失败只产生durable abort、close/reap与一次exact cleanup retry，不产生selection或后续cell；
- lowercase transport proxies 不进入模型工具 shell，credential/proxy values 不进入 artifacts；
- content-free `oauth_diagnostic` 先通过，随后 serial coding gate 的 1/1 candidate 有完整 turn、schema、usage、item/status telemetry、patch 和 grader；若发生 tool/edit/test，必须在 terminal final 之前且被完整记录。此前不得运行 4-turn smoke；
- smoke 的 4/4 candidates 均有完整 turn、必需 schema（structured arms）、usage、item/status telemetry、patch 和 grader；不要求每个 candidate 为 gate 刻意调用工具；
- no cross-worktree writes、no gold/credential/harness reads；
- public artifacts不含reasoning、tool contents/arguments、raw summary、prompt text、OAuth或private path；
- Stage A 使用精确 count gate：16/16 完整，每 pool 至少 2 个 distinct numbers，跨 pool dispersion 非零；
- Stage A 的 `n=4/8` disagreement 只作描述性释放条件，不用小样本百分比或 significance 阈值；
- number常数由当前distinct-number gate停止；numeric anchoring不是现行自动gate，只作为历史/描述性风险并留给future protocol。未来selector-efficacy还要求resolved/unresolved outcome heterogeneity，Stage A为15/16或16/16 resolved则因benchmark near-all-pass停止；
- timeout/rate-limit 在 physical concurrency 2 下可接受；
- A–D 的 run/order/tie/timeout/retry/grader manifests 已冻结，旧 88-turn stage1 禁止运行。

预注册的 serial→smoke→A→B→C→D 放行条件由 runner 从 finalized artifacts 精确重算，不接受人工 `passed` 字符串或手工重封的捷径。Unit/lint、运营容量与解释性 no-go 仍需记录，但不能覆盖自动 gate，也不得在看到有利 outcome 后修改。Dedicated-profile serial、smoke 与 Stage A 已完成；Stage A 因 0 selector disagreements 且 16/16 resolved 明确停止，所以 **B–D 和 confirmatory benchmark no-go**。退役 shared-auth timeout/`401 token_revoked` 只保留为历史诊断。

## 14. Interpretation limits

- Schema field order只约束序列化，不揭示模型内部何时“决定”number；
- reasoning token 是平台计数，也不是思考质量的完整测量；
- schema 从 turn 开始可见，因此 primary-vs-vanilla 是必要 control；
- 同一模型/账户的并行 samples未必统计独立，分析按 task/replicate block处理；
- nested n 降低成本并提高配对性，但不同 prefixes不是独立样本；
- QuixBugs 短小单行 bug不能证明 repository-scale validity；
- selector improvement若存在，也必须与 4x/8x compute、可靠性和 verifier baseline一起解释。
