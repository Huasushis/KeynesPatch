# Project goal

## 已完成目标（2026-08-25）

完成已经冻结的 V6 8-task × 4-arm 正式比较：用隔离 Codex App Server，在 coding agent 的
每个工具边界并行生成多个下一动作；两个 strategic arms 的候选知道相同模型副本参与的当轮
beauty 规则，并在同一次 client-owned dynamic tool call 中提交
`action -> state summary -> number`；外部编排器在任何动作执行前完成 beauty 或隐藏 minimum
选择，只执行 winner，再把 winner patch 与不含旧 number 的最小状态传入下一步。

研究命题是可证伪的：模型完成当前任务判断后，在公开的 p-beauty routing game 中选择的
数字和 winner 路径是否产生稳定、可复现的任务效果差异。数字不是任务质量、概率、置信度
或思考深度的显式分数。minimum 与 beauty 使用相同的 2/3 model-facing prompt 和独立
campaigns，只改变外部 selector；minimum selector 不向模型披露。2026-08-24 未公开规则的 V5 `primary` 只算历史
undefined-number control，不能回答这个主问题。

2026-08-25 的 corrected GCD 双臂 smoke 已通过。随后 no-task 连续历史诊断在 fresh、仅自身
历史、公开群体历史三组共 72 次选择中得到 72 个 0：纯 p-beauty 问题从首轮即达到下界，
历史没有产生可观察的 mean 下降。该结果把纯数字重复博弈冻结为负面对照；主实验仍必须把
number 放在真实 action boundary，并把下界坍缩率作为预注册诊断，而不能预设 number 会形成
连续的“思考深度”排序。

镜像交替诊断（奇数轮 `2/3 mean`、偶数轮 `M-2/3(M-mean)`）同样已完成：三种历史条件
均严格输出 `0,M,0,M,0,M`，每轮四个候选一致。它只把低端坍缩镜像为双端振荡；用上行轮
`M-number` 规范化后仍是 72/72 个 0。因此可把 orientation 交替用作端点偏置控制，但不能
把它当成恢复候选差异或 selector signal 的方法。

同日的真实 GCD action-boundary cross-check 表明这一负面对照不能机械外推到 coding：两个
独立 arms 的四个 pool 分别为 `[417,0,317,0]`、`[1000,997,1000,1000]`、
`[417,417,417,667]`、`[1000,1000,333,777]`，均两步 PASS。任务条件和独立动作判断能保留
部分候选差异，但镜像上式仍显示强烈上端点压力。后续交替实验必须同时报告 raw number 与
orientation-neutral canonical number；该单任务 cross-check 仍不进入 selector 效果估计。

## 当前 strategic/V6 不变量

- 每个 micro-turn 只允许一次 `keynespatch_step` dynamic call；内含一个
  `command`、`replace` 或 `finish` 动作；
- current `ordered-sequence-v2` 严格为 action、`summary`、`number` 三个 JSON array
  entries，number 是 reverse-RPC 中可观察序列的最后元素；action-only 以 summary
  entry 结尾且完全没有 number；
- schema 与 parser 只证明 pre-action tool-call 边界和可观察字段顺序，不把它解释为
  模型内部推理的时间顺序；
- `strategic/beauty` 与 `strategic/minimum` 都明示 nominal `n`、`M`、相同模型/状态/规则，
  以及最接近有效整数 `2/3 mean` 者通过；两者的 model-facing prompt 完全相同；
- beauty 外部选择 exact `2/3 mean`，minimum 外部选择最小数；minimum 的替代选择规则不向
  模型披露；两组都使用预固定随机 tie-break，且只有实际外部 winner 动作执行；
- strategic suffix 不把 number 定义为概率、置信度、任务质量或思考深度，也不请求解释
  number 或输出 private reasoning；
- reverse request 在 broker barrier 暂停；所有候选都到达或明确失败后才选择，只有
  winner action 执行；
- minimum、beauty、self-risk/min-risk、action-only/random 是四个独立 campaigns，
  不共享候选、thread、summary、worktree 或 patch；
- ties 用冻结 seed、task/width/step block 和 stable candidate ID 的 SHA-256 优先级随机化；
  block 不含 policy 名，使不同 selector arms 共享预先固定的位置随机化规则，但仍独立生成
  candidates；
- fresh-step continuation 只携带 winner patch、前一调用中 number 之前的 state summary，
  以及最新选中 action/result/grade；不携带旧 number、step 序号、loser、post-number
  terminal summary、thread history 或 reasoning；
- 所有候选记录 probe-call 与完整 micro-turn token counters；每步记录 number pool、sum、
  mean、mean change、variance、exact target、distance、ties、winner、patch 与 grader；missing
  不填 0；barrier 前失败的 turn 会被 interrupt 到 terminal 后再收集可观察 usage；新 run
  同时记录逐 step 与整条 campaign wall-clock；
- 相同 patch SHA 可复用确定性 grader 结果；patch 改变必须重新运行 grader；
- 候选使用 detached worktrees。SWE-bench command 在官方镜像的临时快照中执行，断网且
  副作用丢弃；hidden grader、reference patch/test patch 不进入候选或公开 task 文件；
- 正式运行只使用仓库外的独立 OAuth profile、完整 pinned Codex package 和单 App
  Server exclusive lock；不得影响日常 Codex profile；
- user/repo/custom skills、plugins、hooks、apps、MCP、memory、web、multi-agent 与 shell
  startup 均关闭；lowercase proxies 只进入 Codex transport，不进入模型命令环境；
- 公开产物不包含 chain-of-thought、reasoning 文本、raw summary、prompt 正文、工具输出、
  OAuth、thread/turn ID 或私有路径。

## 历史工程证据（2026-08-24，V5 undefined-number）

下列结果证明隔离、barrier、工具执行、grader、记录和清理链路可工作，但其模型没有看见
minimum/beauty 规则；因此不得把这些结果当作 strategic-routing 效果证据。

- V5 capability smoke PASS，证明 dynamic reverse request 可在动作执行前被暂停；
- array wire capability PASS（number 1，8,179 probe tokens），并在 SymPy n=1 以
  `command -> command -> replace`、numbers `[1,1,1]` 通过官方 grader；
- Scikit-learn stress 发现并移除了显式 step 序号污染；`1..14` 的严格计数是序号锚定，
  不是 probe 信号；
- 早期 nested-object SymPy SWE-bench Lite n=1 也在三个边界完成同一轨迹并 PASS；
- 四个独立 n=4 arms 均在三步 PASS；48 个 probe calls、约 142 万完整候选 turn tokens；
- primary 的 12 个值只有 1/2，六个 pools 中 minimum 与 beauty 的数值级分歧为 0；
- self-risk 使用了 1、2、80、120、150、500、1000，说明 primary 低值不是 schema 范围
  强制；已知失败状态上的 Brier score 为 `0.732600875`，校准很差；
- current-wire 较难 n=1 screen 中，`pytest-dev__pytest-5495` 与
  `django__django-15996` 都在 10 个边界后 FAIL；number 分别为九个 1 后一个 2，以及十个 1；
- pytest 的独立 n=4 minimum arm 在 10 步后 FAIL，beauty arm 在 8 步 PASS；但 18 个 pools
  的 value-level minimum/beauty 分歧为 0，实际 selected numbers 全为 1，因此不能把 outcome
  差异归因于 selector；
- 两个 n=4 arms 共预分配 72 个 turns，68 个 proposal 有效；可观察 probe tokens 为
  763,326，complete-turn tokens 为 2,313,068。四个旧 malformed turns usage 不可恢复，
  所以这些总量是 lower bound；
- current-wire 较难 screen 的公开 SHA-256 为
  `368512ea7bd28f27ce27126a51ec784ad27ca450d49a944d2a57eda66a19e396`；
- current-wire primary 已扩展到 pytest、Django、Matplotlib、Seaborn 四个独立
  SWE-bench Lite tasks；minimum/beauty 结果依次为 FAIL/PASS、FAIL/FAIL、FAIL/FAIL、
  PASS/PASS；
- 先前四任务阶段的八个 n=4 primary arms 共 64 个 pools、244/256 个有效 proposals；221 个值为 1、23 个
  为 2，selected numbers 全为 1，minimum/beauty value-level 分歧为 `0/64`；
- 同 pool token 诊断中，15 个混合 1/2 pools 的 `probe tokens(2)-probe tokens(1)` 平均
  `-80.7`，只有 6/15 为正，没有稳定“更大 number = 更深思考”的迹象；
- 先前两任务 harder self-risk arms 均 FAIL；73 个严格可判定 post-action outcomes 全部失败，
  平均预测失败概率 `0.4307`、Brier `0.4419`，另 7 个 loser replacements 保持 unknown；
- 两个 action-only/random arms 也均 FAIL；它们完全没有 number 字段，只作为独立语义与
  成本控制，不支持相对效果结论；
- 多任务/control artifact 的 SHA-256 为
  `a60d4408d032700b005544387a5a23defa25be39dda03fcc88c97912540ed820`；
- 最终探索性矩阵覆盖 8 个 SWE-bench Lite task instances、7 个仓库和 4 个独立 arms；
  32 个分配 cell 中 31 个产生任务结果，1 个 action-only cell 是清理已验证的协议失败；
- minimum、exact `2/3 mean`、self-risk/min-risk、action-only/random 的结果分别为
  `2/8`、`4/8`、`2/8`、`2/7`，最后一组另有 1 个协议失败；这些是描述性计数，不是效果
  估计；
- 127 个 primary pools 在 barrier 收到 479 个合法整数，其中 476 个通过完整 turn 检查进入
  selector；所有整数仍只有 1/2，127 个 selected numbers 全是 1，minimum/beauty
  value-level 分歧为 `0/127`；
- 8 个 self-risk arms 的 244 个严格可判定 post-action 状态平均预测失败概率为 `0.4204`，
  实际失败率为 `0.9918`，Brier 为 `0.4534`；24 个未执行 loser replacements 保持 unknown；
- 31 个完成 cell 共记录 11,290,317 probe-call 与 37,315,047 complete-turn tokens；加入
  协议失败 cell 的可观察前缀后为 11,618,486 与 38,317,684，均按 lower bound 报告；
- full-matrix artifact 的 SHA-256 为
  `5e3661869121eb98268c961b916a658eba669bd5340f7a0ab07cd2113a499290`；
- 工程结论为 GO，selector efficacy 结论为 NO-GO；停止 n=8 和 M-range，下一阶段必须先
  冻结真正的 confirmatory 设计并增加独立 task-level replicates。

早期 SymPy 四个 n=4 arms 在 object-order hardening 前完成；它们用于成本与负的 selector
signal screen，不作为 wire-order 证据。较难 pytest n=4 arms 使用 current sequence-v2，
但历史 tie trial ID 含 policy 名；runner 已修复未来 block 并保留原始结果不改写。

## 正式比较及完成记录

8 个 SWE-bench Lite task instances、4 个独立 arms、任务内顺序、`n=4, M=1000`、最多 10
个边界、交替镜像规则、主要/次要按题配对比较和停止规则，均已在首个 V6 task outcome 前冻结
于 `experiments/v6_swebench_8task_full_comparison.json`。历史 V5 与纯数字诊断不进入新分母。

完成门槛已经满足：32 个预分配 cells 全部产生清理已验证的 terminal PASS/FAIL，没有
protocol failure；严格分析器从原始 campaigns 复算了 selector、raw/canonical number、
逐步 mean/选择/token/耗时、失败概率校准和配对结果；公开 artifact 通过隐私审计；README、
结果文档与复现命令已经更新；全量测试为 1,187 passed，Ruff format/check 与依赖检查通过。
效果始终以 task 为独立单位，没有把同一任务的候选或连续 step 当作独立效果样本。

正式结果为 beauty 2/8、hidden minimum 3/8、self-risk 2/8、action-only/random 3/8。
Beauty 与 minimum 的配对是 both-pass 2、both-fail 5、beauty-only 0、minimum-only 1；两侧
exact sign test 为 `p=1.0`，不支持 selector 优劣结论。两类 strategic pools 的同池
minimum/beauty 数值分叉率为 58%–63%，证明机制已有可辨识选择机会；但 task-level 效果仍
欠充分。Beauty 的 canonical mean 相邻转移恰好 26 降/26 升，minimum 为 25 降/23 升，
没有稳定单调下降。完整记录见 `docs/BENCHMARK_V6_RESULTS.md`，公开 artifact SHA-256 为
`2e7cc2594abbf700e208bc0656763c93602afd959b2c6be748ed7e80873f48dd`。

## 项目状态

- 名称：**KeynesPatch**；建议 GitHub slug：`keynespatch`；
- 许可：MIT；
- 阶段：Pending / research prototype；
- 工程状态：V5 底层链路、V6 strategic 双臂/历史 smoke、冻结 32-cell runner、严格聚合与
  隐私投影均已运行，可审计、可复现；
- 科学状态：V6 8-task 正式比较已完成；numeric mechanism GO，selector efficacy
  inconclusive/unsupported。下一步应优先增加独立任务和重复 arm runs，再把 `n/M` 扩展放入
  较小的 mechanics factorial；不得把旧 V5、纯数字诊断或相关 step 当作 V6 效果样本。
