# Related work and intellectual origin

理解 KeynesPatch 最重要的三项资料分别回答：名字来自哪里、多采样通常为什么有效、代码 patch 应怎样接受端到端评测。QuixBugs 是当前低成本 smoke 的第四项工程参考。

## 1. Keynes, *The General Theory*, Chapter 12 (1936)

[The State of Long-Term Expectation](https://people.duke.edu/~garci/cibertextos/ingles/KEYNES-JM/GENERAL-THEORY/GENERAL-THEORY.HTM) 讨论长期投资决策如何受不确定性、信心、市场惯例与流动性影响。Keynes 区分企业家对资产长期收益的判断，与专业投资者对短期市场估值变化的预测；后者会把注意力放在“公众将怎样评价”上，而不只是资产的长期价值。

章节中的报纸选美比喻是：参赛者从许多照片中挑一组面孔，胜者是最接近全体参赛者平均偏好的选择。于是理性策略不再只是挑自己认为最美的脸，甚至不只是猜平均偏好，而可能继续猜“平均意见预期平均意见是什么”。Keynes 用它说明证券市场中的高阶预期与约定性估值，不是在提出 coding selector。

与本项目的关系：

- **名字：** “Keynes”指这个群体统计/高阶预期意象，“Patch”指被选择的代码改动；
- **借用：** 多个候选与一个依赖候选分布的外部选择规则；
- **借用：** corrected strategic 协议明确告诉模型，其他候选是获得相同状态与规则的同配置
  模型副本；模型看不到它们的实际答案，但需要预测它们会怎样预测彼此；
- **重要澄清：** `2/3 × mean` 不在 Keynes 的报纸选美段落中。它属于后来的 *p-beauty contest / guessing game* 实验形式；例如 Nagel 的 [Unraveling in Guessing Games (1995)](https://www.jstor.org/stable/2950991) 研究参与者在这种迭代推理游戏中的选择分布。

因此 corrected KeynesPatch 确实让模型在每个 action boundary 参与一个离散
*p-beauty contest*。它先提交任务 action/summary，再把 strategic integer 放在有序调用的
最后；research harness 随后计算 mean 和 selector。2026-08-24 的 V5 没有公开这个规则，
只保留为 undefined-number 历史控制。

## 2. Wang et al., Self-Consistency (2022; ICLR 2023)

[Self-Consistency Improves Chain of Thought Reasoning in Language Models](https://arxiv.org/abs/2203.11171) 提出一种 inference-time decoding方法：不用单条 greedy reasoning path，而是对同一问题采样多条不同路径，将路径边缘化，按最终答案的一致性聚合。核心直觉是：一个有唯一答案的问题可能有多种有效推理路径；如果它们独立收敛到同一答案，答案频次可以成为正确性的信号。

论文在当时的 arithmetic/commonsense benchmarks上报告了显著收益，包括 PaLM-540B 的 GSM8K绝对准确率提升 17.9 个百分点；主实验通常对每题采样 40 个输出，并对多个 run取平均。它也报告一致度与准确率相关，以及对不同采样参数和 prompt变体的稳健性。

对 KeynesPatch 的直接启示：

1. **多采样本身不是 selector。** Self-consistency 有“语义等价 final answer的频率”作为聚合信号；strategic integer 只有公开博弈规则，没有任务正确性保证。
2. **代码 patch没有自然字符串多数票。** 两个不同 diff可能行为等价，同一种常见错误反而可能高度一致；必须依赖 tests、behavioral equivalence或 verifier。
3. **同 pool 反事实只能诊断 selector 是否有分叉。** 用户要求的正式比较把 minimum 和
   beauty 作为相同 p-beauty prompt、不同外部 selector 的独立 arms；候选池、thread、
   summary、worktree 与 patch 均不共享。同一 pool 上事后换 selector 的结果只报告为机制
   诊断，不能替代 task-level 独立比较。
4. **Compute必须报告。** `n=4/8` 的任何收益都要与全部 sampled token、timeout和失败率一起呈现。

本项目不会保存或发布 sampled chain-of-thought。这里只借鉴“多路径采样 + 明确聚合信号 + 同预算比较”的研究结构；number是否形成信号本身就是待证伪问题。

## 3. Jimenez et al., SWE-bench (2023; ICLR 2024)

[SWE-bench: Can Language Models Resolve Real-World GitHub Issues?](https://arxiv.org/abs/2310.06770) 把真实 GitHub issue与对应 repository快照结合：模型得到 codebase和 issue描述，必须生成 patch，再由项目测试验证。原始数据集含 2,294 个来自 12 个 Python repositories的问题；任务往往要求跨文件定位、理解长上下文并协调修改，而不是只补一个独立函数。

SWE-bench 的价值不只是一个排行榜数字，而是端到端测量单位：issue、base commit、patch和 test evidence共同定义是否 resolved。Patch文本不必与开发者原 PR相同；关键是 fail-to-pass tests被修复且 pass-to-pass behavior不回归。Infrastructure failure、patch apply failure、empty patch和 model timeout必须与普通 test failure区分，但不能从主 denominator中随意删掉困难样本。

对 KeynesPatch 的设计约束：

- V5 selector 在每个工具边界选择一个尚未执行的下一步 action，只有 winner action 执行；
  多个边界累积成最终 patch，再由同一个冻结 grader/image 评分；
- loser action 故意不执行，因此不存在可评分的 loser post-action state。未执行 loser
  `replace` 的结果必须记为未知，不能伪造成 FAIL/PASS，也不能从当前数据计算 best@N；
- primary outcome 使用预分配 task-level denominator，协议失败与普通 grader FAIL 分开报告；
- task 配对比较独立生成的 beauty/minimum arms，另报有效 proposal coverage、F2P/P2P、
  protocol/infra taxonomy 与 compute；
- gold patch/test patch不能出现在 candidate filesystem或可读 Git objects中；
- benchmark/version/image/model/runtime漂移会改变结论，所以必须 hash/pin。

本机早期 v2 环境曾在 Git-ignored `work/` 中缓存 SWE-bench Lite 30 题与 images；这些不属于发布仓库，下一版 repository-scale pilot 的 image digest/runtime manifest 也尚未冻结。2026-08-23 same-turn smoke已通过，但QuixBugs Stage A为16/16 pass且selector disagreement为0，因此它只完成了plumbing screen，没有释放repository-scale effect claim。

## 4. Lin et al., QuixBugs (SPLASH Companion 2017)

[QuixBugs: A Multi-Lingual Program Repair Benchmark Set Based on the Quixey Challenge](https://jkoppel.github.io/QuixBugs/quixbugs.pdf) 收集 40 个短程序，分别提供 Python和 Java版本，每个程序有一个单行 defect，并配有 passing/failing tests。题目来自 Quixey Challenge，原活动要求人在很短时间内修复经典算法bug。

它适合当前阶段，因为 candidate可以快速查看一个小程序、运行目标 pytest并生成可精确评分的 patch，因而便于反复验证 worktree、schema、token、selector和 grader plumbing。它的限制也很明确：题目短、缺陷局部、测试小，不代表真实 repository issue；论文提供 corrected programs，若直接把 upstream clone给模型会泄漏 gold。

KeynesPatch 的 `prepare` 步骤因此构造 fresh sanitized Git repo：只复制 buggy implementation、allowlisted tests和 helpers，不复制 correct programs，也不保留 upstream Git history。当前冻结了六题 purposive difficulty pool，其中两题进入本轮v4 screen；它们只用于 pipeline/signal screening，不能报告成 QuixBugs总体 resolved rate。

实际Stage A进一步验证了这一限制：LEVENSHTEIN与TOPOLOGICAL_ORDERING的16个候选全部通过；primary numbers虽有2–3个distinct values，却只落在1–6，两个selector在全部n=4/8比较中等价。后续v4 difficulty screen在16条primary roots中得到1个failure，但number仍只落在0–4，6个pools的selector分歧仍为0；唯一mixed-outcome n=4 pool还让两种selector共同选中了失败patch。这个结果说明“小而确定”的benchmark适合调通agent与grader，却可能同时让质量outcome和selector失去辨识度。

## Method choices implied by the literature

1. Confirmatory comparison 必须是同一冻结 task/runtime/budget、但候选池完全独立的
   `beauty4 vs minimum4`；model-facing p-beauty prompt 完全相同，只改变外部 selector；相同
   task/width/step tie block 只固定位置随机化，不共享生成内容；
2. `n=1/2` selector数学等价，只能研究 schema/reliability/scaling；
3. 先报告 number diversity 与同 pool selector-value disagreement，再讨论 selector 收益；
   best@N 只有在另一个明确执行并评分全部候选的设计中才可计算；
4. executable tests/verifiers是比无语义 probe更有直接依据的实用 baseline；
5. QuixBugs发现 transport/信号问题，SWE-bench验证 repository-scale外部效度；
6. 不以 conditional patch-success subset制造漂亮结果，也不隐藏 compute/infra failure；
7. 即使 beauty有正效应，也不能从中反推 number直接表示内部思考深度。

## Better baselines for the next revision

下一版不应只比较 strategic beauty 与 strategic minimum，还应冻结以下外部 baseline；
其它 baseline 若改变提示词或信息条件，必须作为独立 treatment，不得与主协议或旧结果混合：

1. **Random candidate：** 同一稳定优先级选一个候选，检验任一number selector是否优于不看number；
2. **Executable verifier：** 在一个另行预注册、允许执行所有候选 action 的变体中，按
   test/lint/static-check 结果选择。这是更直接的实用基线，但成本与信息条件不同，不能
   偷换成当前“只执行 winner”的 protocol；
3. **Compute-only ranker：** 只使用公开的reasoning tokens、tool count、wall time、patch size等外部观测量，检验number是否提供增量信号，而不是把相关性误当作number独有；
4. **Best@N oracle：** 只在另行执行和评分全部候选的实验中作为上界，说明候选池中是否
   存在可利用的质量差异；当前 V5 没有 loser outcome，不能计算这个 oracle；
5. **Undefined/schema control：** legacy primary 与 independent action-only 同预算比较，
   分离 strategic rule、number schema 与普通任务生成本身的影响；
6. **Difficulty screen：** 新任务在正式selector比较前只用独立pilot检查是否同时存在success/failure、nonempty number variation和n=4/8 disagreement；失败就停止，不补跑到出现有利样本。

如果目标是实际提高 patch 质量，强 verifier、隐藏 tests、behavioral equivalence 和
test-time search 仍有更直接的先验依据。KeynesPatch 的研究价值在于检验公开
p-beauty routing 是否改变并改善轨迹，而不是预设它一定有效。
