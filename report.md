# Legacy preliminary report (2026-08-20)

> **Retired / historical only.** 旧实验没有提供 beauty-contest 聚合提升 coding-agent 能力的可靠证据。它完成了可行性验证，也暴露了可靠性和实验设计问题；v2 后来的 V3/V4 也已被当前 V5 取代。本报告不能作为当前实验入口或 Luna Max baseline。

当前主实验入口是 [V6 strategic-routing 结果](docs/BENCHMARK_V6_RESULTS.md)；冻结设计见
[V6 实验设计](docs/EXPERIMENT_V6.md)。V6 的 8-task × 4-arm 矩阵已完整运行，beauty 与
hidden minimum 分别为 2/8 和 3/8 PASS，但只有一个 discordant task，不能支持 selector
优劣结论。
[V5 实验设计](docs/EXPERIMENT_V5.md) 与
[V5 SWE-bench 结果](docs/BENCHMARK_V5_RESULTS.md) 现作为 undefined-number 历史对照。
Current-wire 较难 screen 的机器记录为
[`artifacts/v5_harder_screen_2026-08-24.json`](artifacts/v5_harder_screen_2026-08-24.json)；
后续四任务与语义控制扩展为
[`artifacts/v5_multitask_controls_extension_2026-08-24.json`](artifacts/v5_multitask_controls_extension_2026-08-24.json)。
最终 8-task × 4-arm 记录为
[`artifacts/v5_full_matrix_2026-08-24.json`](artifacts/v5_full_matrix_2026-08-24.json)。
这些结果来自没有向模型公开 routing rule 的旧设定，只能给旧 undefined-number selector
一个 NO-GO；它们不构成 V6 strategic-routing 的结果，也不会进入 V6 分母。

## Intent-to-treat 结果

主分母固定为预先分配的 30 题。空 patch、timeout 和未提交都按 unresolved 处理；conditional rate 只用于诊断。

| Arm | Patch coverage | Resolved / all | Overall rate | Conditional rate | Wilson 95% CI |
|---|---:|---:|---:|---:|---:|
| ctrl | 28/30 (93.3%) | 15/30 | 50.0% | 53.6% | 33.2%–66.8% |
| agg1 | 19/30 (63.3%) | 16/30 | 53.3% | 84.2% | 36.1%–69.8% |
| agg2 | 16/30 (53.3%) | 15/30 | 50.0% | 93.8% | 33.2%–66.8% |
| agg4 | 18/30 (60.0%) | 11/30 | 36.7% | 61.1% | 21.9%–54.5% |
| agg8 | 9/30 (30.0%) | 8/30 | 26.7% | 88.9% | 14.2%–44.4% |

旧版报告的 84.2%、93.8% 和 88.9% 都是“已生成可评分 patch”条件下的比例。它们不能与 control 的 53.6% 直接比较，因为聚合臂丢失了更多题，且丢失不是随机的。

## Paired comparison against ctrl

| Arm | Arm-only resolved | Ctrl-only resolved | Both | Neither | Exact McNemar p |
|---|---:|---:|---:|---:|---:|
| agg1 | 5 | 4 | 11 | 10 | 1.000 |
| agg2 | 3 | 3 | 12 | 12 | 1.000 |
| agg4 | 2 | 6 | 9 | 13 | 0.289 |
| agg8 | 0 | 7 | 8 | 15 | 0.016 |

这张表说明 `agg1` 和 `agg2` 只是解决了不同的题，没有形成稳定净提升；`agg8` 在这轮运行中显著更差，但上游容量与 arm 宽度严重混杂，不能把差异全部归因于选择机制。

## 为什么不能下机制结论

- 只有单个 30 题 replicate，统计功效低；
- `ctrl`、`agg1`、`aggN` 的 thinking、gateway 和协议条件并不完全匹配；
- 旧 gateway 会对无工具调用注入 nudge，改变 agent policy；
- 大 `n` 更频繁遇到上游 503，`agg8` 只有 9 个可评分 patch；
- 原实现曾允许失败候选参与 argmin，重试成功也可能携带前一次 error；
- 原 reasoning 回填对 tool-call turn 实际无效；
- 没有保存完整 candidate usage、延迟、marker compliance 和盲重跑清单；
- 固定题单虽然保存了精确 ID，但原先只记了 `seed=42`，未保存采样算法。

## 保留下来的价值

- 证明了 Codex → OpenAI-compatible gateway → 并行上游 → tool call → SWE-bench patch 的链路可走通；
- 找到了随 `n` 增长的可靠性瓶颈；
- 给 v2 提供了失败分类、逐轮遥测、`minimum4` 主对照，以及 random/first/proxy 辅助诊断；
- 给出一个值得验证但目前尚未被支持的窄假设。

下面的命令仅能在本地仍保留 Git-ignored `work/tasks.json` 和 raw v2 reports 时重算旧结果；**fresh clone 不包含这些输入，因而不能重算。** 已提交的 `artifacts/preliminary_summary.json` 是内容安全的历史快照，不是该 CLI 的输入。此命令不会生成 current V5 evidence：

```bash
python -m runner.report ctrl agg1 agg2 agg4 agg8 --json-out work/summary.json
```
