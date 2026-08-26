# Historical experiment protocol v2

> **Retired.** 当前协议是 [V5 action-boundary](EXPERIMENT_V5.md)。本文件只保存 legacy v2 的解释边界，不能作为新实验入口；V3/V4 也已成为历史对照。

## V2 做了什么

V2 在 OpenAI-compatible Chat Completions gateway 内按 agent action 复制上游请求。`n>1` 时，它在 coding prompt/tool schema 中注入 number 协议；候选只生成下一步文本或 tool call，gateway 立即按 marker 选择一个 action，再由单一 Codex trajectory 执行 winner。被淘汰候选没有独立 worktree，也没有各自完成整条 coding trajectory。

主要历史 arms 是：

- `ctrl`：无 gateway treatment 的单候选；
- `agg1/2/4/8`：不同宽度的旧聚合路径；
- `minimum4` / `beauty4`：同 marker 注入、不同 selector 的后续诊断；
- `proxy1`、`first4`、`random4`：transport/position 辅助诊断。

具体冻结定义仍在 `experiments/arms.json`，Codex `0.80.0` pin 在 `experiments/runtime.json`。这些文件只服务历史复现。

## 为什么退役

V2 同时改变了多个变量：

- number 在 coding 过程中可见，而不是完整 turn 最后才生成；
- tool schema 被加入内部 marker 参数；
- 每个 action 重采样，但淘汰候选不执行工具，无法形成独立 patch；
- fallback number、marker-only retry、上游 503 和 reasoning state 回填会影响选择；
- `n=1` 与 `n>1` 曾收到不同 prompt；
- 不同 arms 的 patch coverage 差异很大，早期报告却使用 non-empty-patch conditional denominator。

这些因素使旧结果不能辨别“无语义 same-turn probe”“selector”与“网关改变了 agent policy”。V3 因此改成：独立完整 worktree trajectory、one-turn final schema、同 pool 离线 selector、全部 patch grader。

## Historical results 的正确读法

2026-08-20 固定 30 个 SWE-bench Lite 实例的旧 run，按所有 assigned tasks 重算为：

| Arm | Non-empty patch | Resolved / all | ITT resolved rate |
|---|---:|---:|---:|
| `ctrl` | 28/30 | 15/30 | 50.0% |
| `agg1` | 19/30 | 16/30 | 53.3% |
| `agg2` | 16/30 | 15/30 | 50.0% |
| `agg4` | 18/30 | 11/30 | 36.7% |
| `agg8` | 9/30 | 8/30 | 26.7% |

单 replicate、协议混杂、coverage/infra imbalance 和缺少完整 token accounting 使这些数字只能用于发现工程问题。它们不支持“beauty selector 有效”，也不应作为 current Luna Max baseline。机器可读历史摘要为 `artifacts/preliminary_summary.json`。

2026-08-21 的真实网关 smoke 也属于 v2：两个 120 秒 run 均 timeout 且没有 patch，number 合规率/重试成本揭示了 tool-parameter 注入的可靠性问题。详情保留在 `artifacts/smoke_2026-08-21.json`，而不是 current V5 go/no-go evidence。

## Reproduction-only rule

如需复现旧结果：

1. 使用 legacy Codex binary 和 `experiments/runtime.json`；
2. 使用 frozen SWE-bench task IDs、Docker images 和 arm manifest；
3. 所有输出标记 `historical_v2`；
4. 不写入 v3 directories，不与 same-turn trial 共用 trial ID；
5. 报告 assigned-task ITT denominator、全部 attempts/token 与 infra taxonomy；
6. 不用 v2 结果调整 v3 confirmatory hypothesis、M 或 selector gate。

Legacy gateway 代码会保留用于审计，但不是推荐部署方式，也不是 ChatGPT OAuth 中转站。
