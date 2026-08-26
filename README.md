# KeynesPatch

> **结论：没用。**
>
> 在目前完成的实验中，用整数探针在多个 coding-agent 候选之间按
> `2/3 × mean` 选择动作，没有带来可观察的效果提升。它没有优于最小值选择，也没有优于
> 不输出整数、直接随机选择候选的对照组。这个仓库保留为一个可复现的负结果，不建议把
> KeynesPatch 当作 agent 性能增强方法使用。

**状态：已搁置 / negative result。** 代码、实验编排和审计链路可以运行；核心方法没有显示
出实际用处。

## 名字

仓库名：**KeynesPatch**；GitHub slug：`keynespatch`。

名字由 **Keynes + patch** 组成。Keynes 在《就业、利息和货币通论》第 12 章用报纸选美
竞赛描述高阶预期：参与者不是选择自己最喜欢的对象，而是猜测其他人会怎样猜测。后来的
*p-beauty contest* 把这一想法形式化为“选择最接近群体平均值某个比例的数字”。本项目借用
了这个意象，让多个隔离的 coding-agent 候选提出下一步代码动作和一个整数，再由外部
编排器选择一个 patch 轨迹。

名字不表示 Keynes 提出过这里的算法；他没有。

## 测了什么

在每个工具调用边界，`n=4` 个隔离候选分别分析同一个仓库状态，并在一次有序输出中提交：

```text
action → continuation summary → number
```

编排器先暂停所有动作，收齐候选后选择 winner，只执行 winner 的动作。下一步从 winner 的
patch 重新建立候选环境；旧 number 和 loser 内容不会进入下一轮。

正式 V6 比较包含 8 个 SWE-bench Lite 任务、7 个代码仓库和 4 个相互独立的实验组：

- `strategic / beauty`：选择最接近 `2/3 × mean` 的整数；
- `strategic / hidden minimum`：候选看到与 beauty 组相同的规则，但编排器实际选择最小整数；
- `self-risk / hidden minimum`：整数表示候选预测的 grader 失败率，选择最小值；
- `action-only / random`：不要求整数，随机选择候选，作为基线。

Beauty 和 minimum 是独立运行的实验组，不共享候选池、thread、worktree 或 patch。

## 结果

| 实验组 | PASS | 观察通过率 |
|---|---:|---:|
| `strategic / beauty` | 2 / 8 | 25.0% |
| `strategic / hidden minimum` | 3 / 8 | 37.5% |
| `self-risk / hidden minimum` | 2 / 8 | 25.0% |
| `action-only / random` | 3 / 8 | 37.5% |

`2/3 × mean` 与 minimum 只有 1 个任务产生不同结果：beauty 失败、minimum 通过。配对 exact
sign test 为 `p=1.0`。Beauty 与 self-risk 的 8 个任务结果完全相同，minimum 与随机基线也
完全相同。

机制分析同样没有找到有用信号：

- number 与 pre-action token 用量没有稳定的正相关；
- number 不能解释为思考深度、能力或 patch 质量；
- 纯数字重复博弈会立即坍缩到边界值；
- 失败率预测严重失准，选择最乐观的预测没有改善结果；
- 即使候选池内的两个 selector 经常选择不同数字，这种差异也没有转化为更高的任务通过率。

代价则很高：正式矩阵执行了 248 个 action boundaries、分配 992 个 candidate turns，记录
约 1,199 万 probe-call tokens 和至少 4,488 万 complete-turn tokens，运行约 11 小时 18
分钟。

所以本仓库的实际结论很简单：**在已经测试的实现和条件下，这个方法没有用处，也没有继续
扩大实验规模的成本收益依据。** 8 个任务不足以证明它在所有可能条件下永远无效，但当前
没有任何正面证据支持使用它。

完整结果、逐任务矩阵、number/mean 轨迹、token、校准和成本分析见：

- [V6 benchmark 结果](docs/BENCHMARK_V6_RESULTS.md)
- [V6 冻结实验设计](docs/EXPERIMENT_V6.md)
- [Prompt 审计](docs/PROMPT_AUDIT.md)
- [架构与隔离边界](docs/ARCHITECTURE.md)
- [公开机器记录](artifacts/v6_swebench_8task_full_comparison_2026-08-25.json)

正式公开 artifact 的 SHA-256：

```text
2e7cc2594abbf700e208bc0656763c93602afd959b2c6be748ed7e80873f48dd
```

## 仓库里有什么

```text
runner/       App Server、barrier、selector、worktree、SWE-bench grader 与分析器
experiments/  冻结的实验 manifests 和修订记录
docs/         协议、prompt/schema 审计、实验设计与结果
artifacts/    不包含模型推理文本的公开机器记录
tests/        协议、隔离、selector、分析和回归测试
```

公开 artifact 不保存 chain-of-thought、reasoning 文本、OAuth、thread ID、代理值或本地私有
路径。`work/`、登录资料、隐藏 grader 输出和 `.env` 不应上传。

## 本地检查

项目要求 Python 3.11+：

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,experiment]'
python -m pytest
python -m ruff format --check .
python -m ruff check .
```

真实实验还需要 Docker、缓存好的 SWE-bench evaluation images、独立的 Codex OAuth profile
和固定版本的 Codex App Server。复现流程见 [V6 实验设计](docs/EXPERIMENT_V6.md)；不要使用
日常 Codex profile，也不要把 OAuth 文件提交到 Git。

## License

[MIT License](LICENSE)
