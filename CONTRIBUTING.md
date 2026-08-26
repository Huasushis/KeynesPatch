# Contributing

KeynesPatch 目前是 pending 的研究原型。欢迎优先贡献能够提高可复现性、可靠性或实验辨识度的改动。

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
python -m ruff format --check .
python -m ruff check .
python -m pytest
```

提交代码时请：

- 为 V5 dynamic barrier、ordered action schema、selector、worktree export、OAuth/profile
  隔离、App Server 生命周期、SWE-bench public/private boundary 和安全序列化增加不依赖
  真实上游的测试；
- 单元测试不得启动真实 Codex 登录、App Server 或模型请求；真实诊断/smoke 必须由明确的独立 profile 流程发起；
- 不提交 `.env`、OAuth/proxy 材料、raw reasoning/tool output、benchmark source/gold、容器日志或二进制；
- 修改当前实验行为时同步更新 `docs/EXPERIMENT_V5.md`、prompt/schema audit、runtime
  identity 与结果解释，不要在看过 grader outcome 后静默改口径；V2–V4 文档仅为历史记录；
- 把预实验、smoke、正式运行的 artifacts 明确区分；
- 报告 resolved rate 时始终给出完整分母和 patch coverage。
