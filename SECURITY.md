# Security policy

## Supported status

这是 pending 的研究原型。Current V5 只支持本机 Codex App Server + 独立 ChatGPT OAuth
profile，不提供 HTTP relay，也不应把 legacy gateway 暴露到公网。Gateway 没有下游认证、
速率限制、租户隔离或分布式状态一致性，只保留用于历史复现。当前 profile 已通过 V5
dynamic capability、独立 n=4 arms 与官方 SWE-bench grader；selector efficacy 仍为 no-go，
原因是最终八任务矩阵的 127 个 current-wire primary pools 仍只输出 1/2、selector value
分歧为 0/127，而不是认证或安全失败。task-level minimum/beauty pass counts 为 2/8 与
4/8，但 arms 独立生成且所有 pool 都选择相同数值，不能把 outcome 差异归因于 selector。

## Current V5 credential boundary

- 正式 run 只接受由 `runner.oauth_profile login` 独立完成 device flow 的绝对路径；禁止使用、复制、软链接或硬链接日常 `~/.codex/auth.json`；
- profile、`auth.json`、provenance seal 和 lock 必须为当前用户私有；整批只有一个持锁 App Server refresh writer；
- harness 只检查 credential metadata，不打开、复制、哈希、打印或发布 credential bytes；
- seal v2 只有在 wrapper device login 成功且 credential metadata 确实变化后才签发新的 private epoch；public artifact 只保留 epoch-attested 布尔值与派生 hash，不保存原始 epoch；
- `seal-existing` 产生的 `acknowledged-existing` provenance 只可诊断，不能正式运行。正式 reauthentication 在调用 Codex 前先撤销旧 epoch 的 formal eligibility；失败、崩溃、伪成功或 finalize 失败都不能留下 stale formal seal，普通 App Server refresh 则不轮换 epoch；
- lowercase `http_proxy` / `https_proxy` 仅进入 App Server transport，不进入模型 shell；其完整值和可解析的用户名/密码均禁止持久化；
- candidate sandbox 显式拒绝 OAuth profile、日常 Codex home、`.env*`、benchmark gold 与 harness private roots；
- provenance seal 与 managed-session registry 用于防止正常误用和生命周期竞态，不是抵抗同一 Unix 用户或同一 Python 解释器内恶意代码的信任根。

## Formal execution integrity

Batch/cell preflight 只审计启动前的全局 surface；每个 candidate 还必须在 `thread/start` 后、`turn/start` 前审计实际 loaded thread 的 config、skills、hooks、apps、plugins、MCP 与 instruction sources。Formal candidate必须带有 verified thread-surface policy hash，且 observable event stream 不能丢失。

Thread-surface、observable-stream、credential epoch、protocol 或 execution-policy integrity失败会 poison整个 shared App Server cell。Close/reap 是读取 worktree与导出 abort patch的硬 barrier；若 close不能确认，patch export必须抑制。公开 aborted checkpoint是 path-free、terminal、selection-ineligible的证据；不得继续 grade、analysis或 retention，resume只能 verify-only。

V5 formal fresh-step 每一步创建新的 root threads；runner 只登记本次创建的 exact raw IDs，
退出前逐一调用 `thread/delete` 并验证 notification，再精确删除匹配的 shell snapshots。
它不扫描、删除或复用日常 Codex profile。`SIGKILL` 或掉电仍可能留下 private residue，
所以该 profile 必须保持独占、位于仓库外，并在恢复后先审计再运行。V4 lineage 的 fork
清理逻辑只服务历史复现。

## Legacy secret handling

- 上游凭据只放在本地 `.env` 或进程环境中；
- `.env`、`work/`、`logs/`、`deploy/` 已由 Git 忽略；
- runner 通过环境变量名向 Docker 传凭据，不把值写进命令行或 case metadata；
- aggregate arm 只向容器提供本地 dummy key，真实上游 key 留在 host gateway；
- 发布事件日志前检查第三方 `error` 摘要是否回显敏感信息。

## Research artifact boundary

公开 JSON/JSONL artifact 不得包含 chain-of-thought/reasoning 文本、命令、tool arguments/output、raw summary、账户信息、thread/turn ID、绝对私有路径或认证/代理材料。允许保存协议 hash、token 数字计数、item 类型/状态计数、number/mean/selector、patch metadata与grader outcome。completed cell 的 `patches/*.patch` 是刻意公开的**完整 diff bytes**，不是仅哈希投影；aborted cell只有在 close barrier后成功导出的 diff才可公开。

导出器会拒绝已知 private runtime paths、完整 task bytes与当前 transport proxy tokens，candidate sandbox也隔离 `.env*`、gold和凭据；这不是任意秘密或语义敏感内容检测器。发布者仍须审阅公开 diff，并确保 benchmark/source本身已去敏。仓库内 SHA-256链证明的是这些公开 bytes的内部绑定与一致性，不是数字签名、可信时间戳或外部真实性锚；需要更强证据时应把 finalized index hash保存到独立不可变介质。

若发现凭据泄漏、跨 profile refresh 干扰或可导致任意文件访问/命令执行的问题，请先私下联系仓库维护者，不要在公开 issue 中附带密钥、prompt、私有代码、完整日志或 OAuth error payload。
