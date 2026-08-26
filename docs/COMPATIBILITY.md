# Codex compatibility

## Current V5 pin

V5 action-boundary runner 只支持以下已审计组合：

```text
Codex:  codex-cli 0.149.0
SHA256: bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827
OS/arch used for the pin: Linux x86-64
transport: app-server --stdio JSON-RPC
provider/auth: built-in openai / dedicated experiment ChatGPT OAuth profile
model: gpt-5.6-luna
reasoning effort: max
```

该版本的 App Server 能把 client-owned dynamic tool call 作为 `item/tool/call` reverse
request 交给 harness，在 client 返回结果前暂停同一个 turn，并继续提供 per-turn token
usage event。V5 的 number 位于该 pre-action tool input；terminal `outputSchema` 只含
summary。官方资料：

- [Codex App Server](https://developers.openai.com/codex/app-server)
- [Codex configuration reference](https://developers.openai.com/codex/config-reference)
- [GPT-5.6 Luna](https://developers.openai.com/api/docs/models/gpt-5.6-luna)

App Server 与 permission schema 都是版本敏感的 integration boundary。真实 run 必须同时 pin version 与 binary hash；任何一个不匹配都应在模型启动前失败。

`ordered-sequence-v2` 是该 pin 上经过 capability 与 repository smoke 的当前 wire。
`prefixItems` positional tuple 在 capability 中失败；无 wrapper 的 disjoint-type array
虽然通过 capability，却在第三个 repository boundary 产生无效 integer slot。它们仅作为
版本相关 diagnostics 保留，不能据此推断其他 Codex/App Server 版本的支持情况。

`--codex`还必须是显式absolute canonical path，不能由`PATH`隐式解析。其realpath必须在日常/当前Codex homes、实验OAuth profile、repository和output/work roots之外；独立副本的version与SHA-256仍必须exact等于上述pin。把日常`~/.codex`内部的launcher当作formal binary，即使hash相同也不合格。

`gpt-5.6-luna` 的本地coding tools还要求完整 standalone package 中与主程序相邻的 `codex-code-mode-host`。当前 Linux x86-64 companion SHA-256 pin为`ba0f620a1d242a7555750e96c30c4c03b8b89ec0d4cff987e21bcd79fa18a363`。只下载单文件 GitHub binary 会让模型仍能生成文本，却在每次工具调用前因host spawn失败；formal isolation现在会在OAuth与model turn之前拒绝缺失、权限不安全或hash不匹配的companion。

## Permission API detail in 0.149.0

当前安装版本拒绝旧的 `workspaceWrite.readOnlyAccess` 配置，并要求 named permission profile。KeynesPatch 的 controlled profile 不 `extends = ":read-only"`，因为该 parent 会给工作区外过宽的读权限；它从 `:minimal` 开始，只给：

- Codex binary 与明确 runtime paths：read；
- candidate worktree：write，但 `**/.env*` deny；
- common Git metadata：必要 read；
- network：disabled。

Thread/turn 同时传 `permissions` 和 `runtimeWorkspaceRoots`。升级 Codex 后，必须先用 sandbox read/write probes 重新验证 gold、`.env*`、base checkout 和 sibling worktree 的实际权限，再更新 pin。

Formal runtime还依赖两段式surface audit。Global batch/cell preflight在无`config.toml`状态运行；初始身份验证后，candidate gather窗口安装唯一frozen-base主checkout trust entry。每个`thread/start`都必须在`turn/start`前以live capability对实际loaded thread做thread-scoped config/system-skills/hooks/apps/plugins/MCP/instruction-source recheck，只允许该managed user origin；全部workers settle后精确删除config，才允许最终验证、patch与selection。目标model与effort只以verified booleans进入公开preflight；observable stream loss或trust安装/删除失败都会使cell durable abort。Runner先close/reap，并只在保留exact-owned residue identity时做一次cleanup retry；失败cell永不产生selection。升级App Server RPC、trust persistence或事件字段时，这个完整生命周期必须重新审计。

## Controlled-clean 与 factory-clean

这两个标签回答不同问题：

| Mode | 移除用户/机器自定义 | Packaged defaults | 扩展能力 | 用途 |
|---|---:|---:|---:|---|
| `factory-clean` | 是 | 保留并按产品默认 | 可随版本默认变化 | 产品兼容性诊断 |
| `controlled-clean-v1` | 是 | 仅保留必需内建行为并审计 | apps/plugins/hooks/MCP/web/memory/multi-agent 等显式关闭 | 正式因果对照 |

“原始 Codex”在可复现实验里不能意味着“继承当前账户上所有默认和插件”。本项目把 factory-clean 当作描述性诊断，把 controlled-clean 当作正式 runtime；vanilla 与 treatment 必须使用相同 controlled-clean policy。Codex `0.149.0`固定的6个packaged system skills只作为exact-pinned版本审计面，不是实验变量，也不参与研究解释；user/repo/custom skills和instruction-source注入全部拒绝。

## Upgrade policy

升级 Codex、model alias、App Server protocol 或 permission behavior 都是实验装置变更，不是普通 dependency bump。升级步骤：

1. 固定独立binary realpath、version、SHA-256 与生成的 protocol schema；
2. 重新审计global-clean → managed trust install → loaded-thread → exact cleanup的config生命周期，以及system-skills/hooks/apps/plugins/MCP、shell environment与transport-only proxy boundary；
3. 重新跑 workspace/gold/credential permission、profile alias 与 exclusive-lock tests；
4. 重新跑 primary、self-risk、action-only 的 dynamic barrier capability 与 winner-only
   action smoke；
5. 重新冻结 prompt/schema hashes、timeout 与 failure taxonomy；
6. 创建新的 runtime/protocol version，不能把新旧候选放进同一 pool 或效应估计。

`gpt-5.6-luna` 是 model alias；服务端 revision 若不可获得，至少记录 UTC 运行窗口、Codex pin、account class、model list hash 和所有 observable sampling/runtime 参数。不要假设订阅端 model 永远保持相同实现。

## OAuth is not an API relay

V5 调用链是：

```text
KeynesPatch -> local codex app-server -> Codex-managed ChatGPT OAuth -> OpenAI
```

仓库不交换 ChatGPT session、不能把订阅包装成 OpenAI-compatible endpoint，也不承诺 API-key Responses/Chat Completions 与订阅端 App Server 具有相同行为。OAuth 登录、refresh、policy 和 rate limits 均由 Codex/OpenAI 管理。

正式 V5 只接受单独 device login 的持久化实验 profile，禁止把日常 `~/.codex` 或当前交互式 `CODEX_HOME` 作为输入。Runtime 使用临时 `HOME`/XDG、持久 dedicated `CODEX_HOME`；campaign 对 profile 持有 whole-run exclusive `flock`，整批复用一个 App Server。non-empty lowercase `http_proxy`、`https_proxy` 只服务于 App Server transport，并从模型工具 shell 中删除。凭据与 proxy values 都不由 harness 读取、复制、哈希或记录。

Profile policy `dedicated-oauth-file-v2` / seal schema 3把一次成功wrapper device login标记为formal-eligible credential generation，并exact绑定Codex `0.149.0` packaged system-skills tree：private seal保存随机epoch，public evidence只保存epoch attestation与派生hash。`status`可以报告`acknowledged-existing` profile，但`preflight`、diagnostic和formal pilot都会拒绝它；`seal-existing`不能把已有凭据升级成formal evidence。Reauthentication在Codex启动前先撤销旧epoch的formal eligibility，只有credential metadata变化且finalize成功才签发新epoch；普通App Server refresh不改变epoch。本次 current-wire capability、SymPy smoke、较难 n=1 与 pytest n=4 campaigns 都使用同一个仓库外独立 profile；退出记录验证实验 threads/worktrees 清理，日常 Codex profile 未参与。

这些约束防止本机多个 KeynesPatch refresh writers 与日常 Codex 共享文件状态，但不是服务端 token 永不撤销的保证。旧 shared-auth smoke 后明确观察到 `401 token_revoked`；日志不能定位撤销触发者，因此只把旧认证方式标记为 retired，不把并发或某个进程写成已证明根因。

## Stage-local versus common runtime identity

每个serial/smoke/A–D root都必须exact匹配自己的frozen design。Serial预注册为turn timeout 900秒、physical concurrency 1；smoke与A–D预注册为1800秒、2。因此六阶段不会、也不应拥有相同scientific/formal ID。跨阶段compatibility只要求共同runtime投影以及tasks/base、grader、credential epoch、execution policy、protocol suite和pipeline一致；final consolidator同时加载六个roots并重验每一条direct-predecessor full chain。

## Historical v2 pin

2026-08-20/21 的 historical v2 使用：

```text
codex-cli 0.80.0
sha256 02087e201ce7dca519dc770bb61f8377ab1a1d01fe58ee76429c65230e185871
custom provider wire_api = "chat"
```

它连接 OpenAI-compatible Chat Completions gateway，并在 coding 过程中注入 marker/tool parameters。现代官方配置只列 Responses custom-provider wire API；不要把 Codex 0.149 直接替换到 legacy runner，也不要把 0.80 的 gateway 结果与 App Server v3 合并。

若要重放 v2，使用 `experiments/runtime.json` 的 legacy pin；V3/V4 的 frozen runtime
仍在 `experiments/oauth_runtime.json`。当前 V5 直接把同一 binary/model pins 写入公开
campaign evidence，并在每次 run 前重新审计 capability。各版本的协议、认证、实验单位
和可见 prompt 均不同，结果不得合并。
