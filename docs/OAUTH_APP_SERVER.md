# ChatGPT OAuth and Codex App Server

Status: **dedicated OAuth, serial, 4-turn smoke and Stage A screening PASS; Stage A gate stopped B–D**
Pinned target: complete Codex `0.149.0` package, `gpt-5.6-luna`, effort `max`; confirmatory benchmark no-go

## Authentication boundary

```text
KeynesPatch process --JSON-RPC/stdin--> local codex app-server --ChatGPT OAuth--> OpenAI
```

Codex owns OAuth login, refresh, request construction, policy enforcement and account limits. KeynesPatch 不把订阅认证变成 API key，不暴露 HTTP relay，也不把 ChatGPT OAuth 包装成 OpenAI-compatible endpoint。

用户必须为实验创建一个位于仓库、benchmark/output/work roots 和日常 Codex profile 之外的绝对路径。不要全局修改 `CODEX_HOME`；profile manager 只为它启动 Codex 官方 device-code flow：

```bash
export KP_CODEX_BIN=/absolute/independent/codex-0.149.0/bin/codex
test "${KP_CODEX_BIN#/}" != "$KP_CODEX_BIN"
test -x "$KP_CODEX_BIN"
test "$(realpath -- "$KP_CODEX_BIN")" = "$KP_CODEX_BIN"
export KP_OAUTH_PARENT=/absolute/private/directory/outside-the-repository
install -d -m 700 "$KP_OAUTH_PARENT"
test "$(stat -c %u "$KP_OAUTH_PARENT")" = "$(id -u)"
test "$(stat -c %a "$KP_OAUTH_PARENT")" = 700
export KP_OAUTH_PROFILE="$KP_OAUTH_PARENT/keynespatch-oauth"
export KP_CODEX_VERSION='codex-cli 0.149.0'
export KP_CODEX_SHA256=bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827

test -n "${http_proxy:-}" && test -n "${https_proxy:-}"
python -m runner.oauth_profile login \
  --profile "$KP_OAUTH_PROFILE" \
  --codex "$KP_CODEX_BIN" \
  --expected-codex-version "$KP_CODEX_VERSION" \
  --expected-codex-sha256 "$KP_CODEX_SHA256"
python -m runner.oauth_profile preflight --profile "$KP_OAUTH_PROFILE"

python -m runner.oauth_diagnostic \
  --oauth-profile "$KP_OAUTH_PROFILE" \
  --codex "$KP_CODEX_BIN" \
  --codex-version "$KP_CODEX_VERSION" \
  --codex-sha256 "$KP_CODEX_SHA256"
```

正式 runner 只接收 `--oauth-profile`。该独立目录直接成为持久化 `CODEX_HOME`；Codex 自己创建和刷新其中的普通 credential file。Isolation/harness 只检查目录与文件的 ownership、permission、type、link count 和与日常 profile 不重叠等 metadata，不打开 credential bytes、不复制、不哈希、不打印，也不把 private path 写入 public manifest。临时 `HOME`/XDG runtime 结束时会删除，独立 OAuth profile 不会删除，因此 refresh 写入可以保留。

`--codex` 必须是调用者显式给出的absolute canonical path，不得依赖`PATH`解析。其realpath必须位于日常和当前Codex homes、实验OAuth profile、repository、benchmark以及public/private output/work roots之外；version和SHA-256仍须同时pin。这样实验App Server既不执行日常Codex home中的binary，也不会让binary落入候选或artifact边界。当前环境使用的是独立的Codex `0.149.0`副本；文档不发布其机器路径。

正式binary必须来自完整 standalone package，而不是只含主程序的单文件asset。所有arms统一启用内置`code_mode`，并在App Server启动前验证相邻`codex-code-mode-host` companion的类型、owner/mode、可执行性和SHA-256。2026-08-23诊断证明：缺companion时Luna仍返回agent messages，但每次tool call在host spawn前失败；补齐同版本companion后，同一任务立即产生command/fileChange items、非空patch和通过的grader结果。Companion是tool transport，不是skill或number treatment。

当前profile policy为`dedicated-oauth-file-v2`，seal schema为3；schema 3把Codex `0.149.0`固定的packaged system-skills tree纳入profile完整性审计。它区分两种provenance：

- `device-login-wrapper`：只有wrapper启动的device flow成功、credential metadata确实变化且final seal写入成功后，才签发新的private random UUID4 epoch并成为formal eligible；
- `acknowledged-existing`：`seal-existing --acknowledge-existing-credentials`只承认一个既有login，epoch为空，仅可做status/迁移诊断，不能通过formal preflight、diagnostic或pilot。

Public profile manifest不包含raw epoch或profile UUID，只包含`credential_generation.epoch_attested`和可用时的epoch hash；formal execution再派生credential-epoch binding hash。`status`可显示上述nonformal状态，而`preflight`要求formal eligible。正式reauthentication使用`login --reauthenticate-dedicated-profile`：在Codex子进程启动前先把旧seal降级为`acknowledged-existing`并清空epoch；nonzero exit、crash、未改变metadata的伪成功或finalize失败都不会留下stale formal generation。只有成功login才签发不同epoch，旧partial run因binding不匹配而被拒绝。普通App Server refresh不走reauth路径，epoch保持不变。

日常 `~/.codex`、当前交互式 `CODEX_HOME`、它们的 ancestor/descendant/symlink/hardlink aliases，以及与 repository、benchmark、public output 或 private work root 重叠的 profile 都 fail closed。一个 profile 由 pilot 持有覆盖整批运行的 non-blocking exclusive `flock`；整批只启动一个 App Server，所有 cells/candidates 共享它。候选并发发生在独立 thread/turn 中，不会创建多个 refresh-writer 进程。

当前独立`formal-v2` profile已通过wrapper device login，满足policy v2 / schema 3并具有attested credential epoch。2026-08-23的zero-model-turn diagnostic已PASS：它执行一次显式refresh，验证ChatGPT account type、`gpt-5.6-luna:max` catalog capability、credential identity连续性、两个lowercase proxy channels以及App Server在释放lease前完成close/reap。诊断后profile contamination count为0且`config.toml` absent。该诊断没有`turn/start`、没有模型输出，也没有模型token；它不能替代serial coding gate。

当前环境要求 non-empty lowercase `http_proxy` 与 `https_proxy`。它们只进入 Codex App Server 的 transport process；isolation 生成给模型工具的 shell environment 时明确删除这两个变量。Proxy values 不进入 manifest、日志或模型上下文，uppercase/其他 proxy variables 也不会继承。

正式 coding smoke 前先运行 `runner.oauth_diagnostic`。它不启动模型 turn，而是在同一独占 lease 中用一个 App Server 恰好执行一次显式 refresh，随后验证 ChatGPT account、`gpt-5.6-luna:max` catalog capability、credential inode/Codex pin 连续性和进程完全退出。公开结果只包含安全的布尔值、计数与 hash。

官方接口说明：

- [Codex App Server](https://developers.openai.com/codex/app-server)
- [Codex configuration reference](https://developers.openai.com/codex/config-reference)
- [GPT-5.6 Luna model](https://developers.openai.com/api/docs/models/gpt-5.6-luna)

## Same-turn request flow

每个候选只有一个 fresh ephemeral thread 和一个 turn：

```text
thread/start
  model=gpt-5.6-luna
  provider=openai
  cwd=<candidate worktree>
  approval=never
  permissions=keynespatch

loaded-thread surface audit             # mandatory before task delivery
  exact candidate cwd + thread-scoped apps/MCP

turn/start
  input=<task>                      # vanilla / primary bytes identical
  outputSchema=<summary, number>    # primary/self-risk only

item/completed: userMessage
[optional item/completed: reasoning]          # text is not persisted
[optional item/completed: commandExecution]   # command/output is not persisted
[optional item/completed: fileChange]
[... zero or more model/tool loops ...]
item/completed: agentMessage        # final JSON for structured arms
turn/completed
thread/tokenUsage/updated
```

Harness 不在 coding 完成后再发 probe，不创建 fork，不把 number 放进后续 history。Thread 是 ephemeral，完成后不会作为另一个实验的 source，也不会携带上一候选的猜测。Primary task text与 vanilla 完全相同；schema 是单独的 `turn/start.outputSchema` field。Self-risk 才追加只含 failure-probability 定义、端点与“不解释 number”的最小 suffix；它不重复 tools、validation、summary 或 structured-output 指令。

## Why tools do not conflict with four candidates

`outputSchema` 是terminal final assistant message的contract，不是function tool，也不会向shell/patch schema加字段。App Server的tool calls/results是turn中独立items：模型可以调用任意次允许的工具，也可以在不需要时调用零次；若出现，全部必须早于最后的ordered JSON。Gate验证顺序与telemetry完整性，不要求为了实验制造工具activity或非空patch。

Filesystem safety不由 thread ID 提供。每个 candidate 必须有独立 detached worktree 和唯一 `cwd`；相同或嵌套 writable roots在启动前被拒绝。所有 candidates共享 pilot 唯一的 clean App Server，但 thread、runtime workspace root 和 patch export各自隔离；physical concurrency 由 semaphore限制。每个 trial/cell 仍执行自己的 workspace-sensitive preflight。

## Clean runtime construction

`controlled-clean-v1` 使用：

- 临时 `HOME` 与 XDG cache/config/data/state roots；
- 独立、持久化的 `CODEX_HOME`；
- closed child environment；
- transport-only lowercase `http_proxy` / `https_proxy`；
- strict App Server args/config overrides；
- named `keynespatch` permission profile。

它显式关闭 apps、plugins、hooks、MCP、web search、memories、multi-agent、remote/custom skills、login shell 和 update/feedback/analytics paths。没有 custom model provider、base instructions、developer instructions、personality 或 dynamic tools。候选网络关闭，只能写自己的 runtime workspace root；`.env*` deny。

Codex `0.149.0` packaged defaults中存在固定的6个system skills。它们是原版Codex发行包的组成：batch/cell preflight对inventory/tree做exact pin，每个`thread/start`再复核同一inventory。Audit能证明“存在、版本固定、所有arms相同”，但不能证明Codex没有把其能力清单放入默认developer context；harness既不额外注入，也不指定使用某个system skill。它们不是实验变量，也不用于解释number、trajectory或grader结果；任何user、repo、remote或custom skill都被拒绝。Loaded-thread同时重新审计config、hooks、plugins，并以thread ID审计apps/MCP和空instruction sources。这里的“clean”表示没有账户、机器或仓库定制影响，不表示人为删除目标Codex版本自带的packaged files。

## Managed project trust lifecycle

Codex `0.149.0` 在`thread/start`时会把尚未信任的project写进`CODEX_HOME/config.toml`。Formal runtime不把这个产品兼容性行为留成常驻用户配置，而是使用绑定到当前profile lease和frozen base主checkout的单次capability：

```text
App Server initialized; config.toml absent
  -> global batch/cell preflight remains clean
  -> initial credential + execution-identity verification
  -> atomically install one exact trusted-project entry for the main checkout
  -> gather all candidate workers
       thread/start
       loaded-thread audit accepts exactly that one live user origin
       turn/start and trajectory settlement
  -> all workers settled
  -> exact identity/content verification and unlink of config.toml
  -> final identity/evidence verification
  -> patch export, selection, grading and persistence
```

Candidate worktrees是linked worktrees；trust key必须是拥有common Git metadata的frozen base**主checkout**，不能是某个candidate cwd、任意ancestor或调用者临时换入的path。Config只允许一个`projects.<main-checkout>.trust_level = "trusted"`语义entry；global preflight要求文件不存在，loaded-thread audit则必须同时拿到live capability并看到exactly one user layer/origin。公开evidence只保留count、verified booleans和policy hash，不保存project或profile path，也不保存raw config。

Controller只在candidate gather期间激活。所有workers无论成功、失败或取消都先settle，才允许删除；删除后才可进入patch/selector边界。安装、内容/身份校验或删除失败会永久poison该controller和整个cell：runner进入durable-abort路径，先关闭并reap App Server；若controller保留了可exact证明的文件descriptor/identity，再做一次cleanup retry，随后发布path-free aborted evidence。Retry只用于恢复profile洁净状态，不会把失败cell恢复为completed；该cell没有selection、grade、analysis或retention，也不会继续下一个cell。未知或非exact残留不能被猜测性删除。

## Fail-closed preflight result

2026-08-22 在退役 shared-auth runtime 上完成的真实 clean-surface preflight：

| Surface | Result |
|---|---:|
| config active origins | session flags only |
| system skills | 6, exact pinned hash |
| instruction sources | 0 |
| hooks | 0 |
| apps / callable apps | 0 / 0 |
| plugins | 0 |
| MCP servers | 0 |
| account RPC | available |
| model catalog RPC | available |

Formal batch/cell global preflight在即将用于候选的同一个App Server session中、且managed `config.toml`尚不存在时执行`account/read(refreshToken=true)`，再验证ChatGPT登录和target model/effort。`preflight.json`只保留counts/scopes/name hashes和target model/effort verified booleans，不保留目标名、配置values、skill descriptions、account details或paths。每条candidate trajectory另保留`thread_surface_verified`、managed-trust policy hash与sanitized counts/hashes/booleans，不保留thread ID、名字、路径或raw surface。未知RPC shape、额外source/extension或pin mismatch会在task发送前中止。2026-08-23 serial、smoke与Stage A已经在真实candidate threads上重复通过loaded-thread audit和trust安装/删除窗口。

## Token usage and event capture

Trajectory 只在 `turn/completed` 后接受成功结果。Token collector要求匹配当前hashed thread/turn的`thread/tokenUsage/updated` event；若早期tool-loop usage已到达，会留一个200 ms bounded grace，再选累计`totalTokens`最大的event，并保存各event的纯数字counters。Client持续检查observable stream integrity；通知流丢失不能被解释为“没有工具”，而会fail closed并触发cell-level durable abort。

保存item type sequence/count和tool status count，用于在确有工具activity时证明其发生在final message前；零工具activity本身是合法观测。不保存reasoning text、command、tool arguments/output、raw summary、prompt text、OAuth或private path。Thread/turn raw IDs不会进入public artifact，只在最靠近client的层内用于event matching；sanitized trajectory最多保存不可逆hash，public pilot进一步删除它们。

## Output schema boundary

Structured arms的 final message为：

```json
{"summary":"Implemented the requested fix; targeted tests pass.","number":321}
```

Schema可以阻止普通final prose出现在JSON外，因此`summary`保留常规交付信息。它不阻止turn前面实际发生的commentary/reasoning/tool items，也不要求这些items必须存在。Field order是serialization contract，不证明model内部最后一刻才决定number；能证明的只有protocol observation order：任何已观测工具items都completed在最终structured `agentMessage`之前。

## Current smoke status

2026-08-23 complete-package runtime的正式 serial为1/1 complete且grader PASS；后续4-turn smoke的vanilla、2×primary和self-risk为4/4 complete、4/4 non-empty patch、4/4 grader PASS。Stage A在同一credential epoch和单App Server policy下完成16/16候选，physical concurrency上限2，没有token refresh、profile contamination或tool-host failure。Stage A因selector disagreement为0且16/16 resolved而按scientific gate停止B–D；这不是OAuth或transport失败。

在此之前的shared-auth symlink runtime曾出现`turn_completion` timeout与随后`401 token_revoked`，但日志不能证明撤销触发者；它只作为退役历史。2026-08-23另一次诊断发现单文件Codex副本缺少`codex-code-mode-host`，导致工具调用前失败。该问题与OAuth、schema和skills无关，现已由complete-package pin和pre-model fail-closed check消除。

当前本机隔离证明harness不会读写日常Codex认证，并将整个batch限制为一个实验refresh writer；它仍不能保证OpenAI服务端永不撤销独立token。服务端撤销应继续单独记录为transport failure。

仓库中两个早期 OAuth artifacts 属于退役的 diagnostic designs：

- fresh empty transport-probe threads 返回 `[0,0,0,0]`；
- tool trajectory后从 fork elicitation返回 `[12,12,12,12]`，复制了显著的 byte count。

它们说明旧 schema/fork transport曾工作，并揭示 numeric anchoring；它们没有验证现在的 one-turn coding + schema 流程。详见 [SMOKE](SMOKE.md)。

## Reproduction safety checklist

- 首次复现时用 `runner.oauth_profile login/preflight --profile <absolute-path>` 单独登录，并确认policy v2 / schema 3、formal eligible和epoch attested；不要用diagnostic-only `seal-existing`替代正式login，也不要复用、复制、链接或上传日常Codex凭据；
- 为`--codex`提供独立absolute canonical path，确认其realpath位于日常/当前Codex homes、实验profile、repository和output/work roots之外；不要依赖`PATH`解析日常binary；
- 确认 lowercase `http_proxy`、`https_proxy` 非空，并只作为 transport channel；
- 确认 profile 位于 repository、benchmark、output/work roots 和日常 Codex profile 之外；
- 整批保持一个 exclusive profile lease 和一个 App Server；锁冲突立即失败，不启动第二个认证进程；
- 对 Codex binary同时 pin version 和 SHA-256；
- 用 sanitized base，而不是含 gold history 的 source repo；
- 不把 benchmark harness、`.env` 或 OAuth profile 设为 workspace root或额外 read root；
- 每个run先在无`config.toml`状态执行batch/cell clean preflight和初始身份验证；只在candidate gather窗口安装唯一主checkout trust，逐thread完成loaded audit，全部settle后精确删除；
- trust安装/删除失败时只允许durable abort、App Server close/reap和一次exact cleanup retry，不允许selection或继续后续cell；
- vanilla绝不发送 output schema；
- primary/self-risk分别生成 independent candidate pools；
- 不得绕过当前Stage A gate启动B–D；下一次repository-scale或更难benchmark必须另行冻结manifest与screening gate；
- 不把 App Server包装为第三方中转服务。
