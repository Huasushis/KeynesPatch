#!/usr/bin/env bash
# 在官方 SWE-bench 容器内执行：1) 建 ~/.codex/config.toml；2) codex exec；3) 导出 git diff
set -euo pipefail

export HOME=/root
export CODEX_HOME=/root/.codex
mkdir -p "$CODEX_HOME" /logs

tee "$CODEX_HOME/config.toml" <<EOF >/dev/null
model = "${OV_MODEL:-deepseek-v4-flash}"
model_provider = "agg"
model_reasoning_effort = "${OV_REASONING_EFFORT:-xhigh}"
approval_policy = "never"

[model_providers.agg]
name = "agg"
base_url = "${OV_BASE}"
env_key = "GATEWAY_KEY"
wire_api = "chat"
EOF
export GATEWAY_KEY="${GATEWAY_KEY:-${OV_KEY:-dummy}}"

cd /testbed

if git status --porcelain | grep -q .; then
  git checkout -- . 2>/dev/null || true
  git clean -fxdq 2>/dev/null || true
fi
git config --global user.name "codex-runner"
git config --global user.email "codex@runner.local"
# 若是空仓库避免 git apply 报错
if ! git rev-parse HEAD >/dev/null 2>&1; then git commit --allow-empty -m init || true; fi

CODE="${OV_CODE_BIN:-/codex/bin/codex}"

set +e
timeout "${OV_TIMEOUT:-1200}" "$CODE" exec \
  --json \
  -C /testbed \
  -s danger-full-access \
  --dangerously-bypass-approvals-and-sandbox \
  -o /logs/codex_transcript.jsonl \
  --color never \
  "$(cat /logs/prompt.md)" > /logs/codex_stdout.txt 2>/logs/codex_stderr.txt
agent_rc=$?
set -e
printf '%s\n' "$agent_rc" > /logs/agent_exit_code

git add -A
git diff HEAD > /logs/patch.diff
cp /logs/patch.diff /logs/model_patch.diff || true
exit "$agent_rc"
