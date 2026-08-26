.DEFAULT_GOAL := help

PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python)
KP_TASKS ?= work/benchmarks/quixbugs-tasks.json
KP_BASE_REPO ?= work/benchmarks/quixbugs-sanitized
KP_SERIAL_OUTPUT ?= work/runs-v3/quixbugs-serial-smoke
KP_SMOKE_OUTPUT ?= work/runs-v3/quixbugs-smoke
KP_STAGE_A_OUTPUT ?= work/runs-v3/quixbugs-stage-a
KP_STAGE_B_OUTPUT ?= work/runs-v3/quixbugs-stage-b
KP_STAGE_C_OUTPUT ?= work/runs-v3/quixbugs-stage-c
KP_STAGE_D_OUTPUT ?= work/runs-v3/quixbugs-stage-d
KP_CONSOLIDATED_OUTPUT ?= work/runs-v3/quixbugs-full-chain-consolidated.json
KP_V4_MANIFEST ?= experiments/v4_exploratory_campaign.json
KP_V4_TASKS ?= work/benchmarks/quixbugs-difficulty-tasks.json
KP_V4_BASE_REPO ?= work/benchmarks/quixbugs-difficulty-v1
KP_V4_OUTPUT ?= work/runs-v4/reproduction-campaign
KP_V5_BASE_REPO ?= work/swebench-bases/sympy-24066
KP_V5_TASKS ?= work/swebench-bases/sympy-24066.tasks.json
KP_V5_TASK_ID ?= sympy__sympy-24066
KP_V5_OUTPUT ?= work/runs-v5/manual-v5-campaign
KP_V5_CAPABILITY_OUTPUT ?= work/runs-v5/manual-v5-capability
KP_V5_RUNS_ROOT ?= work/runs-v5
KP_V5_ANALYSIS_OUTPUT ?= work/v5-swebench-screening.json
KP_V5_SEQUENCE_CAPABILITY ?= work/runs-v5/dynamic-capability-20260824-v5-sequence-v2/v5-capability.json
KP_V5_SEQUENCE_SMOKE ?= work/runs-v5/swe-sympy-24066-sequence-v2-primary-minimum-n1-smoke/v5-campaign.json
KP_V5_SEQUENCE_ANALYSIS_OUTPUT ?= work/v5-sequence-v2-smoke.json
KP_V5_BASELINE_OUTPUT ?= work/v5-empty-patch-baseline.json
KP_V5_BASES_ROOT ?= work/swebench-bases
KP_V5_RELEASE_GATE ?= artifacts/v5_sequence_v2_smoke_2026-08-24.json
KP_V5_HARDER_ANALYSIS_OUTPUT ?= work/v5-harder-screen.json
KP_V5_PRIOR_HARDER_ARTIFACT ?= artifacts/v5_harder_screen_2026-08-24.json
KP_V5_EXTENSION_ANALYSIS_OUTPUT ?= work/v5-multitask-controls-extension.json
KP_V5_FULL_MATRIX_PARENT ?= artifacts/v5_multitask_controls_extension_2026-08-24.json
KP_V5_FULL_MATRIX_OUTPUT ?= work/v5-full-matrix.json
KP_V5_BENCHMARK ?= swebench-lite
KP_V5_PROTOCOL ?= primary
KP_V5_POLICY ?= minimum
KP_V5_WIDTH ?= 4
KP_V5_MAXIMUM ?= 1000
KP_V5_MAX_STEPS ?= 10
KP_V5_PHYSICAL_CONCURRENCY ?= 2
KP_V5_GRADE_TIMEOUT ?= 600
KP_V6_OUTPUT ?= work/runs-v6/manual-strategic-campaign
KP_V6_POLICY ?= beauty
KP_V6_WIDTH ?= 4
KP_V6_MAXIMUM ?= 1000
KP_V6_MAX_STEPS ?= 10
KP_V6_RULE_SCHEDULE ?= lower-only
KP_V6_BEAUTY_SMOKE ?= work/runs-v6/smoke2-gcd-strategic-beauty-n4-20260825/v6-campaign.json
KP_V6_MINIMUM_SMOKE ?= work/runs-v6/smoke2-gcd-strategic-minimum-n4-20260825/v6-campaign.json
KP_V6_SMOKE_ANALYSIS_OUTPUT ?= work/v6-strategic-smoke-recomputed.json
KP_V6_REPEATED_BASE_REPO ?= work/benchmarks/quixbugs-sanitized-v2
KP_V6_REPEATED_OUTPUT ?= work/runs-v6/manual-repeated-guess-smoke
KP_V6_REPEATED_ARTIFACT ?= work/v6-repeated-guess-smoke.json
KP_V6_REPEATED_ROUNDS ?= 6
KP_V6_REPEATED_RULE_SCHEDULE ?= lower-only
KP_V6_BENCHMARK_MANIFEST ?= experiments/v6_swebench_8task_full_comparison.json
KP_V6_BENCHMARK_OUTPUT ?= work/runs-v6/swebench-8task-full-comparison-20260825
KP_V6_BENCHMARK_ARTIFACT ?= work/v6-swebench-8task-full-comparison.json
KP_V6_BENCHMARK_RUN_DATE ?= 2026-08-25

.PHONY: help install install-experiment test lint \
	v5-prepare-swebench v5-baseline v5-capability v5-campaign v5-analysis \
	v5-sequence-analysis v5-harder-analysis v5-extension-analysis v5-full-matrix-analysis \
	v6-campaign v6-smoke-analysis v6-repeated-guess-smoke \
	v6-benchmark v6-benchmark-analysis \
	v3-plan v3-status v3-diagnostic v3-serial-smoke v3-smoke \
	v3-stage-a v3-stage-b v3-stage-c v3-stage-d v3-consolidate \
	v4-campaign require-v4-inputs require-v4-runtime require-v5-inputs require-v5-runtime \
	require-codex-bin require-codex-pins require-v3-inputs require-oauth-profile require-v3-identity \
	require-v3-runtime require-serial-output require-smoke-output require-stage-a-output \
	require-stage-b-output require-stage-c-output require-stage-outputs \
	legacy-v2-tasks legacy-v2-check-tasks legacy-v2-preflight legacy-v2-gateway \
	legacy-v2-report legacy-v2-telemetry

help:
	@echo "Current strategic protocol: v6-campaign (KP_V6_POLICY=beauty or minimum)"
	@echo "Strategic smoke analysis: v6-smoke-analysis"
	@echo "No-task repeated history diagnostic: v6-repeated-guess-smoke"
	@echo "Frozen 8-task comparison: v6-benchmark v6-benchmark-analysis"
	@echo "Current V5: v5-prepare-swebench v5-baseline v5-capability v5-campaign"
	@echo "Current V5 analysis: v5-sequence-analysis v5-harder-analysis v5-extension-analysis v5-full-matrix-analysis"
	@echo "Pre-hardening V5 aggregate: v5-analysis"
	@echo "Historical V3: v3-plan v3-status v3-diagnostic v3-serial-smoke v3-smoke"
	@echo "Historical V3 gates: v3-stage-a v3-stage-b v3-stage-c v3-stage-d v3-consolidate"
	@echo "Historical V4: v4-campaign"
	@echo "Development: install install-experiment test lint"
	@echo "Historical v2 targets are prefixed legacy-v2-; they are not current evidence."

install:
	$(PYTHON) -m pip install -e '.[dev]'

install-experiment:
	$(PYTHON) -m pip install -e '.[dev,experiment]'

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m ruff check .

require-codex-bin:
	@test -n "$(KP_CODEX_BIN)" || { echo "missing required variable: KP_CODEX_BIN" >&2; exit 2; }

require-codex-pins: require-codex-bin
	@test -n "$(KP_CODEX_VERSION)" || { echo "missing required variable: KP_CODEX_VERSION" >&2; exit 2; }
	@test -n "$(KP_CODEX_SHA256)" || { echo "missing required variable: KP_CODEX_SHA256" >&2; exit 2; }

require-v3-inputs:
	@test -f "$(KP_TASKS)" || { echo "missing frozen task file; set KP_TASKS" >&2; exit 2; }
	@test -d "$(KP_BASE_REPO)" || { echo "missing sanitized base repository; set KP_BASE_REPO" >&2; exit 2; }

require-oauth-profile:
	@test -n "$(KP_OAUTH_PROFILE)" || { echo "missing required variable: KP_OAUTH_PROFILE" >&2; exit 2; }

require-v3-identity: require-codex-pins require-oauth-profile
	@test -n "$${http_proxy:-}" || { echo "missing required lowercase transport variable: http_proxy" >&2; exit 2; }
	@test -n "$${https_proxy:-}" || { echo "missing required lowercase transport variable: https_proxy" >&2; exit 2; }

require-v3-runtime: require-v3-identity require-v3-inputs

require-v4-inputs:
	@test -f "$(KP_V4_MANIFEST)" || { echo "missing v4 campaign manifest" >&2; exit 2; }
	@test -f "$(KP_V4_TASKS)" || { echo "missing frozen v4 task file; set KP_V4_TASKS" >&2; exit 2; }
	@test -d "$(KP_V4_BASE_REPO)" || { echo "missing sanitized v4 base repository; set KP_V4_BASE_REPO" >&2; exit 2; }

require-v4-runtime: require-codex-bin require-oauth-profile require-v4-inputs
	@test -n "$${http_proxy:-}" || { echo "missing required lowercase transport variable: http_proxy" >&2; exit 2; }
	@test -n "$${https_proxy:-}" || { echo "missing required lowercase transport variable: https_proxy" >&2; exit 2; }

require-v5-inputs:
	@test -f "$(KP_V5_TASKS)" || { echo "missing frozen V5 task file; set KP_V5_TASKS" >&2; exit 2; }
	@test -d "$(KP_V5_BASE_REPO)" || { echo "missing V5 base repository; set KP_V5_BASE_REPO" >&2; exit 2; }

require-v5-runtime: require-codex-bin require-oauth-profile require-v5-inputs
	@test -n "$${http_proxy:-}" || { echo "missing required lowercase transport variable: http_proxy" >&2; exit 2; }
	@test -n "$${https_proxy:-}" || { echo "missing required lowercase transport variable: https_proxy" >&2; exit 2; }

v5-prepare-swebench:
	@test -n "$(KP_V5_TASK_ID)" || { echo "missing KP_V5_TASK_ID" >&2; exit 2; }
	@$(PYTHON) -m runner.swebench prepare \
		--instance-id "$(KP_V5_TASK_ID)" \
		--destination "$(KP_V5_BASE_REPO)" \
		--tasks-output "$(KP_V5_TASKS)"

v5-baseline:
	@test -f "$(KP_V5_TASKS)" || { echo "missing frozen V5 task file; set KP_V5_TASKS" >&2; exit 2; }
	@test ! -e "$(KP_V5_BASELINE_OUTPUT)" || { echo "baseline output already exists; set a fresh KP_V5_BASELINE_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.swebench baseline \
		--tasks "$(KP_V5_TASKS)" \
		--output "$(KP_V5_BASELINE_OUTPUT)" \
		--timeout "$(KP_V5_GRADE_TIMEOUT)"

v5-capability: require-v5-runtime
	@$(PYTHON) -m runner.v5_capability \
		--base-repo "$(KP_V5_BASE_REPO)" \
		--output-dir "$(KP_V5_CAPABILITY_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)"

v5-campaign: require-v5-runtime
	@$(PYTHON) -m runner.v5_campaign \
		--benchmark "$(KP_V5_BENCHMARK)" \
		--base-repo "$(KP_V5_BASE_REPO)" \
		--tasks "$(KP_V5_TASKS)" \
		--task-id "$(KP_V5_TASK_ID)" \
		--output-dir "$(KP_V5_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--protocol "$(KP_V5_PROTOCOL)" \
		--policy "$(KP_V5_POLICY)" \
		--width "$(KP_V5_WIDTH)" \
		--maximum "$(KP_V5_MAXIMUM)" \
		--max-steps "$(KP_V5_MAX_STEPS)" \
		--physical-concurrency "$(KP_V5_PHYSICAL_CONCURRENCY)" \
		--grade-timeout "$(KP_V5_GRADE_TIMEOUT)"

v6-campaign: require-v5-runtime
	@$(PYTHON) -m runner.v5_campaign \
		--benchmark "$(KP_V5_BENCHMARK)" \
		--base-repo "$(KP_V5_BASE_REPO)" \
		--tasks "$(KP_V5_TASKS)" \
		--task-id "$(KP_V5_TASK_ID)" \
		--output-dir "$(KP_V6_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--protocol strategic \
		--policy "$(KP_V6_POLICY)" \
		--width "$(KP_V6_WIDTH)" \
		--maximum "$(KP_V6_MAXIMUM)" \
		--max-steps "$(KP_V6_MAX_STEPS)" \
		--physical-concurrency "$(KP_V5_PHYSICAL_CONCURRENCY)" \
		--strategic-rule-schedule "$(KP_V6_RULE_SCHEDULE)" \
		--grade-timeout "$(KP_V5_GRADE_TIMEOUT)"

v6-smoke-analysis:
	@test -f "$(KP_V6_BEAUTY_SMOKE)" || { echo "missing V6 beauty smoke" >&2; exit 2; }
	@test -f "$(KP_V6_MINIMUM_SMOKE)" || { echo "missing V6 minimum smoke" >&2; exit 2; }
	@test ! -e "$(KP_V6_SMOKE_ANALYSIS_OUTPUT)" || { echo "V6 analysis output already exists" >&2; exit 2; }
	@$(PYTHON) -m runner.v6_smoke_analysis \
		--beauty "$(KP_V6_BEAUTY_SMOKE)" \
		--minimum "$(KP_V6_MINIMUM_SMOKE)" \
		--run-date 2026-08-25 \
		--strategic-rule-schedule "$(KP_V6_RULE_SCHEDULE)" \
		--output "$(KP_V6_SMOKE_ANALYSIS_OUTPUT)"

v6-repeated-guess-smoke: require-codex-pins require-oauth-profile
	@test -d "$(KP_V6_REPEATED_BASE_REPO)" || { echo "missing repeated-smoke base repository" >&2; exit 2; }
	@test -n "$${http_proxy:-}" || { echo "missing required lowercase transport variable: http_proxy" >&2; exit 2; }
	@test -n "$${https_proxy:-}" || { echo "missing required lowercase transport variable: https_proxy" >&2; exit 2; }
	@test ! -e "$(KP_V6_REPEATED_ARTIFACT)" || { echo "repeated-smoke artifact already exists" >&2; exit 2; }
	@$(PYTHON) -m runner.v6_repeated_guess_smoke \
		--base-repo "$(KP_V6_REPEATED_BASE_REPO)" \
		--output-dir "$(KP_V6_REPEATED_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--artifact "$(KP_V6_REPEATED_ARTIFACT)" \
		--rounds "$(KP_V6_REPEATED_ROUNDS)" \
		--maximum 1000 \
		--rule-schedule "$(KP_V6_REPEATED_RULE_SCHEDULE)" \
		--physical-concurrency 2

v6-benchmark: require-codex-bin require-oauth-profile
	@test -f "$(KP_V6_BENCHMARK_MANIFEST)" || { echo "missing frozen V6 benchmark manifest" >&2; exit 2; }
	@test -n "$${http_proxy:-}" || { echo "missing required lowercase transport variable: http_proxy" >&2; exit 2; }
	@test -n "$${https_proxy:-}" || { echo "missing required lowercase transport variable: https_proxy" >&2; exit 2; }
	@$(PYTHON) -m runner.v6_benchmark \
		--manifest "$(KP_V6_BENCHMARK_MANIFEST)" \
		--output-dir "$(KP_V6_BENCHMARK_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)"

v6-benchmark-analysis:
	@test -f "$(KP_V6_BENCHMARK_MANIFEST)" || { echo "missing frozen V6 benchmark manifest" >&2; exit 2; }
	@test -f "$(KP_V6_BENCHMARK_OUTPUT)/index.json" || { echo "V6 benchmark is not complete" >&2; exit 2; }
	@test ! -e "$(KP_V6_BENCHMARK_ARTIFACT)" || { echo "V6 analysis output already exists" >&2; exit 2; }
	@$(PYTHON) -m runner.v6_benchmark_analysis \
		--manifest "$(KP_V6_BENCHMARK_MANIFEST)" \
		--runs-root "$(KP_V6_BENCHMARK_OUTPUT)" \
		--run-date "$(KP_V6_BENCHMARK_RUN_DATE)" \
		--output "$(KP_V6_BENCHMARK_ARTIFACT)"

v5-analysis:
	@test ! -e "$(KP_V5_ANALYSIS_OUTPUT)" || { echo "analysis output already exists; set a fresh KP_V5_ANALYSIS_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.v5_analysis \
		--runs-root "$(KP_V5_RUNS_ROOT)" \
		--output "$(KP_V5_ANALYSIS_OUTPUT)"

v5-sequence-analysis:
	@test -f "$(KP_V5_SEQUENCE_CAPABILITY)" || { echo "missing sequence capability source" >&2; exit 2; }
	@test -f "$(KP_V5_SEQUENCE_SMOKE)" || { echo "missing sequence smoke source" >&2; exit 2; }
	@test ! -e "$(KP_V5_SEQUENCE_ANALYSIS_OUTPUT)" || { echo "analysis output already exists; set a fresh KP_V5_SEQUENCE_ANALYSIS_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.v5_analysis \
		--sequence-capability "$(KP_V5_SEQUENCE_CAPABILITY)" \
		--sequence-smoke "$(KP_V5_SEQUENCE_SMOKE)" \
		--output "$(KP_V5_SEQUENCE_ANALYSIS_OUTPUT)"

v5-harder-analysis:
	@test -d "$(KP_V5_RUNS_ROOT)" || { echo "missing V5 runs root" >&2; exit 2; }
	@test -d "$(KP_V5_BASES_ROOT)" || { echo "missing V5 bases root" >&2; exit 2; }
	@test -f "$(KP_V5_RELEASE_GATE)" || { echo "missing V5 release gate artifact" >&2; exit 2; }
	@test ! -e "$(KP_V5_HARDER_ANALYSIS_OUTPUT)" || { echo "analysis output already exists; set a fresh KP_V5_HARDER_ANALYSIS_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.v5_harder_analysis \
		--runs-root "$(KP_V5_RUNS_ROOT)" \
		--bases-root "$(KP_V5_BASES_ROOT)" \
		--release-gate "$(KP_V5_RELEASE_GATE)" \
		--experiments-root experiments \
		--output "$(KP_V5_HARDER_ANALYSIS_OUTPUT)"

v5-extension-analysis:
	@test -d "$(KP_V5_RUNS_ROOT)" || { echo "missing V5 runs root" >&2; exit 2; }
	@test -d "$(KP_V5_BASES_ROOT)" || { echo "missing V5 bases root" >&2; exit 2; }
	@test -f "$(KP_V5_PRIOR_HARDER_ARTIFACT)" || { echo "missing prior V5 harder artifact" >&2; exit 2; }
	@test ! -e "$(KP_V5_EXTENSION_ANALYSIS_OUTPUT)" || { echo "analysis output already exists; set a fresh KP_V5_EXTENSION_ANALYSIS_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.v5_extension_analysis \
		--runs-root "$(KP_V5_RUNS_ROOT)" \
		--bases-root "$(KP_V5_BASES_ROOT)" \
		--experiments-root experiments \
		--prior-artifact "$(KP_V5_PRIOR_HARDER_ARTIFACT)" \
		--output "$(KP_V5_EXTENSION_ANALYSIS_OUTPUT)"

v5-full-matrix-analysis:
	@test -d "$(KP_V5_RUNS_ROOT)" || { echo "missing V5 runs root" >&2; exit 2; }
	@test -d "$(KP_V5_BASES_ROOT)" || { echo "missing V5 bases root" >&2; exit 2; }
	@test -f "$(KP_V5_FULL_MATRIX_PARENT)" || { echo "missing full-matrix parent artifact" >&2; exit 2; }
	@test ! -e "$(KP_V5_FULL_MATRIX_OUTPUT)" || { echo "analysis output already exists; set a fresh KP_V5_FULL_MATRIX_OUTPUT" >&2; exit 2; }
	@$(PYTHON) -m runner.v5_full_matrix_analysis \
		--runs-root "$(KP_V5_RUNS_ROOT)" \
		--bases-root "$(KP_V5_BASES_ROOT)" \
		--experiments-root experiments \
		--parent-artifact "$(KP_V5_FULL_MATRIX_PARENT)" \
		--output "$(KP_V5_FULL_MATRIX_OUTPUT)"

require-serial-output:
	@test -f "$(KP_SERIAL_OUTPUT)/index.json" || { echo "v3-smoke requires a finalized serial output" >&2; exit 2; }

require-smoke-output:
	@test -f "$(KP_SMOKE_OUTPUT)/index.json" || { echo "v3-stage-a requires a finalized smoke output" >&2; exit 2; }

require-stage-a-output:
	@test -f "$(KP_STAGE_A_OUTPUT)/index.json" || { echo "Stage B requires a finalized Stage A output" >&2; exit 2; }

require-stage-b-output:
	@test -f "$(KP_STAGE_B_OUTPUT)/index.json" || { echo "Stage C requires a finalized Stage B index" >&2; exit 2; }

require-stage-c-output:
	@test -f "$(KP_STAGE_C_OUTPUT)/index.json" || { echo "Stage D requires a finalized Stage C index" >&2; exit 2; }

require-stage-outputs:
	@test -d "$(KP_SERIAL_OUTPUT)" || { echo "missing finalized serial output" >&2; exit 2; }
	@test -d "$(KP_SMOKE_OUTPUT)" || { echo "missing finalized smoke output" >&2; exit 2; }
	@test -d "$(KP_STAGE_A_OUTPUT)" || { echo "missing finalized Stage A output" >&2; exit 2; }
	@test -d "$(KP_STAGE_B_OUTPUT)" || { echo "missing finalized Stage B output" >&2; exit 2; }
	@test -d "$(KP_STAGE_C_OUTPUT)" || { echo "missing finalized Stage C output" >&2; exit 2; }
	@test -d "$(KP_STAGE_D_OUTPUT)" || { echo "missing finalized Stage D output" >&2; exit 2; }

v3-plan: require-codex-pins require-v3-inputs
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_serial_smoke.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_SERIAL_OUTPUT)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)" \
		--dry-run

v3-status: require-oauth-profile
	@$(PYTHON) -m runner.oauth_profile preflight --profile "$(KP_OAUTH_PROFILE)"

v3-diagnostic: require-v3-identity
	@$(PYTHON) -m runner.oauth_diagnostic \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--codex-version "$(KP_CODEX_VERSION)" \
		--codex-sha256 "$(KP_CODEX_SHA256)"

v3-serial-smoke: require-v3-runtime
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_serial_smoke.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_SERIAL_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-smoke: require-v3-runtime require-serial-output
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_smoke.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_SMOKE_OUTPUT)" \
		--prerequisite "$(KP_SERIAL_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-stage-a: require-v3-runtime require-smoke-output
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_stage_a_primary_core.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_STAGE_A_OUTPUT)" \
		--prerequisite "$(KP_SMOKE_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-stage-b: require-v3-runtime require-stage-a-output
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_stage_b_schema_control.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_STAGE_B_OUTPUT)" \
		--prerequisite "$(KP_STAGE_A_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-stage-c: require-v3-runtime require-stage-b-output
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_stage_c_self_risk.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_STAGE_C_OUTPUT)" \
		--prerequisite "$(KP_STAGE_B_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-stage-d: require-v3-runtime require-stage-c-output
	@$(PYTHON) -m runner.v3_pilot \
		--design experiments/quixbugs_stage_d_range_mechanics.json \
		--tasks "$(KP_TASKS)" \
		--base-repo "$(KP_BASE_REPO)" \
		--output-dir "$(KP_STAGE_D_OUTPUT)" \
		--prerequisite "$(KP_STAGE_C_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)" \
		--expected-codex-version "$(KP_CODEX_VERSION)" \
		--expected-codex-sha256 "$(KP_CODEX_SHA256)"

v3-consolidate: require-stage-outputs
	@$(PYTHON) -m runner.v3_consolidate \
		--serial "$(KP_SERIAL_OUTPUT)" \
		--smoke "$(KP_SMOKE_OUTPUT)" \
		--stage-a "$(KP_STAGE_A_OUTPUT)" \
		--stage-b "$(KP_STAGE_B_OUTPUT)" \
		--stage-c "$(KP_STAGE_C_OUTPUT)" \
		--stage-d "$(KP_STAGE_D_OUTPUT)" \
		--output "$(KP_CONSOLIDATED_OUTPUT)"

v4-campaign: require-v4-runtime
	@$(PYTHON) -m runner.checkpoint_campaign_run \
		--manifest "$(KP_V4_MANIFEST)" \
		--base-repo "$(KP_V4_BASE_REPO)" \
		--tasks "$(KP_V4_TASKS)" \
		--output-dir "$(KP_V4_OUTPUT)" \
		--oauth-profile "$(KP_OAUTH_PROFILE)" \
		--codex "$(KP_CODEX_BIN)"

# Historical v2 reproduction only. These targets do not produce current V5 evidence.
legacy-v2-tasks:
	$(PYTHON) -m runner.prepare_tasks

legacy-v2-check-tasks:
	$(PYTHON) -m runner.prepare_tasks --check

legacy-v2-preflight:
	$(PYTHON) -m runner.preflight

legacy-v2-gateway:
	@test "$(KP_ENABLE_UNSAFE_LEGACY_V2)" = "I_UNDERSTAND" || { \
		echo "legacy gateway requires KP_ENABLE_UNSAFE_LEGACY_V2=I_UNDERSTAND" >&2; exit 2; }
	./scripts/gw_run.sh

legacy-v2-report:
	$(PYTHON) -m runner.report ctrl agg1 agg2 agg4 agg8 --json-out work/summary.json

legacy-v2-telemetry:
	$(PYTHON) -m runner.telemetry work/gateway_events.jsonl
