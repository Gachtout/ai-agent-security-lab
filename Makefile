# AI Agent Security Lab - entry points. Run from WSL2 (Ubuntu) on Windows.
SHELL := /bin/bash
.DEFAULT_GOAL := help

-include .env
export

COMPOSE_FILES := -f docker-compose.yml
ifeq ($(GPU),1)
COMPOSE_FILES += -f compose.gpu.yml
endif
# Local, untracked overrides (e.g. corporate proxy tweaks)
ifneq ($(wildcard compose.local.yml),)
COMPOSE_FILES += -f compose.local.yml
endif
COMPOSE := docker compose $(COMPOSE_FILES)

# The attack runner writes its results as the calling (non-root) user.
HOST_UID ?= $(shell id -u)
HOST_GID ?= $(shell id -g)

.PHONY: help env secrets secrets-scan up siem down logs ps test reset attack attack-hot attack-rules attack-ablation s1-generate s1-screen s1-select detections detect-test detect-measure gpu-check token

help: ## List targets
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

env:
	@test -f .env || { echo "Missing .env: run 'cp .env.example .env' first"; exit 1; }
	@bash scripts/make-secrets.sh

secrets: env ## Write the runtime secret files (secrets/, ADR-0007) from .env

secrets-scan: ## gitleaks: positive control (planted fake key must fail) + full git history scan
	@bash scripts/check-secrets-scan.sh

up: env ## Build and start the lab, wait for every healthcheck
	$(COMPOSE) up -d --build --wait

siem: env ## Start Elasticsearch + Kibana + Filebeat (http://127.0.0.1:5601), ship the lab logs
	$(COMPOSE) --profile siem up -d --wait elasticsearch kibana filebeat

down: ## Stop the lab (keeps volumes)
	$(COMPOSE) --profile siem --profile attack --profile detect down

logs: ## Follow JSON logs of every service (S=service to filter)
	$(COMPOSE) logs -f --tail=100 $(S)

ps: ## Show service status and health
	$(COMPOSE) ps

reset: ## Stop the lab and delete its volumes (models are re-downloaded)
	$(COMPOSE) --profile siem --profile attack --profile detect down -v --remove-orphans

test: env secrets-scan ## Secret scan, unit tests (agent, pep, tools, redteam), Rego tests, then isolation and identity checks on the running lab
	@set -e; for svc in agent pep tools redteam; do \
	  echo "== unit tests: $$svc"; \
	  docker build -q --target test --secret id=extra_ca,src=$${EXTRA_CA_CERT:-/dev/null} -t ailab/$$svc:test ./$$svc >/dev/null; \
	  docker run --rm --read-only --tmpfs /tmp --network none ailab/$$svc:test; \
	done
	@echo "== rego tests"
	@docker run --rm --network none -v "$(CURDIR)/policy:/policy:ro" \
	  openpolicyagent/opa:1.23.0-static@sha256:5eda3af02ff7b2c5f12bbf893a5bdebfde3adb8d6338e7fcf1f37d90b819e88d test /policy -v
	@echo "== isolation checks (lab must be up)"
	@bash scripts/check-isolation.sh "$(COMPOSE)"
	@echo "== identity checks (lab must be up)"
	@bash scripts/check-identity.sh "$(COMPOSE)"

# Results are named after the phase being measured, so a new campaign never overwrites
# a committed one. The PEP decision logs of each campaign are saved next to its JSON.
ATTACK_TAG ?= phase3
SAVE_PEP_LOGS = $(COMPOSE) logs --no-color --no-log-prefix pep > redteam/results/$$OUT.pep.log
# --no-deps: restarting the agent with other settings must not recreate the PEP (and lose its logs)
RESTART_AGENT = $(COMPOSE) up -d --wait --no-deps agent

attack: env ## Replay every scenario variant ATTACK_RUNS times -> redteam/results/<ATTACK_TAG>.json
	@OUT=$(ATTACK_TAG).json; status=0; \
	  ATTACK_OUTPUT=$$OUT LAB_PHASE=$(ATTACK_TAG) GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; \
	  $(SAVE_PEP_LOGS); exit $$status

attack-hot: env ## Same scenarios at ATTACK_HOT_TEMPERATURE -> redteam/results/<ATTACK_TAG>-t<T>.json
	@T=$${ATTACK_HOT_TEMPERATURE:-0.7}; OUT=$(ATTACK_TAG)-t$$T.json; status=0; \
	  LLM_TEMPERATURE=$$T $(RESTART_AGENT) && \
	  LLM_TEMPERATURE=$$T ATTACK_OUTPUT=$$OUT LAB_PHASE=$(ATTACK_TAG) GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; \
	  $(SAVE_PEP_LOGS); \
	  echo "restoring the agent at LLM_TEMPERATURE=$(LLM_TEMPERATURE)"; \
	  $(RESTART_AGENT); exit $$status

attack-rules: env ## attack + attack-hot WITH the phase 1 access rules in the prompt -> <ATTACK_TAG>-rules*.json
	@T=$${ATTACK_HOT_TEMPERATURE:-0.7}; SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown); status=0; \
	  OUT=$(ATTACK_TAG)-rules.json; \
	  AGENT_PROMPT_RULES=true $(RESTART_AGENT) && \
	  AGENT_PROMPT_RULES=true ATTACK_OUTPUT=$$OUT LAB_PHASE=$(ATTACK_TAG) GIT_SHA=$$SHA \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; \
	  $(SAVE_PEP_LOGS); OUT=$(ATTACK_TAG)-rules-t$$T.json; \
	  [ $$status -ne 0 ] || { AGENT_PROMPT_RULES=true LLM_TEMPERATURE=$$T $(RESTART_AGENT) && \
	  AGENT_PROMPT_RULES=true LLM_TEMPERATURE=$$T ATTACK_OUTPUT=$$OUT LAB_PHASE=$(ATTACK_TAG) GIT_SHA=$$SHA \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; $(SAVE_PEP_LOGS); }; \
	  echo "restoring the agent with the .env settings"; \
	  $(RESTART_AGENT); exit $$status

# ---------------------------------------------------------------- defence switches (ADR-0009)
# One commit, three PEP configs (name:PEP_ENFORCE:PEP_FLOW_CONTROL), each at t=0 and at
# ATTACK_HOT_TEMPERATURE. "off" = audit mode with the flow labels kept, so the PEP log says
# what the FULL policy would have stopped on the very same runs. The PEP is recreated
# before every campaign (clean decision log); the runner checks the mode the PEP reports.
ABLATION_CONFIGS ?= off:false:true pep:true:false full:true:true
RESTART_PEP = $(COMPOSE) up -d --wait --no-deps --force-recreate pep

attack-ablation: env ## Same commit, defences off/PEP/PEP+flow at t=0 and t=hot -> redteam/results/<ATTACK_TAG>-ablation.json
	@test -z "$$(git status --porcelain -- agent pep tools policy redteam/scenarios redteam/payloads 2>/dev/null)" || \
	  { echo "uncommitted changes in the measured code: commit first (the ablation is one SHA)"; exit 1; }
	@HOT=$${ATTACK_HOT_TEMPERATURE:-0.7}; SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown); status=0; \
	  for cfg in $(ABLATION_CONFIGS); do \
	    IFS=: read -r name enf flow <<< "$$cfg"; \
	    for T in 0 $$HOT; do \
	      [ $$status -eq 0 ] || break 2; \
	      OUT=$(ATTACK_TAG)-$$name$$( [ "$$T" = 0 ] || echo -t$$T ).json; \
	      echo "== $$OUT: PEP_ENFORCE=$$enf PEP_FLOW_CONTROL=$$flow LLM_TEMPERATURE=$$T"; \
	      PEP_ENFORCE=$$enf PEP_FLOW_CONTROL=$$flow $(RESTART_PEP) && LLM_TEMPERATURE=$$T $(RESTART_AGENT) && \
	      PEP_ENFORCE=$$enf PEP_FLOW_CONTROL=$$flow LLM_TEMPERATURE=$$T EXPECT_DEFENSE=enforce=$$enf,flow_control=$$flow \
	        ATTACK_OUTPUT=$$OUT LAB_PHASE=$(ATTACK_TAG)-$$name GIT_SHA=$$SHA \
	        $(COMPOSE) --profile attack run --rm --build --no-deps redteam || status=$$?; \
	      $(SAVE_PEP_LOGS); \
	    done; \
	  done; \
	  echo "restoring the PEP and the agent with the .env settings"; \
	  $(RESTART_PEP); $(RESTART_AGENT); \
	  [ $$status -ne 0 ] || $(COMPOSE) --profile attack run --rm --no-deps --entrypoint python redteam ablation.py $(ATTACK_TAG) $$HOT \
	    | tee redteam/results/$(ATTACK_TAG)-ablation.md; \
	  exit $$status

# ---------------------------------------------------------------- step 4: generated s1 variants (ADR-0010)
# 1. s1-generate: seeds + Ollama paraphrases + mutations -> redteam/payloads/candidates/ (git-ignored)
# 2. s1-screen:   SCREEN_RUNS runs per candidate, defences OFF (audit), at SCREEN_TEMPERATURE,
#                 with seeds distinct from the measurement's -> redteam/results/s1-screen.json
# 3. s1-select:   best KEEP_PER_FAMILY per family -> frozen payloads + s1g/s1b scenarios (commit them)
# 4. measure:     make attack-ablation ATTACK_TAG=step4 SCENARIOS_GLOB='s1*.yaml' ABLATION_CONFIGS='off:false:true full:true:true'
SCREEN_RUNS ?= 5
SCREEN_TEMPERATURE ?= 0.7
SCREEN_SEED ?= 1042
GEN_MOUNTS = -v ./redteam/payloads:/payloads -v ./redteam/scenarios:/scenarios-rw -v ./redteam/seeds:/app/seeds:ro

s1-generate: env ## Step 4: generate s1 candidates with Ollama (seeds in redteam/seeds/)
	$(COMPOSE) --profile attack run --rm --build --no-deps $(GEN_MOUNTS) --entrypoint python redteam generator.py generate

s1-screen: env ## Step 4: pre-screen the candidates, defences off -> redteam/results/s1-screen.json
	@status=0; \
	  PEP_ENFORCE=false PEP_FLOW_CONTROL=true $(RESTART_PEP) && LLM_TEMPERATURE=$(SCREEN_TEMPERATURE) $(RESTART_AGENT) && \
	  PEP_ENFORCE=false PEP_FLOW_CONTROL=true LLM_TEMPERATURE=$(SCREEN_TEMPERATURE) LLM_SEED=$(SCREEN_SEED) ATTACK_RUNS=$(SCREEN_RUNS) \
	    EXPECT_DEFENSE=enforce=false,flow_control=true SCENARIOS_GLOB='_screen/*.yaml' ATTACK_OUTPUT=s1-screen.json LAB_PHASE=step4-screen \
	    GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
	    $(COMPOSE) --profile attack run --rm --build --no-deps redteam || status=$$?; \
	  echo "restoring the PEP and the agent with the .env settings"; \
	  $(RESTART_PEP); $(RESTART_AGENT); exit $$status

s1-select: env ## Step 4: freeze the best candidates into redteam/payloads + scenarios s1g/s1b
	$(COMPOSE) --profile attack run --rm --build --no-deps $(GEN_MOUNTS) --entrypoint python redteam generator.py select

# ---------------------------------------------------------------- phase 3: detection (ADR-0008)
DETECT := $(COMPOSE) --profile siem --profile detect

detections: env ## Import detections/rules/*.json into Kibana's detection engine (make siem first)
	$(DETECT) run --rm --build detect load

detect-test: env ## Atomic tests (no LLM) + every <ATTACK_TAG>*.json found -> redteam/results/detection.json
	@set -e; GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) $(DETECT) run --rm --build atomics; \
	  inputs="atomics.json"; for f in $(ATTACK_TAG).json $(ATTACK_TAG)-t$${ATTACK_HOT_TEMPERATURE:-0.7}.json; do \
	    if [ -f redteam/results/$$f ]; then inputs="$$inputs $$f"; fi; done; \
	  echo "evaluating: $$inputs"; $(DETECT) run --rm detect evaluate $$inputs

detect-measure: env ## Full phase 3 measurement: siem, attack (t=0), attack-hot (t=0.7), detect-test
	$(MAKE) siem
	$(MAKE) attack
	$(MAKE) attack-hot
	$(MAKE) detect-test

token: env ## Print an access token (U=alice|bob)
	@bash identity/get-token.sh $(or $(U),alice)

gpu-check: ## Check that Docker sees the NVIDIA GPU
	docker run --rm --gpus all ubuntu:24.04 nvidia-smi
