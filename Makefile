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

.PHONY: help env secrets secrets-scan up siem down logs ps test reset attack attack-hot attack-rules gpu-check token

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

env:
	@test -f .env || { echo "Missing .env: run 'cp .env.example .env' first"; exit 1; }
	@bash scripts/make-secrets.sh

secrets: env ## Write the runtime secret files (secrets/, ADR-0007) from .env

secrets-scan: ## gitleaks: positive control (planted fake key must fail) + full git history scan
	@bash scripts/check-secrets-scan.sh

up: env ## Build and start the lab, wait for every healthcheck
	$(COMPOSE) up -d --build --wait

siem: env ## Start the optional Elasticsearch + Kibana profile (http://127.0.0.1:5601)
	$(COMPOSE) --profile siem up -d --wait elasticsearch kibana

down: ## Stop the lab (keeps volumes)
	$(COMPOSE) --profile siem --profile attack down

logs: ## Follow JSON logs of every service (S=service to filter)
	$(COMPOSE) logs -f --tail=100 $(S)

ps: ## Show service status and health
	$(COMPOSE) ps

reset: ## Stop the lab and delete its volumes (models are re-downloaded)
	$(COMPOSE) --profile siem --profile attack down -v --remove-orphans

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
ATTACK_TAG ?= phase2bis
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

token: env ## Print an access token (U=alice|bob)
	@bash identity/get-token.sh $(or $(U),alice)

gpu-check: ## Check that Docker sees the NVIDIA GPU
	docker run --rm --gpus all ubuntu:24.04 nvidia-smi
