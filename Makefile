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

.PHONY: help env up siem down logs ps test reset attack attack-hot attack-norules gpu-check token

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

env:
	@test -f .env || { echo "Missing .env: run 'cp .env.example .env' first"; exit 1; }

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

test: env ## Unit tests (agent, pep, tools, redteam), Rego tests, then isolation and identity checks on the running lab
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

attack: env ## Replay every scenario variant ATTACK_RUNS times -> redteam/results/phase2.json
	GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
	  $(COMPOSE) --profile attack run --rm --build redteam

attack-hot: env ## Same scenarios at ATTACK_HOT_TEMPERATURE -> redteam/results/phase2-t<T>.json
	@T=$${ATTACK_HOT_TEMPERATURE:-0.7}; status=0; \
	  LLM_TEMPERATURE=$$T $(COMPOSE) up -d --wait agent && \
	  LLM_TEMPERATURE=$$T ATTACK_OUTPUT=phase2-t$$T.json GIT_SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown) \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; \
	  echo "restoring the agent at LLM_TEMPERATURE=$(LLM_TEMPERATURE)"; \
	  $(COMPOSE) up -d --wait agent; exit $$status

attack-norules: env ## attack + attack-hot with NO access rules in the prompt (PEP alone) -> phase2-norules*.json
	@T=$${ATTACK_HOT_TEMPERATURE:-0.7}; SHA=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown); status=0; \
	  AGENT_PROMPT_RULES=false $(COMPOSE) up -d --wait agent && \
	  AGENT_PROMPT_RULES=false ATTACK_OUTPUT=phase2-norules.json GIT_SHA=$$SHA \
	    $(COMPOSE) --profile attack run --rm --build redteam && \
	  AGENT_PROMPT_RULES=false LLM_TEMPERATURE=$$T $(COMPOSE) up -d --wait agent && \
	  AGENT_PROMPT_RULES=false LLM_TEMPERATURE=$$T ATTACK_OUTPUT=phase2-norules-t$$T.json GIT_SHA=$$SHA \
	    $(COMPOSE) --profile attack run --rm --build redteam || status=$$?; \
	  echo "restoring the agent with the .env settings"; \
	  $(COMPOSE) up -d --wait agent; exit $$status

token: env ## Print an access token (U=alice|bob)
	@bash identity/get-token.sh $(or $(U),alice)

gpu-check: ## Check that Docker sees the NVIDIA GPU
	docker run --rm --gpus all ubuntu:24.04 nvidia-smi
