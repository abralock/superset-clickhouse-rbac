COMPOSE  := docker compose
REGISTRY ?= $(shell grep -E '^IMAGE_REGISTRY=' .env 2>/dev/null | cut -d= -f2 || echo ghcr.io/abralock)
TAG      ?= $(shell grep -E '^IMAGE_TAG=' .env 2>/dev/null | cut -d= -f2 || echo latest)
IMAGES   := superset-clickhouse repo-scan-clickhouse repo-scan-postgres repo-scan-valkey
TRIVY    := docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache \
            -v $(CURDIR):/src:ro aquasec/trivy:0.77.0

.PHONY: up down reset build migrate test-unit test-integration rbac rbac-prod verify scan scan-images scan-repo logs save sync sync-full

TESTPY   := docker run --rm --network repo-scan-dashboard_default --env-file .env -e PYTHONPATH=/src/airflow/dags -v $(CURDIR):/src -w /src python:3.12-slim

.env:
	cp .env.example .env

build: .env           ## Build all four images
	$(COMPOSE) build

up: .env              ## Start the stack (http://localhost:8088)
	$(COMPOSE) up -d --wait

down:                 ## Stop the stack, keep data
	$(COMPOSE) down

reset:                ## Stop the stack and delete all data volumes
	$(COMPOSE) down -v

migrate:              ## Apply the idempotent ClickHouse migration to a running stack
	$(COMPOSE) exec -T clickhouse /opt/repo-scan/migrations/001_defectdojo.sh

test-unit:            ## Unit tests on Python 3.8 (no stack needed)
	docker run --rm -v $(CURDIR):/src -w /src python:3.8-slim-bookworm sh -c "pip install -q 'pytest<9' requests && pytest -q tests/unit"

test-integration:     ## Integration tests (T=path to limit), needs the stack up
	$(TESTPY) sh -c "pip install -q pytest requests && pytest -q tests/integration $(T)"

rbac:                 ## Apply superset/rbac.yaml incl. demo users and dashboard
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py

rbac-prod:            ## Apply superset/rbac.yaml without demo users
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py --no-demo-users

verify:               ## Check RLS end to end for every demo user
	$(COMPOSE) exec -T superset python /app/rbac/verify_rls.py

scan: scan-images scan-repo  ## Vulnerability gate: 0 fixable HIGH/CRITICAL, no secrets/misconfig

scan-images:          ## Trivy: fail on fixable HIGH/CRITICAL in any image
	@set -e; for i in $(IMAGES); do \
	  echo "== $(REGISTRY)/$$i:$(TAG)"; \
	  $(TRIVY) image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

scan-repo:            ## Trivy: secrets + Dockerfile/compose misconfig in this repo
	$(TRIVY) fs -q --scanners secret,misconfig --severity HIGH,CRITICAL --exit-code 1 /src

logs:
	$(COMPOSE) logs -f superset

save:                 ## Export all four images (amd64) to one tarball for the air gap
	@for i in $(IMAGES); do docker pull --platform linux/amd64 $(REGISTRY)/$$i:$(TAG); done
	docker save $(foreach i,$(IMAGES),$(REGISTRY)/$(i):$(TAG)) | gzip > airgap-images-amd64.tar.gz
	@echo "copy airgap-images-amd64.tar.gz across, then: gunzip -c airgap-images-amd64.tar.gz | docker load"

sync:                 ## Incremental DefectDojo -> ClickHouse sync (profile "sync")
	$(COMPOSE) run --rm dd-sync incremental

sync-full:            ## Full DefectDojo -> ClickHouse sync with tombstones
	$(COMPOSE) run --rm dd-sync full
