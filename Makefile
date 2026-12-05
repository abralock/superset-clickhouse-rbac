IMAGE ?= ghcr.io/abralock/superset-clickhouse:4.1.1
COMPOSE := docker compose

.PHONY: up down reset build rbac rbac-prod verify logs save

.env:
	cp .env.example .env

build: .env           ## Build the Superset + ClickHouse driver image
	$(COMPOSE) build

up: .env              ## Start the stack (http://localhost:8088)
	$(COMPOSE) up -d --wait

down:                 ## Stop the stack, keep data
	$(COMPOSE) down

reset:                ## Stop the stack and delete all data volumes
	$(COMPOSE) down -v

rbac:                 ## Apply superset/rbac.yaml incl. demo users and dashboard
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py

rbac-prod:            ## Apply superset/rbac.yaml without demo users
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py --no-demo-users

verify:               ## Check RLS end to end for every demo user
	$(COMPOSE) exec -T superset python /app/rbac/verify_rls.py

logs:
	$(COMPOSE) logs -f superset

save:                 ## Export images to a tarball for the air-gapped network
	docker pull --platform linux/amd64 clickhouse/clickhouse-server:24.8
	docker pull --platform linux/amd64 postgres:16
	docker pull --platform linux/amd64 redis:7-alpine
	docker save $(IMAGE) clickhouse/clickhouse-server:24.8 postgres:16 redis:7-alpine | gzip > airgap-images.tar.gz
	@echo "copy airgap-images.tar.gz across, then: gunzip -c airgap-images.tar.gz | docker load"
