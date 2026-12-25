COMPOSE  := docker compose
REGISTRY ?= $(shell grep -E '^IMAGE_REGISTRY=' .env 2>/dev/null | cut -d= -f2 || echo ghcr.io/abralock)
TAG      ?= $(shell grep -E '^IMAGE_TAG=' .env 2>/dev/null | cut -d= -f2 || echo latest)
DD_PORT  ?= $(or $(shell grep -E '^DD_PORT=' .env 2>/dev/null | cut -d= -f2),8080)
KEYCLOAK_PORT ?= $(or $(shell grep -E '^KEYCLOAK_PORT=' .env 2>/dev/null | cut -d= -f2),8180)
AIRFLOW_PORT ?= $(or $(shell grep -E '^AIRFLOW_PORT=' .env 2>/dev/null | cut -d= -f2),8082)
IMAGES   := superset-clickhouse repo-scan-clickhouse repo-scan-postgres repo-scan-valkey
# Hardened images of the test-only DefectDojo (amd64 only; separate gate and tarball)
DD_IMAGES := repo-scan-defectdojo repo-scan-defectdojo-nginx
# Hardened image of the test-only Airflow 3 sandbox (amd64 + arm64; separate gate and tarball)
AF_IMAGES := repo-scan-airflow
# Airflow image for airflow-demo / dag-check: .env AIRFLOW_IMAGE, else the hardened image
AIRFLOW_IMAGE ?= $(or $(shell grep -E '^AIRFLOW_IMAGE=' .env 2>/dev/null | cut -d= -f2-),$(REGISTRY)/repo-scan-airflow:$(TAG))
TRIVY    := docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache \
            -v $(CURDIR):/src:ro aquasec/trivy:0.77.0

.PHONY: defectdojo-check-worker up down reset build migrate test-unit test-integration rbac rbac-prod verify scan scan-images scan-defectdojo scan-airflow scan-repo logs save save-defectdojo save-airflow sync sync-full \
        defectdojo-up defectdojo-seed defectdojo-down keycloak-up keycloak-down test-keycloak airflow-demo dag-check

# Test-only DefectDojo 3.6.201 (hardened images: DD_IMAGES, own scan/save targets).
DDCOMPOSE   := docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo
DD_SERVICES := dd-postgres dd-redis dd-initializer dd-uwsgi dd-celerybeat dd-celeryworker defectdojo-nginx

# The integration tests join this network: another COMPOSE_PROJECT_NAME needs DD_NETWORK=<project>_default.
DD_NETWORK ?= repo-scan-dashboard_default
TESTPY    = docker run --rm --network $(DD_NETWORK) --env-file .env $(TEST_ENV) -e PYTHONPATH=/src/airflow/dags -v $(CURDIR):/src -w /src python:3.12-slim

.env:
	cp .env.example .env

build: .env           ## Build the four images, the two test-DefectDojo images (amd64, slow on Apple Silicon) and the test Airflow image
	$(COMPOSE) build
	$(DDCOMPOSE) build dd-initializer defectdojo-nginx
	@# AIRFLOW_IMAGE emptied: an old .env with AIRFLOW_IMAGE=apache/airflow:2.10.5 must not get our build under that tag.
	AIRFLOW_IMAGE= $(AFCOMPOSE) build airflow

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
	$(TESTPY) sh -c "pip install -q pytest requests pyyaml clickhouse-connect && pytest -q $(or $(T),tests/integration)"

rbac:                 ## Apply superset/rbac.yaml incl. demo users and dashboard
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py

rbac-prod:            ## Apply superset/rbac.yaml without demo users
	$(COMPOSE) exec -T superset python /app/rbac/setup_rbac.py --no-demo-users

verify:               ## Check RLS end to end for every demo user
	$(COMPOSE) exec -T superset python /app/rbac/verify_rls.py

scan: scan-images scan-repo  ## Vulnerability gate: 0 fixable HIGH/CRITICAL, no secrets/misconfig (+ DefectDojo/Airflow images if loaded)
	@if docker image inspect $(foreach i,$(DD_IMAGES),$(REGISTRY)/$(i):$(TAG)) >/dev/null 2>&1; then \
	  $(MAKE) --no-print-directory scan-defectdojo; \
	else \
	  echo "skipped: test-only DefectDojo images not loaded (scan them with make scan-defectdojo)"; \
	fi
	@if docker image inspect $(foreach i,$(AF_IMAGES),$(REGISTRY)/$(i):$(TAG)) >/dev/null 2>&1; then \
	  $(MAKE) --no-print-directory scan-airflow; \
	else \
	  echo "skipped: test-only Airflow image not loaded (scan it with make scan-airflow)"; \
	fi

scan-images:          ## Trivy: fail on fixable HIGH/CRITICAL in any image
	@set -e; for i in $(IMAGES); do \
	  echo "== $(REGISTRY)/$$i:$(TAG)"; \
	  $(TRIVY) image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

scan-defectdojo:      ## Trivy: same gate for the two hardened test-DefectDojo images
	@set -e; for i in $(DD_IMAGES); do \
	  echo "== $(REGISTRY)/$$i:$(TAG)"; \
	  $(TRIVY) image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

scan-airflow:         ## Trivy: same gate for the hardened test-Airflow image; fails if it is not loaded
	@set -e; for i in $(AF_IMAGES); do \
	  echo "== $(REGISTRY)/$$i:$(TAG)"; \
	  docker image inspect $(REGISTRY)/$$i:$(TAG) >/dev/null 2>&1 || \
	    { echo "image $(REGISTRY)/$$i:$(TAG) not loaded: make build, or load airgap-airflow-amd64.tar.gz"; exit 1; }; \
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

save-defectdojo:      ## Export the two hardened test-DefectDojo images (amd64) for the air gap
	@for i in $(DD_IMAGES); do docker pull --platform linux/amd64 $(REGISTRY)/$$i:$(TAG); done
	docker save $(foreach i,$(DD_IMAGES),$(REGISTRY)/$(i):$(TAG)) | gzip > airgap-defectdojo-amd64.tar.gz
	@echo "copy airgap-defectdojo-amd64.tar.gz across, then: gunzip -c airgap-defectdojo-amd64.tar.gz | docker load"

save-airflow:         ## Export the hardened test-Airflow image (amd64) for the air gap
	@for i in $(AF_IMAGES); do docker pull --platform linux/amd64 $(REGISTRY)/$$i:$(TAG); done
	docker save $(foreach i,$(AF_IMAGES),$(REGISTRY)/$(i):$(TAG)) | gzip > airgap-airflow-amd64.tar.gz
	@echo "copy airgap-airflow-amd64.tar.gz across, then: gunzip -c airgap-airflow-amd64.tar.gz | docker load"

sync:                 ## Incremental DefectDojo -> ClickHouse sync (profile "sync")
	$(COMPOSE) run --rm dd-sync incremental

sync-full:            ## Full DefectDojo -> ClickHouse sync with tombstones
	$(COMPOSE) run --rm dd-sync full

defectdojo-up: .env   ## Test only: start DefectDojo 3.6.201 and wait for its API (first start: minutes)
	@# A first start can fail with "failed to mkdir ... file exists": Docker races while several
	@# containers populate the new shared dd36_media volume. A second `up` succeeds.
	$(DDCOMPOSE) up -d $(DD_SERVICES) || $(DDCOMPOSE) up -d $(DD_SERVICES)
	@# The API answers long before dd-initializer has migrated the DB and created the
	@# admin user, so wait for the initializer to exit 0 first, then for the API.
	@# DRF answers an anonymous /api/v2/ with 403 (session auth listed first), not 401.
	@echo "waiting for dd-initializer and http://localhost:$(DD_PORT)/api/v2/ (timeout 900 s)"
	@deadline=$$(( $$(date +%s) + 900 )); \
	while [ $$(date +%s) -lt $$deadline ]; do \
	  st=$$($(DDCOMPOSE) ps -a --format '{{.State}} {{.ExitCode}}' dd-initializer 2>/dev/null); \
	  case "$$st" in \
	    "exited 0") \
	      code=$$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://localhost:$(DD_PORT)/api/v2/ || true); \
	      case "$$code" in 200|401|403) echo "DefectDojo initialized, API is up (HTTP $$code)"; exit 0;; esac;; \
	    exited*) echo "dd-initializer failed ($$st); logs:"; \
	      $(DDCOMPOSE) logs --no-color --tail 200 dd-initializer; exit 1;; \
	  esac; \
	  sleep 5; \
	done; \
	echo "DefectDojo not ready within 900 s; dd-initializer logs:"; \
	$(DDCOMPOSE) logs --no-color --tail 200 dd-initializer; exit 1

defectdojo-check-worker:  ## Test only: fail unless the DefectDojo Celery worker answers a ping (runs on the upgraded libraries)
	$(DDCOMPOSE) exec -T dd-celeryworker celery --app=dojo inspect ping --timeout 20

defectdojo-seed:      ## Test only: idempotent mock data + users in DefectDojo
	$(DDCOMPOSE) run --rm dd-seed

defectdojo-down:      ## Test only: stop DefectDojo, keep its data
	$(DDCOMPOSE) down $(DD_SERVICES)

KCCOMPOSE := docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml -f docker-compose.keycloak.yml \
             --profile defectdojo --profile keycloak
KC_REALM  := http://localhost:$(KEYCLOAK_PORT)/realms/defectdojo

keycloak-up: .env     ## Test only: start a Keycloak 26.4 and switch on Keycloak sign-in in the test DefectDojo
	$(KCCOMPOSE) up -d keycloak
	@echo "waiting for $(KC_REALM) (timeout 300 s)"
	@deadline=$$(( $$(date +%s) + 300 )); \
	until curl -sf -o /dev/null -m 5 $(KC_REALM)/.well-known/openid-configuration; do \
	  if [ $$(date +%s) -ge $$deadline ]; then \
	    echo "Keycloak not ready within 300 s; logs:"; $(KCCOMPOSE) logs --no-color --tail 100 keycloak; exit 1; \
	  fi; \
	  sleep 3; \
	done
	@# nginx looks up dd-uwsgi only when it starts, and the new dd-uwsgi can get another address.
	$(KCCOMPOSE) rm -sf defectdojo-nginx
	$(MAKE) --no-print-directory defectdojo-up DDCOMPOSE="$(KCCOMPOSE)"
	@echo "Login with Keycloak is on: http://localhost:$(DD_PORT)/login"

keycloak-down:        ## Test only: remove Keycloak; a running test DefectDojo goes on without Keycloak sign-in
	$(KCCOMPOSE) rm -sf keycloak
	@if [ -n "$$($(DDCOMPOSE) ps -q dd-uwsgi)" ]; then \
	  $(DDCOMPOSE) rm -sf defectdojo-nginx && $(MAKE) --no-print-directory defectdojo-up; \
	fi

# Inside the compose network; the test maps the browser's localhost addresses to the services (see its docstring).
test-keycloak: TEST_ENV = -e DD_KEYCLOAK_ENABLED=true -e DD_PORT=$(DD_PORT) -e KEYCLOAK_PORT=$(KEYCLOAK_PORT)
test-keycloak:        ## Real sign-ins against the test Keycloak (needs keycloak-up and defectdojo-seed)
	$(TESTPY) sh -c "pip install -q pytest requests && pytest -q tests/integration/test_keycloak_login.py"

AFCOMPOSE := docker compose -f docker-compose.yml -f docker-compose.airflow.yml --profile airflow

AIRFLOW_WAIT ?= 300
airflow-demo: .env    ## Dev Airflow (hardened 3.4.1, or AIRFLOW_IMAGE) with the sync DAGs (http://localhost:$${AIRFLOW_PORT:-8082}, admin / AIRFLOW_ADMIN_PASSWORD)
	$(AFCOMPOSE) up -d airflow
	@# Airflow 3 answers /api/v2/monitor/health with HTTP 200 even while the scheduler is down: only the
	@# body counts (metadatabase and scheduler "status":"healthy"). Airflow 2.10 has no /api/v2 (404):
	@# then /health, whose body has the same two entries.
	@echo "waiting for metadatabase + scheduler healthy at http://localhost:$(AIRFLOW_PORT)/api/v2/monitor/health (2.10: /health), timeout $(AIRFLOW_WAIT) s"
	@base=http://localhost:$(AIRFLOW_PORT); deadline=$$(( $$(date +%s) + $(AIRFLOW_WAIT) )); \
	while [ $$(date +%s) -lt $$deadline ]; do \
	  url=$$base/api/v2/monitor/health; \
	  out=$$(curl -s -m 5 -w '\n%{http_code}' $$url || true); code=$$(printf '%s' "$$out" | tail -n 1); \
	  if [ "$$code" = 404 ]; then \
	    url=$$base/health; out=$$(curl -s -m 5 -w '\n%{http_code}' $$url || true); code=$$(printf '%s' "$$out" | tail -n 1); \
	  fi; \
	  body=$$(printf '%s' "$$out" | sed '$$d' | tr -d ' \t\r\n'); \
	  db=$$(printf '%s' "$$body" | grep -o '"metadatabase":{[^}]*}' || true); \
	  sch=$$(printf '%s' "$$body" | grep -o '"scheduler":{[^}]*}' || true); \
	  case "$$db" in *'"status":"healthy"'*) \
	    case "$$sch" in *'"status":"healthy"'*) echo "Airflow is up ($$url HTTP $$code): $$db $$sch"; exit 0;; esac;; \
	  esac; \
	  case "$$code" in 000|"") ;; *) echo "not ready yet ($$url HTTP $$code): $${db:-no metadatabase status} $${sch:-no scheduler status}";; esac; \
	  sleep 5; \
	done; \
	echo "Airflow not healthy within $(AIRFLOW_WAIT) s; logs:"; \
	$(AFCOMPOSE) logs --no-color --tail 200 airflow; exit 1

# Parses airflow/dags like the Airflow dag processor does (3.x: BundleDagBag puts the folder on sys.path;
# 2.10: DagBag) and fails on import errors, on missing/extra DAG ids and on any warning raised from a file
# in airflow/dags (e.g. DeprecatedImportWarning on Airflow 3).
define DAG_CHECK_PY
import os, warnings
import airflow
try:
    from airflow.dag_processing.dagbag import BundleDagBag
    bag = lambda f: BundleDagBag(f, bundle_path=f)
except ImportError:
    from airflow.models import DagBag
    bag = lambda f: DagBag(f, include_examples=False)
F = '/opt/airflow/dags'
# Airflow is imported first: its logging setup replaces warnings.showwarning, which would undo record=True.
with warnings.catch_warnings(record=True) as rec:
    warnings.simplefilter('always')
    d = bag(F)
ours = {'%s:%s: %s: %s' % (w.filename, w.lineno, w.category.__name__, w.message)
        for w in rec if os.path.realpath(w.filename).startswith(F + '/')}
ours |= {x for k, v in d.captured_warnings.items() if k.startswith(F + '/') for x in v}
ours = sorted(ours)
assert not d.import_errors, d.import_errors
assert not ours, 'warnings from the DAG folder:\n' + '\n'.join(ours)
assert set(d.dag_ids) == {'defectdojo_sync_incremental', 'defectdojo_sync_full'}, d.dag_ids
print('dag-check OK (Airflow %s)' % airflow.__version__)
endef
export DAG_CHECK_PY

dag-check:            ## Parse the DAGs in AIRFLOW_IMAGE (Airflow 3.4 or 2.10); fails on warnings from our DAGs
	docker run --rm -e DAG_CHECK_PY -e AIRFLOW__CORE__LOAD_EXAMPLES=False -v $(CURDIR)/airflow/dags:/opt/airflow/dags:ro $(AIRFLOW_IMAGE) \
	  bash -c 'airflow db migrate >/dev/null 2>&1 || { echo "airflow db migrate failed"; exit 1; }; python -c "$$DAG_CHECK_PY"'
