"""DefectDojo -> ClickHouse sync DAGs (Airflow 3.4 and 2.10). Thin wrappers over dd_sync."""
import dataclasses
from datetime import datetime, timezone

try:  # Airflow 3: the Task SDK (airflow.decorators is deprecated there)
    from airflow.sdk import dag, task
except ImportError:  # Airflow 2.10 has no airflow.sdk
    from airflow.decorators import dag, task

from dd_sync.clients import build_clients
from dd_sync.config import Settings, settings_from_conn_values
from dd_sync.sync import run_full, run_incremental


def settings_from_airflow() -> Settings:
    # Imported/called inside the task only, so DagBag parsing needs no connections.
    try:  # Airflow 3: tasks have no metadata DB access; the Task SDK fetches through the API server
        from airflow.sdk import BaseHook, Variable
    except ImportError:  # Airflow 2.10
        from airflow.hooks.base import BaseHook
        from airflow.models import Variable

    dd = BaseHook.get_connection("defectdojo_api")
    ch = BaseHook.get_connection("clickhouse_scans")
    return settings_from_conn_values(
        dd.host, dd.schema, dd.port, dd.login, dd.password, dd.extra_dejson,
        ch.host, ch.schema, ch.port, ch.login, ch.password, ch.extra_dejson,
        # Default passed positionally: the keyword is `default` in Airflow 3, `default_var` in 2.10.
        Variable.get("defectdojo_public_url", None),
    )


def _run(fn):
    s = settings_from_airflow()
    dd, store = build_clients(s)
    return dataclasses.asdict(fn(s, dd, store, datetime.now(timezone.utc)))


@dag(dag_id="defectdojo_sync_incremental", schedule="*/15 * * * *", start_date=datetime(2026, 1, 1),
     catchup=False, max_active_runs=1, tags=["defectdojo", "clickhouse"])
def defectdojo_sync_incremental():
    @task(retries=1)
    def sync():
        return _run(run_incremental)
    sync()


@dag(dag_id="defectdojo_sync_full", schedule="0 2 * * *", start_date=datetime(2026, 1, 1),
     catchup=False, max_active_runs=1, tags=["defectdojo", "clickhouse"])
def defectdojo_sync_full():
    @task(retries=0)
    def sync():
        return _run(run_full)
    sync()


defectdojo_sync_incremental()
defectdojo_sync_full()
