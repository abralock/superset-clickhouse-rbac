"""Apply rbac.yaml to Superset: database, datasets, roles, RLS, users, dashboard.

Runs inside the Superset container (needs the app context):

    docker compose exec superset python /app/rbac/setup_rbac.py [--no-demo-users]

Idempotent: re-running updates existing objects instead of duplicating them.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote_plus

import yaml

from superset.app import create_app

app = create_app()

CONFIG_PATH = Path(os.environ.get("RBAC_CONFIG", Path(__file__).with_name("rbac.yaml")))


def log(msg: str) -> None:
    print(f"[rbac] {msg}", flush=True)


def upsert_database(cfg: dict):
    from superset import db
    from superset.models.core import Database

    uri = (
        "clickhousedb://{user}:{pw}@{host}:{port}/{database}".format(
            user=os.environ["CLICKHOUSE_SUPERSET_USER"],
            pw=quote_plus(os.environ["CLICKHOUSE_SUPERSET_PASSWORD"]),
            host=os.environ.get("CLICKHOUSE_HOST", "clickhouse"),
            port=os.environ.get("CLICKHOUSE_PORT", "8123"),
            database=cfg["database"],
        )
    )
    database = db.session.query(Database).filter_by(database_name=cfg["name"]).one_or_none()
    if database is None:
        database = Database(database_name=cfg["name"])
        db.session.add(database)
        log(f"created database connection '{cfg['name']}'")
    database.set_sqlalchemy_uri(uri)
    database.expose_in_sqllab = False  # division users must not run raw SQL
    database.allow_run_async = False
    db.session.commit()
    return database


def upsert_dataset(database, cfg: dict):
    from superset import db
    from superset.connectors.sqla.models import SqlaTable, SqlMetric, TableColumn

    table = (
        db.session.query(SqlaTable)
        .filter_by(database_id=database.id, schema=cfg["schema"], table_name=cfg["table"])
        .one_or_none()
    )
    if table is None:
        table = SqlaTable(table_name=cfg["table"], schema=cfg["schema"], database=database)
        db.session.add(table)
        db.session.commit()
        log(f"created dataset {cfg['schema']}.{cfg['table']}")
    table.fetch_metadata()
    table.main_dttm_col = cfg.get("dttm_col")
    if not any(m.metric_name == "count" for m in table.metrics):
        table.metrics.append(SqlMetric(metric_name="count", verbose_name="Findings", expression="COUNT(*)"))
    calculated = {
        "finding_link": (
            "concat('<a href=\"', finding_url, '\" target=\"_blank\">#', toString(finding_id), '</a>')",
            "STRING", "Finding link"),
        "severity_rank": (
            "multiIf(severity='critical',1,severity='high',2,severity='medium',3,severity='low',4,5)",
            "INTEGER", "Severity rank"),
    }
    for col_name, (expr, ctype, verbose) in calculated.items():
        col = next((c for c in table.columns if c.column_name == col_name), None)
        if col is None:
            col = TableColumn(column_name=col_name, table=table)
            table.columns.append(col)
        col.expression = expr
        col.type = ctype
        col.verbose_name = verbose
        col.filterable = True
        col.groupby = True
    db.session.commit()
    return table


def upsert_role(name: str):
    from superset import security_manager

    role = security_manager.find_role(name)
    if role is None:
        role = security_manager.add_role(name)
        log(f"created role {name}")
    return role


def grant_dataset_access(role, table) -> None:
    from superset import security_manager

    pvm = security_manager.find_permission_view_menu("datasource_access", table.perm)
    if pvm is None:
        pvm = security_manager.add_permission_view_menu("datasource_access", table.perm)
    if pvm not in role.permissions:
        security_manager.add_permission_role(role, pvm)
        log(f"granted datasource_access on {table.perm} to {role.name}")


def upsert_rls(name, filter_type, roles, tables, group_key, clause, description) -> None:
    from superset import db
    from superset.connectors.sqla.models import RowLevelSecurityFilter

    rls = db.session.query(RowLevelSecurityFilter).filter_by(name=name).one_or_none()
    if rls is None:
        rls = RowLevelSecurityFilter(name=name)
        db.session.add(rls)
        log(f"created RLS filter {name}")
    rls.filter_type = filter_type
    rls.roles = list(roles)
    rls.tables = list(tables)
    rls.group_key = group_key
    rls.clause = clause
    rls.description = description
    db.session.commit()


def sql_list(values: list[str]) -> str:
    return ", ".join("'" + v.replace("'", "''") + "'" for v in values)


def upsert_users(users: list[dict]) -> None:
    from superset import db, security_manager

    password = os.environ.get("DEMO_USER_PASSWORD", "Passw0rd!")
    for spec in users:
        roles = [security_manager.find_role(r) for r in spec["roles"]]
        missing = [r for r, obj in zip(spec["roles"], roles) if obj is None]
        if missing:
            sys.exit(f"user {spec['username']}: unknown roles {missing}")
        user = security_manager.find_user(username=spec["username"])
        if user is None:
            security_manager.add_user(
                spec["username"], spec["username"], "Demo",
                f"{spec['username']}@example.local", roles, password=password,
            )
            log(f"created user {spec['username']}")
        else:
            user.roles = roles
            db.session.commit()


NO_TIME_RANGE = "No filter"
TREND_TIME_RANGE = "90 days ago : now"  # includes today; "Last quarter" ends at today 00:00


def upsert_dashboard(cfg: dict, table, viewer_roles: list) -> None:
    from superset import db
    from superset.models.dashboard import Dashboard
    from superset.models.slice import Slice

    ds = f"{table.id}__table"
    # Time range on found_at. Superset applies a chart's time_range to every query of the chart
    # (through its found_at TEMPORAL_RANGE filter). The status charts must show every open
    # finding, however old, so they use no range. Superset's "Last <period>" ranges end at today
    # 00:00 (a finding found today would be missing until tomorrow), so the trend chart's window
    # ends at "now" instead.
    charts = [
        ("Open findings", "big_number_total",
         {"metric": "count", "adhoc_filters": [_eq("status", "open")], **_big("open findings")}),
        ("Critical + high open", "big_number_total",
         {"metric": "count", **_big("critical / high"),
          "adhoc_filters": [_eq("status", "open"), _in("severity", ["critical", "high"])]}),
        ("Marked false positive (last 30 days)", "big_number_total",
         {"metric": "count", **_big("false positives"),
          "adhoc_filters": [_eq("status", "false_positive"),
                            {"expressionType": "SQL", "clause": "WHERE",
                             "sqlExpression": "last_status_update >= now() - INTERVAL 30 DAY"}]}),
        ("Findings by product suite and severity", "echarts_timeseries_bar",
         {"x_axis": "product_suite", "metrics": ["count"], "groupby": ["severity"],
          "stack": "Stack", "orientation": "vertical", "row_limit": 1000}),
        ("Findings over time by severity", "echarts_timeseries_line",
         {"x_axis": "found_at", "time_grain_sqla": "P1W", "metrics": ["count"],
          "groupby": ["severity"], "row_limit": 10000, "time_range": TREND_TIME_RANGE}),
        ("Findings by defect type", "pie",
         {"groupby": ["defect_type"], "metric": "count", "donut": True, "show_legend": True}),
        ("Top repositories (open)", "table",
         {"query_mode": "aggregate", "groupby": ["division", "product_suite", "repo", "source"],
          "metrics": ["count"], "adhoc_filters": [_eq("status", "open")],
          "order_desc": True, "timeseries_limit_metric": "count", "row_limit": 50}),
        # Aggregate mode (GROUP BY every column, one row per finding because finding_link
        # contains the id): Superset 6.1's raw mode does not expand calculated columns on
        # ClickHouse (it re-renders `col` as "col" and the lookup misses), aggregate mode does.
        ("Findings to review", "table",
         {"query_mode": "aggregate", "adhoc_filters": [_eq("status", "open")],
          "groupby": ["finding_link", "severity", "title", "product_suite", "product",
                      "repo", "source", "defect_type", "found_at"],
          "metrics": [],
          "order_by_cols": ['["severity_rank", true]', '["found_at", true]'],
          "allow_render_html": True, "row_limit": 1000}),
    ]

    old = db.session.query(Slice).filter_by(slice_name="Findings by scanner", datasource_id=table.id).all()
    for o in old:
        o.dashboards = []
        db.session.delete(o)
    if old:
        log("removed obsolete chart 'Findings by scanner'")

    slices = []
    for name, viz, extra in charts:
        params = {"datasource": ds, "viz_type": viz, "time_range": NO_TIME_RANGE,
                  "adhoc_filters": [], **extra}
        params["adhoc_filters"] = params["adhoc_filters"] + [_time_filter(params["time_range"])]
        slc = db.session.query(Slice).filter_by(slice_name=name, datasource_id=table.id).one_or_none()
        if slc is None:
            slc = Slice(slice_name=name, datasource_type="table", datasource_id=table.id)
            db.session.add(slc)
        slc.viz_type = viz
        slc.params = json.dumps(params)
        slices.append(slc)
    db.session.commit()

    dash = db.session.query(Dashboard).filter_by(slug=cfg["slug"]).one_or_none()
    if dash is None:
        dash = Dashboard(slug=cfg["slug"])
        db.session.add(dash)
        log(f"created dashboard '{cfg['title']}'")
    dash.dashboard_title = cfg["title"]
    dash.published = True
    dash.slices = slices
    dash.roles = viewer_roles  # DASHBOARD_RBAC: only these roles see the dashboard
    dash.position_json = json.dumps(_layout(slices))
    dash.json_metadata = json.dumps({
        "native_filter_configuration": [
            _native_filter("division", "Division", table.id, slices),
            _native_filter("product_suite", "Product suite", table.id, slices, parent="division"),
            _native_filter("product", "Product", table.id, slices, parent="product_suite"),
            _native_filter("source", "Source", table.id, slices),
            _native_filter("defect_type", "Defect type", table.id, slices),
            _native_filter("severity", "Severity", table.id, slices),
            _native_filter("status", "Status", table.id, slices),
        ],
        "color_scheme": "supersetColors",
        "refresh_frequency": 0,
        "cross_filters_enabled": True,
    })
    db.session.commit()


def _big(label):
    # Superset 6.x renamed the big-number caption to "subtitle"; keep the legacy
    # key too so the same params work on 4.x.
    return {"subtitle": label, "subheader": label, "header_font_size": 0.4,
            "subtitle_font_size": 0.15, "subheader_font_size": 0.15}


def _eq(col, val):
    return {"expressionType": "SIMPLE", "subject": col, "operator": "==", "comparator": val,
            "clause": "WHERE"}


def _in(col, vals):
    return {"expressionType": "SIMPLE", "subject": col, "operator": "IN", "comparator": vals,
            "clause": "WHERE"}


def _time_filter(time_range):
    return {"expressionType": "SIMPLE", "subject": "found_at", "operator": "TEMPORAL_RANGE",
            "comparator": time_range, "clause": "WHERE"}


def _native_filter(column, label, dataset_id, slices, parent=None):
    fid = f"NATIVE_FILTER-{column}"
    return {
        "id": fid, "name": label, "filterType": "filter_select", "type": "NATIVE_FILTER",
        "targets": [{"datasetId": dataset_id, "column": {"name": column}}],
        "controlValues": {"multiSelect": True, "enableEmptyFilter": False,
                          "defaultToFirstItem": False, "inverseSelection": False,
                          "searchAllOptions": False},
        "defaultDataMask": {"extraFormData": {}, "filterState": {}, "ownState": {}},
        "cascadeParentIds": [f"NATIVE_FILTER-{parent}"] if parent else [],
        "scope": {"rootPath": ["ROOT_ID"], "excluded": []},
        "chartsInScope": [s.id for s in slices], "tabsInScope": [], "description": "",
    }


def _layout(slices):
    """Three big numbers, then two charts per row, the review table full width."""
    pos = {
        "DASHBOARD_VERSION_KEY": "v2",
        "ROOT_ID": {"type": "ROOT", "id": "ROOT_ID", "children": ["GRID_ID"]},
        "GRID_ID": {"type": "GRID", "id": "GRID_ID", "children": [], "parents": ["ROOT_ID"]},
        "HEADER_ID": {"type": "HEADER", "id": "HEADER_ID", "meta": {"text": "Repository Scan Results"}},
    }
    rows = [slices[0:3], slices[3:5], slices[5:7], slices[7:8]]
    heights = [25, 60, 60, 80]
    for i, (row, h) in enumerate(zip(rows, heights)):
        row_id = f"ROW-{i}"
        pos["GRID_ID"]["children"].append(row_id)
        pos[row_id] = {"type": "ROW", "id": row_id, "children": [],
                       "parents": ["ROOT_ID", "GRID_ID"], "meta": {"background": "BACKGROUND_TRANSPARENT"}}
        for s in row:
            cid = f"CHART-{s.id}"
            pos[row_id]["children"].append(cid)
            pos[cid] = {"type": "CHART", "id": cid, "children": [],
                        "parents": ["ROOT_ID", "GRID_ID", row_id],
                        "meta": {"chartId": s.id, "sliceName": s.slice_name,
                                 "width": 12 // len(row) if len(row) > 1 else 12, "height": h}}
    return pos


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-demo-users", action="store_true", help="skip demo users (production)")
    parser.add_argument("--no-dashboard", action="store_true")
    args = parser.parse_args()

    cfg = yaml.safe_load(CONFIG_PATH.read_text())

    with app.app_context():
        from superset import security_manager
        from superset.utils.core import RowLevelSecurityFilterType as FT

        database = upsert_database(cfg["database"])
        tables = [upsert_dataset(database, d) for d in cfg["datasets"]]

        reader = upsert_role(cfg["reader_role"])
        for t in tables:
            grant_dataset_access(reader, t)

        unrestricted = [upsert_role(r) for r in cfg["unrestricted_roles"]]
        division_roles = {div: upsert_role(role) for div, role in cfg["divisions"].items()}
        suite_roles = {role: upsert_role(role) for role in cfg.get("suite_roles", {})}

        upsert_rls(
            "deny_all_by_default", FT.BASE, unrestricted, tables, "division", "1 = 0",
            "Fail-closed: hides every row unless a division filter (same group) re-opens it. "
            "Roles listed here are EXCLUDED and see all divisions.",
        )
        for div, role in division_roles.items():
            upsert_rls(
                f"division_{div}", FT.REGULAR, [role], tables, "division",
                f"division = {sql_list([div])}", f"{role.name} sees division '{div}'",
            )
        for role_name, suites in cfg.get("suite_roles", {}).items():
            upsert_rls(
                f"suite_{role_name.lower()}", FT.REGULAR, [suite_roles[role_name]], tables, "suite",
                f"product_suite IN ({sql_list(suites)})", f"{role_name} narrowed to suites {suites}",
            )

        if not args.no_dashboard:
            viewers = list(division_roles.values()) + [security_manager.find_role("Sec_Leadership")]
            upsert_dashboard(cfg["dashboard"], tables[0], viewers)

        if not args.no_demo_users:
            upsert_users(cfg.get("demo_users", []))

    log("done")


if __name__ == "__main__":
    main()
