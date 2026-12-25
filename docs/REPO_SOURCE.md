# Repo source: telling GitLab and Azure DevOps repos apart

The dashboard's **Source** column and filter show which system a repo lives in: `gitlab` or `azure-devops`.
In DefectDojo one **Product** is one repo, named `<suite>:<repo>`, and each source system that holds the repo is
one **Engagement** of it, named `gitlab` or `azure`. The rules, the earlier layout and the pipeline examples are in
[AGENTS.md §5 "DefectDojo sync"](../AGENTS.md#defectdojo-sync-replaces-connect-scanner-data); this page shows the
flow and what it looks like.

## Flow

Two pipelines scan a repo that has the same name, `payments-api`, in GitLab and in Azure DevOps. Each one imports
into its own Engagement, so the findings, and the false-positive decisions made on them, never mix.

```mermaid
flowchart LR
    subgraph DD["DefectDojo"]
        PT["Product Type gateway<br/>(product suite)"] --> P["Product<br/>gateway:payments-api"]
        P --> E1["Engagement<br/>gitlab"]
        P --> E2["Engagement<br/>azure"]
    end
    GL["GitLab CI<br/>repo payments-api"] -- "reimport-scan<br/>product_name=gateway:payments-api<br/>engagement_name=gitlab" --> E1
    AZ["Azure Pipelines<br/>repo payments-api"] -- "reimport-scan<br/>product_name=gateway:payments-api<br/>engagement_name=azure" --> E2
    E1 --> SYNC["Sync (Airflow DAG / make sync)<br/>repo = Product name after the colon<br/>source = Engagement name"]
    E2 --> SYNC
    SYNC --> CH[("ClickHouse<br/>repo, source columns")]
    CH --> SS["Superset dashboard<br/>Source column and filter"]
```

How the sync picks the two values for each finding (`repo_and_source()` in `airflow/dags/dd_sync/transform.py`):

```mermaid
flowchart TD
    A["Engagement name of the finding"] --> B{"The whole name is gitlab,<br/>azure or azure-devops?<br/>(case-insensitive)"}
    B -- "yes" --> N1["source = gitlab or azure-devops<br/>repo = Product name after the first ':'"]
    B -- "no: the earlier layout" --> C["repo = Engagement name"]
    C --> D{"Text before the first ':'"}
    D -- "gitlab" --> G["source = gitlab"]
    D -- "azure or azure-devops" --> Z["source = azure-devops"]
    D -- "no ':' or another prefix" --> T{"Finding has a tag<br/>scm:name?"}
    T -- "yes" --> TS["source = that name, lower-case<br/>(several: sorted, comma-joined)"]
    T -- "no" --> N["source = empty"]
```

Set `deduplication_on_engagement=true` at import: if duplicate detection is on in DefectDojo (it is off by default), a
finding that exists in both systems is otherwise marked as a duplicate, and the dashboard shows it for one of them only. Renaming a Product or an Engagement does not
change the findings' `last_status_update`, so only the full sync (daily, or `make sync-full`) picks up a rename.

## What it looks like

Screenshots of the test setup with DefectDojo 3.6.201 and Superset 6.1.0. The same Trivy report was imported twice with
the `reimport-scan` request from AGENTS.md §5 into the Product `gateway:payments-api`, once with `engagement_name=gitlab`
and once with `engagement_name=azure`. DefectDojo 3.6 calls a Product Type *Organization* and a Product *Asset*.

**1. DefectDojo, the Product's Engagements.** One Product, two Engagements, three findings in each.

![DefectDojo product gateway:payments-api with the engagements gitlab and azure](images/defectdojo-36/05-engagements-gitlab-azure.png)

**2. DefectDojo, the GitLab Engagement.** The **Repo** row is the `source_code_management_uri` sent at the first import
(for people reading DefectDojo; the sync does not use it).

![DefectDojo engagement gitlab](images/defectdojo-36/06-engagement-gitlab.png)

**3. Superset dashboard** (as `payments_manager`, Product filter `gateway:payments-api`). "Top repositories (open)" and
"Findings to review" show the repo `payments-api` once per source; the **Source** filter narrows it to one system.

![Top repositories with one row per source](images/defectdojo-36/07-superset-two-sources.png)

![Findings to review with the source column](images/defectdojo-36/08-superset-findings-to-review.png)

Screenshots of the earlier layout (`gitlab:<repo>` Engagements, DefectDojo 2.40.3) are in
[images/repo-source](images/repo-source).
