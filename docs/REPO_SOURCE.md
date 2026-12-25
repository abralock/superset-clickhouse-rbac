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

Set `deduplication_on_engagement=true` at import: otherwise DefectDojo marks a finding that exists in both systems
as a duplicate, and the dashboard shows it for one of them only. Renaming a Product or an Engagement does not
change the findings' `last_status_update`, so only the full sync (daily, or `make sync-full`) picks up a rename.

## What it looks like

**The screenshots show the earlier layout**, which the sync still reads: the Engagements are named
`gitlab:payments-api` and `azure:payments-api` in a Product `payments-api`. With the layout above the Product is
`gateway:payments-api`, the Engagements are `gitlab` and `azure`, and the dashboard's repo column reads `payments-api`
for both.

These screenshots come from the local demo stack (DefectDojo 2.40.3, the corporate version, and Superset 6.1.0; DefectDojo 3.6 looks slightly different). Two Trivy reports were
imported with the `reimport-scan` request from AGENTS.md §5, once with `engagement_name=gitlab:payments-api` and
once with `engagement_name=azure:payments-api`, into the same Product `payments-api`.

**1. DefectDojo, Product → Engagements.** One Product, two Engagements: the GitLab repo (3 findings) and the
Azure DevOps repo (2 findings).

![DefectDojo product with the engagements gitlab:payments-api and azure:payments-api](images/repo-source/01-dd-two-engagements.png)

**2. DefectDojo, the GitLab Engagement.** The name carries the prefix; the **Repo** row is the
`source_code_management_uri` sent at the first import (for people reading DefectDojo; the sync does not use it).

![DefectDojo engagement gitlab:payments-api](images/repo-source/02-dd-engagement-gitlab.png)

**3. DefectDojo, the Azure DevOps Engagement.**

![DefectDojo engagement azure:payments-api](images/repo-source/03-dd-engagement-azure.png)

**4. Superset dashboard** (as `payments_user`, Product filter `payments-api`). "Top repositories (open)" and
"Findings to review" show the two repos side by side with `source` = `gitlab` and `azure-devops`; the
dashboard's **Source** filter (in the filter panel, not shown) narrows it to one system.

![Superset dashboard showing the source column for both repos](images/repo-source/04-superset-source-column.png)
