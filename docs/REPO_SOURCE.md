# Repo source: telling GitLab and Azure DevOps repos apart

The dashboard's **Source** column and filter show which system a repo lives in: `gitlab` or `azure-devops`.
The value comes from the **Engagement name** in DefectDojo (Engagement = repo): the import pipeline names it
`gitlab:<repo>` or `azure:<repo>`. The rules, the fallback and the pipeline examples are in
[AGENTS.md §5 "DefectDojo sync"](../AGENTS.md#defectdojo-sync-replaces-connect-scanner-data); this page shows the
flow and what it looks like.

## Flow

Two pipelines scan a repo that has the same name, `payments-api`, in GitLab and in Azure DevOps. Each one imports
into its own Engagement, so the findings, and the false-positive decisions made on them, never mix.

```mermaid
flowchart LR
    subgraph DD["DefectDojo"]
        PT["Product Type gateway<br/>(product suite)"] --> P["Product payments-api"]
        P --> E1["Engagement<br/>gitlab:payments-api"]
        P --> E2["Engagement<br/>azure:payments-api"]
    end
    GL["GitLab CI<br/>repo payments-api"] -- "reimport-scan<br/>engagement_name=gitlab:payments-api" --> E1
    AZ["Azure Pipelines<br/>repo payments-api"] -- "reimport-scan<br/>engagement_name=azure:payments-api" --> E2
    E1 --> SYNC["Sync (Airflow DAG / make sync)<br/>source = prefix of the Engagement name"]
    E2 --> SYNC
    SYNC --> CH[("ClickHouse<br/>repo, source columns")]
    CH --> SS["Superset dashboard<br/>Source column and filter"]
```

How the sync picks the value for each finding (`repo_source()` in `airflow/dags/dd_sync/transform.py`):

```mermaid
flowchart TD
    A["Engagement name of the finding"] --> B{"Text before the first ':'<br/>(case-insensitive)"}
    B -- "gitlab" --> G["source = gitlab"]
    B -- "azure or azure-devops" --> Z["source = azure-devops"]
    B -- "no ':' or another prefix<br/>(for example a typo gitlb:)" --> T{"Finding has a tag<br/>scm:name?"}
    T -- "yes" --> TS["source = that name, lower-case<br/>(several: sorted, comma-joined)"]
    T -- "no" --> N["source = empty"]
```

`repo` keeps the full Engagement name, prefix included. Renaming an Engagement does not change the findings'
`last_status_update`, so only the full sync (daily, or `make sync-full`) picks up a rename.

## What it looks like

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
