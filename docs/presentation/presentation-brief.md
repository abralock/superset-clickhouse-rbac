# Brief: security findings dashboard, leadership presentation

## Instructions for the assistant

Create a PowerPoint presentation from this file.

- **Audience:** directors and a vice president. They are not deeply technical.
- **Goal:** get approval to pilot the dashboard with one division.
- **Format:** 16:9, 12 slides: 9 main and 3 backup. Follow the slide order below.
- **Template:** use our company PowerPoint template if one is available. Otherwise use the style at the end of this file.
- **Text:** use the slide text as written, or shorten it. Put the speaker notes in the notes pane, not on the slide.
- **Diagrams:** build slides 4, 5 and 11 from editable shapes and connectors, not pictures. Boxes and arrows are listed on each slide.
- **Facts:** use only facts from this file. Do not invent numbers, costs, dates, names or vendor comparisons.
- **Placeholders:** keep text in [square brackets] as it is, and list all placeholders when you finish.
- **Demo numbers:** every finding count comes from synthetic test data. Keep the "synthetic data" label wherever a count appears.

**Attach with this file:** `dashboard-leadership.png` and `dashboard-payments.png`. If they are missing, leave a labelled space for each picture.

## Background

Code scans of GitLab and Azure DevOps repositories produce security findings. DefectDojo already stores them. The new dashboard copies the findings into a reporting database and shows them to leaders. Everyone opens the same dashboard, but each division sees only its own findings. Security leadership sees all of them.

| Term | Meaning |
|---|---|
| Finding | One security problem reported by a scan |
| Triage | Reviewing a finding and deciding what to do, for example marking it false positive |
| Sync | The scheduled copy from DefectDojo to the dashboard |
| Division | One of the company's five business divisions |
| Product suite | A group of products owned by one division |

---

# Slides

## Slide 1: One view of our code security findings

**Layout:** cover, dark background

- Subtitle: Architecture, tools and a request to pilot with one division
- Footer: [Presenter] · [Team] · [Date]

**Speaker notes:** Thank you for the time. I will cover what this dashboard does, how it is put together, what is still open, and the one decision I need from you: approval to pilot it with one division.

## Slide 2: The ask: approve a pilot with one division

**Layout:** one introduction, then three cards. Highlight the third card.

Introduction: Code scans of our GitLab and Azure DevOps repositories produce findings in DefectDojo. This dashboard turns them into a view leaders can use, and limits each division to its own.

| Card | Text |
|---|---|
| What it gives us | Open critical and high findings, trends and the repositories that need attention, in one place. |
| What exists today | A working build, tested end to end on synthetic data and packaged to run without internet access. |
| What we need | A pilot division, a named owner, and servers with support time for the length of the pilot. |

**Speaker notes:** I am asking for a pilot, not a full rollout. The build works on test data. What we have not done is run it on our real findings with real users, and that is what the pilot is for. [Add one sentence on how divisions get this information today.]

## Slide 3: What leaders see

**Layout:** large picture on the left, four short points on the right

**Picture:** `dashboard-leadership.png`. It shows about 1,410 open findings, 355 critical or high, and 153 marked false positive in the last 30 days.

- **How much is open:** Totals, with critical and high called out.
- **Where it sits:** By product suite, repository and source system.
- **Which way it is going:** New findings by severity over 90 days.
- **What to do next:** Each finding links to its DefectDojo page.

Footer: Demo with synthetic data. These are not our company's results.

**Speaker notes:** This is the security leadership view. The numbers are made up for the demo, so please do not read them as our position. The point is the four questions it answers: how much, where, which direction, and what next.

## Slide 4: How it works: DefectDojo stays the source of truth

**Layout:** five boxes in a row joined by arrows, left to right. Show new parts in a dark color and existing parts in a light color.

| Order | Box | Text | Status |
|---|---|---|---|
| 1 | Scanners | Run in GitLab and Azure DevOps pipelines | In place |
| 2 | DefectDojo | Holds every finding and its status | In place |
| 3 | Airflow | Copies changes every 15 minutes | In place |
| 4 | ClickHouse | Stores findings for fast queries | New |
| 5 | Superset | Shows the dashboard, filtered by division | New |

Three points under the boxes:

- **One-way copy:** The dashboard never writes to DefectDojo.
- **Triage stays put:** Managers mark false positives in DefectDojo. The dashboard follows after the next sync.
- **Rebuildable:** If the dashboard is lost, a full sync restores the findings from DefectDojo.

**Speaker notes:** Read it left to right. The first three boxes already run here; the two dark ones are new. Findings flow one way. If the dashboard goes down, nobody loses findings or triage decisions, because those live in DefectDojo. Results can lag by about 20 minutes: up to 15 for the sync and up to 5 for the cache.

## Slide 5: System architecture

**Layout:** full-slide diagram with four groups, left to right

| Group | Box | Text in box |
|---|---|---|
| Code pipelines | GitLab | Scans run on repositories |
| Code pipelines | Azure DevOps | Scans run on repositories |
| Already in place | DefectDojo | Findings and triage status |
| Already in place | Airflow | Runs the scheduled sync |
| New: dashboard platform | ClickHouse | Findings and division map |
| New: dashboard platform | Superset | Dashboard, sign-in and division access rules |
| New: dashboard platform | PostgreSQL, Valkey | User roles, cache |
| People | Security leads | See every division |
| People | Division staff | See their own division |
| People | Managers | Review and triage |

| From | To | Label | Line |
|---|---|---|---|
| GitLab | DefectDojo | | Solid arrow |
| Azure DevOps | DefectDojo | | Solid arrow |
| DefectDojo | Airflow | Every 15 min | Solid arrow |
| Airflow | ClickHouse | | Solid arrow |
| ClickHouse | Superset | Read-only access | Solid arrow |
| Superset | PostgreSQL, Valkey | Internal storage | Dashed line, no arrow |
| Superset | Security leads, Division staff, Managers | | Solid arrows |
| Managers | DefectDojo | Managers mark false positives in DefectDojo. The next sync updates the dashboard. | Return arrow in a second color, routed below the groups |

The same diagram as Mermaid:

```mermaid
flowchart LR
  subgraph P["Code pipelines"]
    GL["GitLab"]
    AZ["Azure DevOps"]
  end
  subgraph E["Already in place"]
    DD["DefectDojo"]
    AF["Airflow"]
  end
  subgraph N["New: dashboard platform"]
    CH["ClickHouse"]
    SS["Superset"]
    PG["PostgreSQL, Valkey"]
  end
  subgraph U["People"]
    SL["Security leads"]
    DS["Division staff"]
    MG["Managers"]
  end
  GL --> DD
  AZ --> DD
  DD -->|Every 15 min| AF
  AF --> CH
  CH -->|Read-only access| SS
  SS -.-|Internal storage| PG
  SS --> SL
  SS --> DS
  SS --> MG
  MG -->|Mark false positives| DD
```

Footer: The new platform runs on company servers and needs no internet access.

**Speaker notes:** Follow the orange arrows. Scans from GitLab and Azure DevOps land in DefectDojo. Airflow copies changes into ClickHouse every 15 minutes, and Superset reads from there. The green line is the return path: managers triage in DefectDojo itself, never in the dashboard. Only the dark boxes are new.

## Slide 6: Same dashboard, but each division sees only its own

**Layout:** two pictures side by side, the same size

| Side | Heading | Picture |
|---|---|---|
| Left | Payments division: 357 open | `dashboard-payments.png` |
| Right | Security leadership: about 1,410 open | `dashboard-leadership.png` |

Text under the pictures: **No division assigned means no data shown.** An automated test checks what each type of user can see on every code change.

Footer: Demo with synthetic data.

**Speaker notes:** Demo moment. Log in as the payments user, then as security leadership: same page, different data. Then open a finding in DefectDojo, mark it false positive, run the sync and refresh the dashboard. If the demo fails, this slide is the backup.

## Slide 7: Why these tools

**Layout:** table, then one line about cost

| Tool | Status | Job | Why this one |
|---|---|---|---|
| DefectDojo | In place | Collects findings and triage decisions | Already our record of findings |
| Airflow | In place | Runs the scheduled copy | Already running; nothing extra to install in it |
| ClickHouse | New | Stores findings for reporting | Tested with 1 million findings: summary charts in under 0.1 seconds |
| Superset | New | Dashboards, login and access rules | Limits rows by division inside one shared dashboard |

**Cost:** all four are open source, so there is no licence fee. We pay in servers and in our own support time: [€__ per year] and [__ days per month].

**Speaker notes:** Two of the four tools are already here. The trade-off with open source is that there is no vendor to call, so our team carries support. Fill in the two cost figures before presenting. ClickHouse and Superset also use two small supporting services, PostgreSQL and Valkey, listed in the backup slide.

## Slide 8: What is proven and what is still open

**Layout:** two equal panels. Highlight the second one.

**Proven in testing**

- Each test user sees exactly the right rows
- Status changes in DefectDojo reach the dashboard
- A partial DefectDojo outage does not empty the dashboard
- All images pass our scan rule: no high or critical vulnerability that has a fix

**Still open**

- **Company login:** Active Directory sign-in is not tested yet
- **Real data:** only synthetic findings so far
- **Unfixed vulnerabilities:** about 24 high ones in the Superset image have no fix available and may need an exception
- **AI scanner:** dismissed false positives can return when code lines move

Do not soften or remove the open items.

**Speaker notes:** I would rather you hear the open items from me. Active Directory and real data are what the pilot will test. The unfixed vulnerabilities come from the base operating system, and security needs to decide whether to accept them. The AI scanner issue is in how findings are matched in DefectDojo, not in the dashboard, but users will notice it here.

## Slide 9: Decision today: approve the pilot

**Layout:** dark background, three steps, then the request

| Step | Name | Text | Owner and date |
|---|---|---|---|
| 1 | Set up | Install on company servers, connect DefectDojo and test company login. | [Owner] · [Date] |
| 2 | Pilot | One division uses it on real findings. We compare the counts with DefectDojo. | [Owner] · [Date] |
| 3 | Decide | We return with results, running cost and a rollout recommendation. | [Owner] · [Date] |

**We need from you:** A pilot division, a named service owner, and approval for servers and support time.

**Success:** The pilot succeeds if counts match DefectDojo, nobody sees another division's data, and managers use it for triage.

**Speaker notes:** This is the decision. If yes, I need three names: the pilot division, the service owner, and who approves the servers. The success criteria are proposals, so please challenge them now rather than at the end.

## Slide 10: Backup: likely questions

**Layout:** two-column table

| Question | Short answer |
|---|---|
| Why not use DefectDojo's own dashboards? | DefectDojo stays the place for triage. This adds a reporting view by division, which DefectDojo does not know about. |
| Why not buy a product? | [Confirm: no vendor comparison done yet.] The pilot will give us real needs and costs to compare against. |
| What if it goes down? | Reporting stops, but findings and triage continue in DefectDojo. |
| Does data leave our network? | No. It is built to run with no internet access. |
| Who supports it? | [Team and named owner]. This has to be settled before a rollout. |

**Speaker notes:** Use only if asked. Correct the vendor answer if a comparison has been done.

## Slide 11: Backup: how access is decided

**Layout:** decision diagram, left to right: Person signs in → Superset checks roles → four results

- Box 1: **Person signs in.** Opens the shared dashboard.
- Box 2: **Superset checks roles.** Applies the rule to every chart.

| Result | What the person sees |
|---|---|
| One division | Only that division's findings |
| Two divisions | Both, and nothing else |
| Security leadership | All divisions |
| No division (highlight) | No findings |

Footer: Platform administrators also see all divisions.

**Speaker notes:** Use only if asked. The default is to show nothing. A person sees findings only after a role grants them a division, so a missed setup step hides data instead of exposing it. An automated test checks these cases on every code change.

## Slide 12: Backup: technical details

**Layout:** table

| Component | Version | Licence | Role |
|---|---|---|---|
| Superset | 6.1.0 | Apache 2.0 | Dashboard, login, row-level access rules |
| ClickHouse | 25.8 LTS | Apache 2.0 | Findings database, read-only for Superset |
| PostgreSQL | 17 | PostgreSQL | Superset's users, roles and dashboards |
| Valkey | 8 | BSD | Cache |
| DefectDojo | 2.40, in place | BSD | Source of truth for findings |
| Airflow | 2.10, in place | Apache 2.0 | Sync every 15 minutes, full sync daily |

Footer: Release v6.1.0-r7. Sync also tested on Airflow 3.4.1.

**Speaker notes:** Use only if asked. Release r7 is the current packaged version, with image files that can be carried into the closed network.

---

## Placeholders to fill in

| Slide | Missing information |
|---|---|
| 1 | Presenter, team and date |
| 2 (notes) | How divisions get this information today |
| 7 | Server cost per year and support days per month |
| 9 | Owner and date for each step |
| 10 | Whether vendors have been compared, and who supports the service |

## Style, if there is no company template

| Use | Color |
|---|---|
| Light background | F6F7F4 |
| Dark background, headings, new components | 12263A |
| Body text | 3D4A5C |
| Existing components, neutral cards | E6ECE8 |
| Labels and return arrow | 0B6E69 |
| Main arrows | C2571A |
| Highlighted card | FBE6D3 |

Font: Arial. Titles 28 pt, body 14 to 18 pt, labels at least 12 pt. One message per slide.
