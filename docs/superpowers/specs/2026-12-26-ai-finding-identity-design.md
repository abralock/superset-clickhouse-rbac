# One finding stays one finding: AI scan results in DefectDojo

Date: 2026-12-26. Status: approved by the user (2026-12-26).

## Intent

The team's AI scan reports issues such as a hardcoded credential or an endpoint without SSO. The team's own script puts
them into DefectDojo through its API, in the usual layout (Product Type = suite, Product = `<suite>:<repo>`, Engagement =
source system, Test = type). When a developer moves a line, the same issue comes back as a new finding, and a
false-positive decision is lost. The same issue must stay the same finding.

## Goals

- A moved line or other AI wording creates no new finding, and the false-positive mark stays.
- Works on DefectDojo 2.40.3 and 3.6.201 without changing a DefectDojo setting.
- Existing findings are moved over once, with their false-positive marks.
- The team can prove it on real data inside the company network from counts alone.

## Non-goals

- Changing the AI scan itself, except for one extra label per finding.
- Recognising a finding after its file or route was renamed. It counts as new.
- Recognising the same issue across GitLab and Azure DevOps.

## Must never happen

- A secret value in an ID, a log line or an error message.
- A failed or partial scan closing findings.
- Real findings leaving the company network.

## Constraints

Python 3.8+, only `requests`. One file that can be copied into the company network. The team's script is not visible to us.

## Approaches

1. **SARIF file with our own ID, sent to `reimport-scan`. Chosen by the user.** Works with default settings, and
   DefectDojo does the comparing, closing and reopening. The line number has to be updated afterwards.
2. DefectDojo's generic format. Simpler JSON, but it ignores the ID unless an admin changes a setting that affects every
   generic import.
3. Keep `POST /findings/` and look the ID up first. We would write closing, reopening and false-positive handling ourselves.

## What was tested (invented findings, both versions, 2026-12-26)

| Case | Result |
|---|---|
| Line moved and text reworded | same finding, false-positive mark kept; the line number shown stays the old one |
| Line updated through the API, then the next scan | same finding, new line kept |
| Not reported any more, then reported again | closed, then reopened as the same finding |
| `POST /findings/` of the same 2 findings, twice | 4 findings |
| Two types with the same tool name | 2.40.3: the first import of the second type **closed** the open findings of the first. 3.6.201: no effect |
| Two types with a tool name each | no effect on each other, both versions |
| Same ID twice in one file | 3.6.201 drops the ID, and the findings come back as new after a move |
| Import into an existing Test of another type | 3.6.201 refuses it |
| New Test, false-positive mark copied, old finding closed | both survive the next scan |

## Design

One file, `defectdojo/ai_findings.py`, with three commands. The team's script writes a small JSON file per repo and type
and calls it instead of creating findings itself.

    {"suite": "gateway", "repo": "shop", "source": "gitlab", "type": "Hardcoded Credential", "complete": true,
     "findings": [{"file": "src/settings.py", "line": 42, "name": "DB_PASSWORD",
                   "title": "...", "description": "...", "severity": "High"}]}

**ID**

| Type | ID |
|---|---|
| Hardcoded Credential | type, file, `name` (the variable or config key) |
| Missing SSO | type, HTTP `method`, `route` (`/orders/{id}`, `/orders/:id` and `/orders/<id>` are equal) |
| Any other type | type, file, `name` |

- `name` must look like a variable or key. Anything else stops the run, and the message gives only the position in the
  file, never the value. A credential without a name is sent as `unnamed`: all of those in one file are one finding.
- The same ID several times in a scan becomes one finding that lists every place under Steps to Reproduce. (Changed while
  planning: a re-import does not refresh the description, so the list would go stale there.)

**`send`** builds the SARIF file, sends it to `reimport-scan`, then updates the line of findings that moved.

- The tool name is `AI <type>`, so types cannot close each other. The dashboard shows the type as
  `AI Hardcoded Credential Scan (SARIF)`.
- It refuses a file without `"complete": true`. An empty, complete scan closes the findings of that type.
- An issue the AI misses once is closed and reopens when it is seen again. `--keep-missing` leaves such findings open.

**`check`** compares two scan files of one repo and prints only counts: recognised, line moved, new, gone. It contacts nothing.

**`migrate`** runs once per repo, after the first `send`. It only reports what it would do unless `--apply` is given.

- (Changed after the review.) A mark is copied only when the old text names the variable, or method and route; an equal line is enough only
  with `--same-commit`. It pairs old and new findings by type, file and line. It copies false positive and out of scope with a note, then closes
  the old finding. It deletes nothing.
- Pairs that are unclear, copies whose marks disagree, and accepted risks are left alone and listed by finding number for
  a person to decide.
- The new finding gets the earliest found date of its old copies, so trends and ages stay right. (Asked for by the user.)
- `--marked-wins` (added while planning): when some copies are marked false positive and others are open, the mark wins. Off by
  default. Without it these are left for a person.
- Closed old findings stay in the dashboard's history as mitigated or false positive.

## Limit

The ID is as stable as the label. If the AI calls the same variable `DB_PASSWORD` once and `settings.DB_PASSWORD` the next
time, that is two findings. The guide includes prompt text that asks for the exact name from the code, and `check` shows
how often it goes wrong.

## Proof

- Unit tests for the ID, merging, refusals and the counts, including that a secret-looking `name` never reaches the output.
- An integration test of every row in the table above, in CI, on 3.6.201 and 2.40.3.
- A guide, `docs/AI_FINDINGS.md`: the JSON file, the prompt text, the pipeline step, `check` at the office, then `migrate`.

## Left to the builder

Names of functions, the wording of messages, and IDs over DefectDojo's length limit (hash them).
