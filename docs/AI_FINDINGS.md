# AI scan findings: the same issue stays the same finding

For a team whose own script puts AI scan results into DefectDojo. Works with DefectDojo 2.40.3 and 3.6.201, with their
default settings. All data on this page is invented.

## The problem

`POST /api/v2/findings/` always creates a new finding, also when the same issue is already there. `import-scan` makes a new
Test on every run. And where DefectDojo does compare, it uses the line number and the description by default, so a moved
line or other words from the AI make a new finding. The false-positive decision stays behind on the old one.

`defectdojo/ai_findings.py` gives each issue an ID that contains neither:

| Finding | ID |
|---|---|
| With a `name` | type, file, name: `hardcoded-credential\|src/settings.py\|DB_PASSWORD` |
| With a `route` | type, method, route: `missing-sso\|GET\|/api/orders/{}` |

It then sends the scan to `reimport-scan`, and DefectDojo compares the IDs:

| In the new scan | Result |
|---|---|
| Same ID, other line or words | the same finding; the line is updated; its decision stays (false positive, out of scope, accepted risk) |
| New ID | a new finding |
| ID not reported any more | the finding is closed, and reopened if it comes back. DefectDojo 3.6 removes an **accepted risk** when it closes a finding this way, so that one comes back open |

Title, description and severity stay as they were in the first scan.

## 1. Copy one file

`defectdojo/ai_findings.py` needs Python 3.8+ and `requests`, nothing else from this repository.

## 2. Write a JSON file instead of creating findings

One file per repo **and type**. Your script already knows the first four values: they are the names it uses today.

```json
{
  "suite": "gateway",
  "repo": "shop",
  "source": "gitlab",
  "type": "Hardcoded Credential",
  "complete": true,
  "findings": [
    {"file": "src/settings.py", "line": 42, "name": "DB_PASSWORD",
     "title": "Database password in code", "description": "The password is written in the settings file.",
     "severity": "High"}
  ]
}
```

```json
{
  "suite": "gateway",
  "repo": "shop",
  "source": "gitlab",
  "type": "Missing SSO",
  "complete": true,
  "findings": [
    {"file": "src/orders.py", "line": 10, "method": "GET", "route": "/api/orders/{id}",
     "title": "Endpoint without SSO", "description": "Anyone on the network can read orders.",
     "severity": "Medium"}
  ]
}
```

| Field | Meaning |
|---|---|
| `suite`, `repo`, `source`, `type` | Product Type; Product `<suite>:<repo>`; Engagement; Test title. The same spelling on every run |
| `complete` | `true` only when the scan of the **whole repo** finished. Anything else is refused, because findings missing from a partial scan would be closed |
| `findings` | an empty list means: nothing found. It closes the open findings of this type |
| `file` | path from the root of the repo, not the folder of the build machine |
| `name` | the variable or configuration key, exactly as in the code. **Never the secret value.** Without a name, all unnamed findings of one file become one |
| `method`, `route` | for endpoints, instead of `name`. `/orders/{id}`, `/orders/:id` and `/orders/<id>` are the same |
| `line`, `description` | optional |
| `severity` | `Critical`, `High`, `Medium`, `Low` or `Info` |

The same ID several times in a scan becomes one finding. All its places are listed under *Steps to Reproduce*.

### Ask the AI for the right words

The ID is only as stable as `name` and `route`. Add this to the prompt of the scan:

```text
For every hardcoded credential, return "name": the variable, constant or configuration key that holds it, copied
character by character from the code, without the object, class or module in front of it. If it has no name, leave "name" out.
Never return the secret value itself, not in "name", not in "title" and not in "description".
For every endpoint without SSO, return "method" and "route" exactly as the code declares them, including the prefix of the router.
Return "file" as the path from the root of the repository.
```

## 3. Try it with two scans: only counts are shown

Scan the same commit twice, or scan before and after a change, and compare. This contacts nothing:

```bash
python ai_findings.py check scan-1.json scan-2.json
```

```text
scan 1: 40 findings    scan 2: 41 findings
same finding, recognised:       38
same finding, line moved:        6  (included above)
new:                             3
gone:                            2
```

The output holds no names, paths or titles, so it can be shared where the findings cannot. Two scans of the **same commit** should give `new: 0` and `gone: 0`. What is left over there is the AI: it missed an issue, or it
used another name for it. If that happens often, improve the prompt first.

## 4. Send

```bash
export DD_API_URL=https://defectdojo.example DD_API_TOKEN=...   # DD_VERIFY=/path/ca.pem for an internal CA
python ai_findings.py send scan.json
```

- In a pipeline this one line replaces the calls that create findings. Run it for the main branch only: scans of other branches would close
  and reopen findings. `DD_API_URL` and `DD_API_TOKEN` are pipeline variables; mark the token as masked (GitLab) or secret (Azure DevOps).

  ```yaml
  # GitLab CI
  ai-findings:
    script:
      - ./your-ai-scan --output scan.json      # your own scan step
      - python ai_findings.py send scan.json
    rules:
      - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  ```

  ```yaml
  # Azure DevOps Pipelines
  - script: |
      ./your-ai-scan --output scan.json
      python ai_findings.py send scan.json
    condition: and(succeeded(), eq(variables['Build.SourceBranch'], 'refs/heads/main'))
    env:
      DD_API_URL: $(DD_API_URL)
      DD_API_TOKEN: $(DD_API_TOKEN)
  ```

- `Look again: ...` lists findings that somebody marked (for example false positive) and that are now in more places than before. The mark
  covers the new place too, and nobody has looked at it yet.
- `... findings sent are missing or closed ...` means that DefectDojo did not take over the scan as expected. Check that Test before relying on it.
- The token's user must be allowed to import into the Product Type and edit its findings (2.40: Writer or higher, and the right to create Product Types
  if the first import has to create them).
- An issue the AI misses once is closed, and reopened when it is seen again. `--keep-missing` leaves such findings open; then somebody has to close
  what was really fixed.
- The defect type on the dashboard becomes `AI Hardcoded Credential Scan (SARIF)`. Each type needs its own tool name: with a shared one,
  DefectDojo 2.40 closes the open findings of one type when another type is imported for the first time.

## 5. Move the old findings over, once per repo and type

After the first `send`, every issue is there twice: the old finding and the new one. On the test DefectDojo first:

```bash
python ai_findings.py migrate scan.json            # a preview; changes nothing
python ai_findings.py migrate scan.json --apply
```

- Use the scan file you just sent. The preview lists every step by finding number: open a few in DefectDojo before you add `--apply`.
- **False positive and out of scope** are copied, with a note, only when the old finding is in the same file and its title or description names the
  variable, or the method and the route. The same line alone is not enough: another issue can be there by now. Those are listed for you.
- If the old findings come from the **same commit** as this scan, `--same-commit` accepts an equal line as well.
- An old **open** copy is closed when its file is the same and its line or its text matches: the new finding has taken its place.
- The new finding gets the earliest found date of its old copies. Nothing is deleted.
- Old findings are looked for in the Tests of this Engagement whose title or test type equals `type`. Another name: `--old-title "AI scan"`.
- Also listed for you to decide: accepted risks, unclear matches, issues that are now in several places, and copies that disagree. Where one copy is marked and a later copy
  is open, `--marked-wins` copies the mark. Look at the preview before you use it: the mark hides the finding.
- Running it again is safe.

## Limits

- A renamed file, variable or route is a new finding.
- **One decision covers every place with the same ID**: the same variable name twice in a file (for example in a test class and in a
  production class), all unnamed credentials of a file, or the same method and route in two services of one repo. `send` tells you when a
  marked finding gets more places.
- The script refuses a `name` that looks like a key or token, but that is a guess: **a short password that looks like a word is not
  recognised**. A secret in the title or description is stored in DefectDojo like any other text.
- The same issue in GitLab and in Azure DevOps is two findings, one per Engagement.
- Closed old findings stay in DefectDojo and count as mitigated or false positive on the dashboard.
