# AI Finding Identity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One file, `defectdojo/ai_findings.py`, that keeps an AI-reported issue the same DefectDojo finding when lines or wording change.

**Architecture:** Pure functions turn the team's scan JSON into findings with a stable ID and into a SARIF report. A thin
API class sends the report to `reimport-scan` and updates moved lines. `check` compares two scan files offline; `migrate`
moves marks from old findings to new ones.

**Tech Stack:** Python 3.8+, `requests`, SARIF 2.1.0, DefectDojo API v2 (2.40.3 and 3.6.201), pytest.

**Spec:** `docs/superpowers/specs/2026-12-26-ai-finding-identity-design.md`

## Global Constraints

- Python 3.8+, only `requests` besides the standard library. One file that works when copied alone (no import from this repo).
- No DefectDojo setting may need changing. Must work on 2.40.3 and 3.6.201.
- Never print a `name`, title, description, route, file path, token or HTTP response body. Messages name a finding by its
  1-based position in the scan file or by its DefectDojo number. HTTP errors show method, API path and status code only.
- A scan file without `"complete": true` (the JSON boolean) is refused before any request.
- Settings come from the environment: `DD_API_URL`, `DD_API_TOKEN`, `DD_VERIFY` (`true` default, `false`, or a CA bundle path).
- Expected errors raise `ScanError(Exception)`; `main` prints `error: <message>` to stderr and returns 1.
- Tests and docs use invented data only.
- Commit with the noreply address of the repo's git config, messages end with the `Co-Authored-By` and `Claude-Session` lines.
  Never push to `main`, never force-push. Do not touch the user's running `repo-scan-dashboard-*` containers.

## Review Focus

1. **A secret in `name`** (`AKIA...`, `ghp_...`, a password with symbols): refused, and the value appears nowhere (Task 1).
2. **Different checkout folders per run** (`/builds/7/app/x.py`): absolute paths are refused, or every run makes new IDs (Task 1).
3. **Lines as the AI writes them** (`"42"`, `"42-45"`, `null`): read as 42, 42 and no line, not a crash (Task 1).
4. **A finding marked false positive whose line moved:** updating the line must not reopen it (Task 4, both versions).
5. **`migrate` run twice, or before `send`:** the second run changes nothing; without new findings it stops (Task 3).

---

### Task 1: IDs, reading a scan, and `check`

**Files:**
- Create: `defectdojo/ai_findings.py`
- Test: `tests/unit/test_ai_findings.py` (put `defectdojo/` on `sys.path` at the top)

**Interfaces (produced):**
- `class ScanError(Exception)`
- `finding_id(type_name: str, item: dict, position: int) -> str`
- `read_scan(data: dict) -> dict` with keys `suite, repo, source, type` (str) and `findings`: a list of dicts
  `{id, label, file, line, title, description, severity, places}`, sorted by `id`; `places` is a sorted list of `(file, line or None)`;
  `file`/`line` are the first place; `label` is the name, or the normalised route, or `None` for unnamed
- `compare(old: dict, new: dict) -> dict` with keys `recognised, moved, new, gone` (ints), on two `read_scan` results
- `main(argv=None) -> int` with the subcommand `check OLD.json NEW.json`

**Rules:**
- ID parts are joined with `|`. Type slug: lower case, every run of other characters than `a-z0-9` becomes `-`, trimmed.
- An item with a `route` uses `slug|METHOD|route`: method upper case (missing: `ANY`); query and trailing `/` dropped; each
  `{x}`, `:x`, `<x>` segment becomes `{}`. Every other item uses `slug|file|name`; missing or blank `name`: `unnamed`.
- `file`: `\` becomes `/`, leading `./` dropped. Empty, absolute (`/...`, `C:/...`) or containing a `..` segment: refused.
- `name` must match `[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,99}` and must not look like a token: starts with `AKIA`, `ASIA`, `ghp_`,
  `gho_`, `ghs_`, `github_pat_`, `glpat-`, `sk-`, `xox` or `eyJ`, or has a run of 20 or more letters and digits that
  contains both a digit and a letter.
- An ID over 500 characters becomes `slug|sha256:<hex digest of the whole ID>`.
- `line`: int, or the leading digits of a string; missing, `null` or 0 means none.
- `severity`: Critical, High, Medium, Low, Info, any case. `title` is required. `description` defaults to `""`.
- Same ID several times: one finding, title and description of the first place, the highest severity, all places.
- Refused scans: `complete` is not `True`; blank `suite`, `repo`, `source` or `type`; `findings` is not a list.

- [ ] **Step 1: Write the failing tests**

```python
def scan(*items, **kw):
    return dict({"suite": "gateway", "repo": "shop", "source": "gitlab", "type": "Hardcoded Credential",
                 "complete": True, "findings": list(items)}, **kw)
def item(**kw):
    return dict({"file": "src/settings.py", "line": 42, "name": "DB_PASSWORD", "title": "Password in code",
                 "description": "text", "severity": "High"}, **kw)

def test_id_ignores_line_and_wording():
    a = read_scan(scan(item()))["findings"][0]
    b = read_scan(scan(item(line=97, title="Other words", description="x", file="./src\\settings.py")))["findings"][0]
    assert a["id"] == b["id"] == "hardcoded-credential|src/settings.py|DB_PASSWORD"

@pytest.mark.parametrize("route", ["/orders/{id}", "/orders/:id/", "/orders/<int:id>", "/orders/{order_id}?x=1"])
def test_route_forms_are_equal(route):
    assert finding_id("Missing SSO", {"file": "a.py", "method": "get", "route": route}, 1) == "missing-sso|GET|/orders/{}"

SECRETS = ["AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "p@ss word!", "a1b2c3d4e5f6a7b8c9d0e1f2"]
@pytest.mark.parametrize("secret", SECRETS)
def test_secret_as_name_is_refused_and_not_shown(secret, tmp_path, capsys):
    p = tmp_path / "s.json"; p.write_text(json.dumps(scan(item(), item(name=secret))))
    assert main(["check", str(p), str(p)]) == 1
    text = "".join(capsys.readouterr()); assert "finding 2" in text and secret not in text

@pytest.mark.parametrize("path", ["/builds/7/app/x.py", "C:\\app\\x.py", "../x.py", ""])
def test_unstable_path_is_refused(path):
    with pytest.raises(ScanError, match="finding 1"): read_scan(scan(item(file=path)))

@pytest.mark.parametrize("line,expected", [("42", 42), ("42-45", 42), (None, None), (0, None), ("", None)])
def test_line_forms(line, expected):
    assert read_scan(scan(item(line=line)))["findings"][0]["line"] == expected

def test_same_id_is_merged():
    f, = read_scan(scan(item(line=80, severity="Critical"), item(line=42)))["findings"]
    assert (f["line"], f["severity"], f["places"]) == (42, "Critical", [("src/settings.py", 42), ("src/settings.py", 80)])

@pytest.mark.parametrize("bad", [{"complete": "true"}, {"complete": False}, {"suite": " "}, {"findings": None}])
def test_bad_scan_is_refused(bad):
    with pytest.raises(ScanError): read_scan(scan(item(), **bad))

def test_unnamed_and_long_ids():
    assert finding_id("T", {"file": "a.py"}, 1) == "t|a.py|unnamed"
    assert len(finding_id("T", {"file": "d/" * 400 + "a.py", "name": "X"}, 1)) <= 500

def test_check_prints_only_counts(tmp_path, capsys):
    old = scan(item(), item(name="A"), item(name="GONE")); new = scan(item(line=50), item(name="A"), item(name="NEW"))
    paths = []
    for n, s in (("o", old), ("n", new)):
        p = tmp_path / n; p.write_text(json.dumps(s)); paths.append(str(p))
    assert main(["check"] + paths) == 0
    out = capsys.readouterr().out
    assert re.findall(r"(\d+) findings", out) == ["3", "3"]
    assert re.findall(r":\s+(\d+)(?! findings)\b", out) == ["2", "1", "1", "1"]   # recognised, moved, new, gone
    assert not any(x in out for x in ("settings", "DB_PASSWORD", "GONE", "NEW"))
```

- [ ] **Step 2:** Run `make test-unit`. Expected: the new file fails on import, all other tests pass.
- [ ] **Step 3:** Implement the interfaces above. `check` refuses two files whose suite, repo, source or type differ, and prints:

```
scan 1: 3 findings    scan 2: 3 findings
same finding, recognised:        2
same finding, line moved:        1  (included above)
new:                             1
gone:                            1
```

- [ ] **Step 4:** Run `make test-unit`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: stable IDs for AI scan findings, and a check that prints only counts`.

### Task 2: `send`

**Files:** Modify `defectdojo/ai_findings.py`; test `tests/unit/test_ai_findings.py`.

**Interfaces:**
- Consumes: `read_scan`, `ScanError`.
- Produces: `to_sarif(scan: dict) -> dict`; `tool_name(type_name: str) -> str` returning `"AI " + type_name`;
  `class Api` with `__init__(base, token, verify=True)`, `call(method, path, **kw) -> dict`, `list(path, **params) -> list`
  (follows pages, limit 500); `api_from_env() -> Api`;
  `send(api, scan: dict, keep_missing: bool = False) -> dict` with keys `sent, updated, test`.

**Rules:**
- One SARIF run. Driver name `tool_name(type)`. **One rule per finding**: `id` = `<slug>-<first 12 hex of sha256(ID)>`,
  `fullDescription.text` = the description (left out when empty), `properties["security-severity"]` = the severity word. This is
  how both versions take a severity and a description per finding.
- Result: `ruleId`, `message.text` = title, one location (first place; `region` left out without a line),
  `fingerprints` = `{"aiFinding/v1": ID}`.
- `POST reimport-scan/` as multipart with `scan_type=SARIF`, `product_type_name=<suite>`, `product_name=<suite>:<repo>`,
  `engagement_name=<source>`, `test_title=<type>`, `auto_create_context=true`, `deduplication_on_engagement=true`,
  `close_old_findings=true` (`false` with `keep_missing`). The Test number is `test_id` or `test` of the answer.
- Then list `findings/?test=<number>`, match on `unique_id_from_tool`, and `PATCH` only what differs: `line` and `file_path` of the
  first place, and, for findings with several places, `steps_to_reproduce` = `Reported at:\n- <file>:<line>` per place. When only
  one place is left and the field starts with `Reported at:`, set it to `""`. Never send `active`, `false_p` or any other status field.
- CLI: `send SCAN.json [--keep-missing]`, `-` reads stdin. Prints `12 findings sent to test 34, 3 updated`.

- [ ] **Step 1: Write the failing tests** with a `FakeApi` in the test file that records `call`s and returns canned findings:
  - `test_sarif_has_one_rule_and_fingerprint_per_finding`: two findings, one `Critical` without a line; assert driver name
    `AI Hardcoded Credential`, the two fingerprints, both `security-severity` values, no `region` for the second.
  - `test_send_uses_the_hierarchy`: assert the form fields above, exactly; `close_old_findings` is `false` with `keep_missing=True`.
  - `test_send_updates_only_what_changed`: existing findings at lines 42 and 50, scan at 97 and 50; assert exactly one PATCH, body `{"line": 97}`.
  - `test_send_updates_places`: merged finding gets `steps_to_reproduce` once; a second `send` with the same scan sends no PATCH.
  - `test_empty_complete_scan_is_sent` and `test_incomplete_scan_sends_nothing` (no `call` recorded).
  - `test_http_error_shows_no_body`: `Api` against a local `http.server` answering 400 with body `hunter2`; `ScanError` text has `400` and
    `reimport-scan/`, not `hunter2` and not the token.
  - `test_missing_settings`: without `DD_API_URL` or `DD_API_TOKEN` the error names the variable.
- [ ] **Step 2:** Run `make test-unit`. Expected: the new tests fail.
- [ ] **Step 3:** Implement. Timeout 300 s for the import, 60 s for other calls. Connection errors become `ScanError` with the exception's class name only.
- [ ] **Step 4:** Run `make test-unit`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: send AI findings to DefectDojo through reimport-scan`.

### Task 3: `migrate`

**Files:** Modify `defectdojo/ai_findings.py`; test `tests/unit/test_ai_findings.py`.

**Interfaces:**
- Consumes: `Api`, `read_scan`, `tool_name`.
- Produces: `plan_migration(scan: dict, old: list, new: list) -> dict` (pure; `old`/`new` are API findings) with keys
  `mark` (list of `(new_number, field, old_number)`, `field` is `false_p` or `out_of_scope`), `date` (list of `(new_number, "YYYY-MM-DD")`),
  `close` (old numbers), `decide`
  (list of `(reason, [old numbers])`); `migrate(api, scan, old_title=None, apply=False, marked_wins=False) -> dict` returning the plan.

**Rules:**
- Find Product and Engagement by exact name. New Test: title = type and `test_type_name` = `<tool_name> Scan (SARIF)`. Old Tests: every other Test of
  the Engagement whose title or `test_type_name` equals `old_title` (default: the type). No new Test or no old Test: `ScanError`.
- An old finding pairs with an ID when the file is one of its places and either the line is equal or the `label` appears as a whole word in
  the old title or description. More than one matching ID, or none: `decide`, reason `unclear`, only if the old finding is active or marked.
- Per ID, over its old findings: any accepted risk → `decide`, reason `risk accepted`. Marks of both kinds → `decide`, reason `different marks`.
  Marked and active copies together → `decide`, reason `some copies marked, some open`, unless `marked_wins`. Only marked → copy the mark.
  Only active → close them. With `marked_wins`: copy the mark and close the active copies. Closed and unmarked copies are ignored.
- A new finding that already has the mark is not marked again.
- Found date: the earliest `date` of **all** old findings paired with the ID, also closed copies and those under `decide`, when it is earlier than
  the new finding's `date`. `PATCH findings/<new>/` `{"date": ...}`. (Asked for by the user on 2026-12-26.)
- With `apply`: `PATCH findings/<new>/` `{<field>: true, "active": false, "verified": false}`; `POST findings/<new>/notes/`
  `{"entry": "<False positive|Out of scope> carried over from finding <old>"}`; then `POST findings/<old>/close/` `{"is_mitigated": true}`. Marks before closes.
- CLI: `migrate SCAN.json [--old-title TEXT] [--marked-wins] [--apply]`. Prints the four counts, every `decide` entry with its numbers, and
  without `--apply` the last line `Preview only. Nothing was changed. Add --apply to do it.`

- [ ] **Step 1: Write the failing tests**, one per rule: line match; moved line with the name in the title; name of another variable
  that only contains the label (`DB_PASSWORD_OLD`) does not match; two candidates are `unclear`; each `decide` reason; `marked_wins`; preview sends
  only GETs; `apply` sends marks before closes; a second `apply` on the resulting state plans nothing; `migrate` before `send` raises `ScanError`
  containing `run send first`; output holds no path, name or title.
- [ ] **Step 2:** Run `make test-unit`. Expected: the new tests fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `make test-unit`. Expected: all pass.
- [ ] **Step 5:** Commit: `feat: move old AI findings and their marks to the stable IDs`.

### Task 4: Proof on both DefectDojo versions

**Files:**
- Create: `tests/integration/test_ai_findings.py` (`MUTATES_DEFECTDOJO = True`, uses `dd_admin` and `API` of `dd.py`)
- Modify: `.github/workflows/ci.yml:92`: `T="tests/integration/test_e2e_sync.py tests/integration/test_ai_findings.py"`

**Interfaces:** Consumes `send`, `migrate`, `read_scan`, `Api`. The fixture makes a Product Type `ai-<uuid8>` and deletes it at the end.

- [ ] **Step 1: Write the tests**, each with its own repo name:
  - `test_moved_and_reworded_stays_one_finding`: same numbers after the second `send`, new line shown, severity `Critical` and the description arrived.
  - `test_false_positive_survives_a_moved_line`: mark through the API, `send` with another line; still `false_p`, not `active`, line updated.
  - `test_gone_then_back`: closed (`is_mitigated`), then active again with the same number; with `keep_missing=True` it stays active.
  - `test_types_do_not_close_each_other`: credential finding still active after the first and second `Missing SSO` send. (Fails on 2.40.3 if both types share a tool name.)
  - `test_same_variable_twice_stays_one_finding`: two places, both moved in the second scan; one finding, both new places in `steps_to_reproduce`.
  - `test_empty_scan_closes_only_its_type`.
  - `test_migrate`: old findings created with `POST findings/` in a `Manual Code Review` Test, one false positive, one out of scope, one open; `send`, preview
    (nothing changed), `apply`, then `send` with moved lines: both marks still there, the original found dates kept, old open finding closed, a second `apply` plans nothing.
- [ ] **Step 2:** Push the branch and open a **draft** pull request; CI runs both jobs (the local Docker VM has too little free memory).
  Expected: `build-scan-test` (3.6.201) and `sync-defectdojo-2-40` pass, and both logs show the new tests as passed, not skipped.
- [ ] **Step 3:** Prove the trap test works: on a throwaway commit in a `tmp/` branch make `tool_name` return `"AI Scan"`; expected: `test_types_do_not_close_each_other`
  fails on 2.40.3. Delete the branch.
- [ ] **Step 4:** Commit: `test: AI finding identity on DefectDojo 3.6.201 and 2.40.3`.

### Task 5: Guide

**Files:**
- Create: `docs/AI_FINDINGS.md`
- Modify: `AGENTS.md` (§3 file list; new §5 section "AI scan findings"; §9 row "An AI finding comes back as new"), `README.md` (link)

- [ ] **Step 1:** Write the guide in this order: what goes wrong with `POST findings/`; the JSON file with one credential and one SSO example; the prompt
  text for the AI (exact `name` as written in the code, `method` and `route`, path from the repo root, never the secret in any field); replacing the insert call
  with `send`; GitLab and Azure pipeline steps; `check` at the office, sharing only the counts; first `send`, then `migrate` preview, then `--apply`, on the same commit the
  old findings came from; limits. Say plainly that the token check on `name` is a guess and cannot recognise a short password, and that a
  title or description containing the secret is stored in DefectDojo.
- [ ] **Step 2:** Run the guide's own JSON examples through `check` and confirm exit code 0.
- [ ] **Step 3:** Run `make test-unit` and `make scan-repo`. Expected: pass, no secrets reported (the invented tokens in the tests must not trip the scan;
  build them from parts if they do).
- [ ] **Step 4:** Commit: `docs: guide for AI scan findings`, push, wait for all four CI jobs, mark the pull request ready. Do not merge.
