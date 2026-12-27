# Reports

`assayly run` writes two human reports next to `findings.json` and `findings.sarif`:

- `report.md`: Markdown that pastes into a pull request, a ticket or a wiki;
- `report.html`: one self-contained page (inline styles, no scripts, nothing fetched; a
  Content-Security-Policy of `default-src 'none'` keeps it that way), readable offline and printable.

Both are built only from the run's `findings.json` and a **report profile**, so
`assayly report <run dir>` can render them again later, with another profile or with assessor score
overrides, without re-running the checks. The run directory also holds `report-profile.json`,
the resolved profile of its reports (taxonomies included), and `assayly report` uses it unless
`--report-profile` names another; that one is recorded in its place once both reports have been
rendered with it (the command prints which profile it used). The record is read from the run
directory, which others may write or send, so it never selects templates: a record that names a
custom template directory is refused, and the operator passes the profile again. A run
made with an older Assayly has no rule descriptions; the report then lists the checks
that recorded none, and their findings are scored only where the profile maps their rules.

## What a report contains

Both formats hold the same sections in the same order; the HTML report draws the severities, the
scores and the files read as bars, and prints on A4 with page numbers.

| Section | Content |
|---|---|
| First page | The result in one or two sentences; a notice when checks read less than half of a main type of code (at least 10% of the code files); **Do now**: confirmed critical findings, and critical or high ones about credentials others may read; confirmed findings, questions to review, fixes, and code files opened by a check; findings by severity; a 0-5 score per area; what was audited, and that no person reviewed it |
| 1. What to do first | The first fixes (5 by default): why each matters, the fix, where, usual effort and a suggested date |
| 2. All fixes and open questions | Every confirmed fix (`F-01`, `F-02`, ...) and every question for a person to confirm or dismiss (`R-01`, ...), never counted as confirmed. Findings are grouped per check, rule and title: each vulnerable package is one fix, 30 locations of one problem are one fix. Fixes with a finding on the same line name each other |
| 3. What was and was not checked | Files by type with how many a check read; the limits of the run: network access, checks that did not run and why, parts a check could not analyse, run notes; the checks behind each area; what to hand to a person who tests the running system |
| 4. Details and evidence | Per fix or question: message, evidence and location of the first three findings and of every later one with a proof test, the others on one line each; published weaknesses of a package as a table; why it matters and the fix, when the rule gives them; for a confirmed fix, when it is done; the rule, tool and classifications (their list versions are in section 5). At most 200 findings by default; the report counts those it leaves out |
| 5. Known risks | One row per item of each registered list (OWASP LLM Top 10 2025 and OWASP Agentic Top 10 2026 by default): findings with their references, no finding, nothing to check, not fully analysed, or not covered by the checks that ran; other classifications (CWE, OWASP Top 10) with counts |
| 6. Method, scores and tools | How severity, order, dates and scores come about; assessor adjustments with their reasons; rules that inform no area; the measured accuracy of the published [demo benchmark](demo/benchmark.md), labelled as measured on the demo, not on the target; every check with its outcome (passed, found issues, nothing to check, skipped, error), files, counts, tools and message; run id and times |

There is no overall score: one number would hide what was not checked.

Code snippets are never copied into a report (a snippet may hold a secret); they stay in
`findings.json`. A report never says "secure", "compliant" or "certified": a top score means that no
issue was found by the checks that ran, and the report says so.

## Scores

Each dimension is scored from the confirmed findings mapped to it:

- **not assessed** when no check that informs the dimension ran (skipped, errored, not installed);
- **n/a** when every check that informs it and ran found no file it applies to (no MCP
  configuration, no scheduled job it can read, no code calling an LLM) and nothing was found: a
  full score would claim more than was checked. Runs made before Assayly 0.3 did not record this and score as
  before;
- otherwise the maximum (5), capped by the worst confirmed severity (low 4, medium 3, high 2,
  critical 1), and 0 from three critical findings on;
- findings to review cap it at 4, but never count as confirmed;
- **too little read** instead of a score when checks opened less than half of the project's code
  files and nothing was confirmed in the area;
- **partial** coverage when a check that informs it did not run or could not analyse every file.

Every number above is a profile value. An assessor can replace a score with a reason; the report
then leads with the assessor's score and shows the computed one beside it.

## Report profile

The shipped profile is
[`src/assayly/reporting/data/profile.yaml`](../src/assayly/reporting/data/profile.yaml). A profile
file given with `assayly run --report-profile <file>`, `report_profile` in the run configuration, or
`assayly report --report-profile <file>` is merged over it: mappings merge key by key, lists and
scalars replace. An invalid profile stops the command before any check runs (exit code 2).

| Key | Meaning |
|---|---|
| `dimensions` | List of `{id, title, description}`. Replace the list to add, remove or rename dimensions. |
| `scoring` | `max_score`; `caps` (worst confirmed severity -> highest score); `floor` (`{severity, count, score}`); `review_cap`. |
| `severity_weights`, `effort_weights` | Order of the fixes that share a bucket: severity weight x effort weight (effort `S` hours, `M` days, `L` weeks). With the shipped values the severity decides, then the shorter work. |
| `default_effort` | Effort of a rule that nothing describes. |
| `limits` | `top_fixes`, `review_items`, `locations_per_fix`, `appendix_findings`. |
| `roadmap` | Ordered rules `{bucket, status?, severity?, effort?, credential?}`; a fix gets the bucket, its suggested date, of the first rule whose given conditions all match. Fixes are listed in the order of the buckets. The last rule must have no conditions, so nothing drops out. |
| `taxonomies` | Lists for the risk register: shipped ids (`owasp-llm-top10-2025`, `owasp-agentic-top10-2026`) or taxonomy files relative to the profile. |
| `rules` | Extra rule mappings `{check?, match, dimension?, effort?, coverage_gap?, credential?, why?}`; they win over what checks declare, whose `credential` and `why` stay unless the entry sets them. Without `check`, an entry classifies findings but claims no coverage. |
| `templates` | A directory, relative to the profile, whose `report.md.j2` / `report.html.j2` replace the shipped ones. |

Example: a privacy dimension fed by a vendor check, a harsher high cap, and an internal list:

```yaml
dimensions:
  - {id: security, title: Security}
  - {id: privacy, title: Privacy, description: Personal data in logs, prompts and exports.}
scoring:
  caps: {high: 1}
taxonomies: [owasp-llm-top10-2025, internal-controls.yaml]
rules:
  - {check: vendor.pii, match: pii-*, dimension: privacy, effort: S}
```

A taxonomy file names the list exactly as findings classify it:

```yaml
id: internal-controls
name: Internal Controls        # Classification.taxonomy
version: "2026.1"              # Classification.taxonomy_version
source: https://wiki.example/controls
read: "2026-12-02"
items:
  - {id: IC-01, title: Access reviews}
```

## How checks describe their rules

A check may declare `report_rules` (a tuple of `RuleInfo`) and `report_covers` (a tuple of
`Classification`, the taxonomy items it looks for). The built-in packs keep both as data in
`report-rules.yaml` and load them with `declared_rules`:

```python
from assayly.checks import Check, declared_rules


class MyCheck(Check):
    id = "my.check"
    title = "My check"
    report_rules, report_covers = declared_rules("my_package", id)
```

```yaml
# my_package/report-rules.yaml
my.check:
  rules:
    - {match: my-check-unreadable, coverage_gap: true}
    - match: my-rule-*
      dimension: security
      effort: S
      why: Anyone who can read the project could use the key, if it still works.
  covers:
    - {taxonomy: OWASP LLM Top 10, version: "2025", ids: [LLM02:2025]}
```

`match` is a rule id, a prefix ending in `*`, or `*`; the first matching entry wins, so exact ids go
first. `why` says in a sentence or two, for a reader who does not write code, what can go wrong and under
which condition; `credential: true` marks a rule that reports a credential others may read, whose
serious confirmed findings are due first. Rules and covers are recorded on the check's result
in `findings.json` (`rules`, `covers`), so a report can be rendered again later. A finding whose
rule nothing describes is listed as not scored, never dropped. Claim a taxonomy item in `covers` only when the check always tests it.

A check that sets `reports_inputs = True` calls `ctx.note_input(path)` (a POSIX path relative to
the target) for each file it finds it applies to, where it makes that decision rather than for every
file it walks. The count is recorded as `inputs`; with none, the report says "nothing to check" and
the check's dimensions can read n/a. A check that reads files of any type with exclusions of its own
(a secrets scan) sets `reads_all_types = True` instead: it records no count and is named apart
below the files-by-type table. A check that sets neither records no count, and the report treats
it as before. The files-by-type table says which checks read each type; a check may look for one
narrow thing in a file (model ids, say), so "read" is not "reviewed".

## Assessor overrides

```yaml
# overrides.yaml (one engagement)
scores:
  permissions:
    score: 2
    reason: The service-role key is shared with the support tool (interview, 2026-12-02).
```

```bash
uv run assayly report runs/<tenant>/<run-id> --overrides overrides.yaml
uv run assayly report runs/<tenant>/<run-id> --report-profile client.yaml --format html
```

Each override needs a known dimension, a score within the profile's scale and a non-empty reason.
`assayly report` exits with 0 when every report was written, 1 when one failed to render (the others
are still written), 2 when the run, profile or overrides cannot be used or a report cannot be
stored. A `findings.json` that does not hold together (a finding, evidence, inventory or proof
test of another tenant or run, a proof test of a finding that is not confirmed, two findings with
one id or two proof tests with one path) is refused.
Reports are written like those of `assayly run` (owner-only files on POSIX).

## Custom templates

Templates are code: Jinja runs without a sandbox, so use only template directories you trust,
and only through a profile you pass yourself.

Templates are Jinja2 and receive one variable, `view` (see `assayly.reporting.view.ReportView`).
Every `{{ value }}` is escaped by the environment for the output format (Markdown: inline markup,
links, raw HTML, table pipes and block markers at the start of a value; HTML: element content and
quoted attributes), so values from the target cannot change the document. `raw("...")` marks trusted
literal markup. A macro's output is a plain string whose values are already escaped inside, so wrap
the call in `raw(...)` (see `score_text` in the shipped templates). Filters that return markup
(`safe`, `e`, `tojson`) and `raw(value)` bypass the escaping: never apply them to target data.
Bare URLs in text are left as they are, so a Markdown viewer may turn them into links that show
their full address. A template that does not
compile stops the command before any check runs; one that fails while rendering is reported, and
`findings.json` and SARIF are still written.

## Limits

- Scores summarise what the enabled checks can see. Several dimensions (reliability, governance,
  maintainability) have few rules today, so they often read "not assessed" or rest on one check.
- The register says "no finding" only for items a check that ran claims to cover; everything else
  reads "not covered by the checks that ran".
- Suggested dates and effort are typical for the kind of fix; nothing about the project is known.
- A run made before Assayly 0.6 recorded no `why` and no `credential`. Rendered again it has the new
  layout, with the order and dates of the profile recorded with it, or of the shipped one when
  there is no record.
- Grouping is per check, rule, status and title; a group carries the fix of its most severe
  finding. Checks that word one problem differently in different places (some Semgrep rules) give
  one fix per wording.
