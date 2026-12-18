# Forge-only findings and the osv.dev check

`vulnforge audit` reports source-level findings: functions the project's own code
ranks as risky, optionally confirmed by a sanitizer. This document covers the
step that decides whether osv.dev already knows about each of them, so the
report can separate "already recorded upstream" from "Forge-only".

## What the report does

Every finding carries one of three labels:

| Label        | Meaning                                                                   |
| ------------ | ------------------------------------------------------------------------- |
| `known`      | An osv.dev advisory for this project names the flagged function.          |
| `not-in-osv` | osv.dev was asked and no advisory for this project names that function.   |
| `unchecked`  | The check did not run or could not finish. Nothing is claimed either way. |

The markdown report groups findings under `Not in osv.dev: Forge-only findings`
and `Already recorded in osv.dev`, and the JSON report carries the same split in
`summary.forgeOnly`, `summary.knownToOsv` and each finding's `osv` field.

## Two numbers, two meanings

Every finding carries a `score`, and a finding can also carry a Forge model
score. They are not the same number:

| Field         | What it is                                                                                                                                                                                                                                  |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `score`       | The deterministic ranker's score: sink weights, input reachability and any tool evidence. Always present. Higher is more suspicious. Not a probability.                                                                                     |
| `forge.score` | The fine-tuned model's `logit(yes) - logit(no)` for the function, plus `candidate` (score >= threshold). Present only when `--forge` runs against a local endpoint or `--forge-scores` imports a file. Uncalibrated: 0 is not "50% likely". |

Without `--forge` or `--forge-scores`, the report says `Forge: not scored (no
model score for this function)` and only the ranker score is shown. It never
invents a model score.

## The severity band

Every finding also carries a `severity` word: `critical`, `high`, `medium` or
`low`. It is a heuristic band derived from the lead score alone, and the bands
live in one place in code (`packages/scanner/src/lead-severity.ts`):

| Band       | Lead score |
| ---------- | ---------- |
| `critical` | >= 12      |
| `high`     | >= 9       |
| `medium`   | >= 6       |
| `low`      | < 6        |

They are **not CVSS**: no vector, no base score, no CVE. The CLI, the markdown
report and the dashboard all print that next to the word. The Forge model score
is never folded into the band: a lead keeps the band its ranker score earns, and
the model score is shown beside it as a separate signal.

The cut points come from the score distribution of real audits, not from a round
guess. The ranker adds sink weights (`gets` 10, `system` 9, `strcpy` 7,
`sprintf` 6, `malloc` 2), multiplies by 1.6 when the function itself reads
outside data (1.3 when it is only reachable from one that does) and by 1.5 when
two tools agree on it. One heavy sink reached from input therefore lands near
11; two heavy sinks, or a heavy sink agreed on by a second tool, clear 12.
Measured on December 18, 2026: md4c's 25 reported leads ran 3.00 to 13.65 and
split 1 / 4 / 4 / 16 across critical, high, medium and low; parson ran 4.00 to
7.80; inih 1.00 to 3.90. Critical stays rare, which is what makes it useful.

The band appears in the ranked CLI rows, the TOP LEAD block, the markdown
report (in each finding, and as the `## Leads at a glance` table) and the
dashboard (the results table and the top-lead card). The JSON report carries it
as `severity` on every finding and on `topLead`.

## Which advisories are asked for

`OSS-Fuzz` is the only osv.dev ecosystem that indexes a project's own source
code: one package per fuzzed project, and each entry names the crashing function
in its summary (`Stack-overflow in parse_array`) and its crash state.

Package names come from three places, and nothing else:

1. `--osv-package <name>`, repeatable.
2. The scanned folder's own name.
3. The git remote's repository name, when the folder is a checkout
   (`https://github.com/cktan/tomlc99.git` → `tomlc99`).

Each name is queried once, plus a lowercase variant when it differs. The query
carries no version, so osv.dev answers with the project's whole advisory list.

## How a finding is matched

An advisory counts as evidence only if it names the flagged function:

- The advisory **summary** names it (`... in parse_array`). Strongest evidence.
- The advisory's **crash state or text** contains it as a whole word.
- `main`, `fuzz` and `LLVMFuzzerTestOneInput` only count from the summary: a
  crash-state stack frame named `main` says nothing about this bug, and nearly
  every project has a `main`.

A project having advisories is not evidence that a particular finding is known.
An advisory about `json_tokener_parse_ex` does not make a finding in
`printbuf_memappend` known, and advisories that never name a function (most CVE
records) never match. Those stay visible in `osv.advisories` at the top level of
the report.

If osv.dev cannot be reached, every finding stays `unchecked`, the report says
so, and no finding is called Forge-only. An unreachable database never becomes
a claim of novelty.

## Flags

| Flag                    | Effect                                                                                                |
| ----------------------- | ----------------------------------------------------------------------------------------------------- |
| (default)               | Ask osv.dev and label every finding.                                                                  |
| `--osv-package <name>`  | Add a package name to ask about; repeatable.                                                          |
| `--no-osv`              | Skip the check; findings stay `unchecked`.                                                            |
| `--offline`             | Same as `--no-osv`: no network during the audit.                                                      |
| `--forge-scores <file>` | Attach scores a batch run wrote. No model, no GPU on this machine. Cannot be combined with `--forge`. |

### What counts as a lead

Test and harness code is skipped by default, because a file written to feed a
function is not code that ships: the folders `test`, `tests`, `testing`,
`unittest`, `unittests`, `testsuite`, `testdata`, `examples`, `fuzz`, `bench`
and `benchmarks`, and the files `test_*.c`, `harness_*.c`, `*_harness.c`,
`*_afl.c`, `fuzz_*.c`, `example.c` and `demo.c` (any C/C++ extension).
`--include-tests` puts them back. `vulnforge audit` prints the file and function
counts it mapped, so the difference is visible in the run itself. The folders
`harness` and `harnesses` are skipped for the same reason.

A copy or allocation is not a lead by itself either. The report reads the size
argument and says what it can see: a constant or `sizeof` of the destination
(weak), the source buffer's own length such as `strlen(src)` (weak: only a
smaller destination would overflow), a parameter (ranked), or a local value the
audit could not trace (ranked, and the sentence says so). A bare local name is
followed through up to two assignments in the same function, so
`len = strlen(s); memcpy(p, s, len)` reads as the source's own length. `free()`
is reported as "later uses of this pointer were not tracked", because the audit
does not track them.

A printf-style call is a lead only when its format argument is not a string
literal. `printf("done %d\n", n)` cannot be a format-string bug on its own, so
it is not counted; `printf(fmt, n)` is. This applies to `printf`, `fprintf`,
`snprintf` and `syslog`, each with the format in the argument position the C
standard gives it.

## In the dashboard

The Results tab shows both sides of a project in one place: the osv.dev
advisories for its dependencies, and the source leads the audit ranked, split
into Forge-only and known-to-osv.dev, each row with its ranker score, its
severity band, its Forge score and its label. Two chips above them say whether the dependency scan and
the source audit each ran, and a not-analyzed panel names every analysis that
was skipped with the reason the server gave, such as "no package.json,
package-lock.json or requirements.txt found" or "no C/C++ sources under this
path; the source audit reads C and C++ only". A project with one side analyzed
never looks like the other side found nothing.

The audit writes only its top N ranked leads into the report (`--top`, default
20). When it ranked more than the report holds, the Results screen says how many
are listed and how to get the rest.

`vulnforge dashboard --audit <file>` opens an audit JSON as the first screen
instead of waiting for a scan:

```
vulnforge audit C:\targets\tomlc99 --top 10 --out audit
vulnforge dashboard --audit audit.json
```

The two labels in the dashboard are the same coverage facts as in the CLI, not
severities: `FORGE-ONLY` means osv.dev has no advisory naming that function,
`OSV-KNOWN` means one does. Without `--audit`, the Results tab fills in as
soon as a scan finishes.

## Getting the Forge model score without loading the laptop

The audit never runs the model itself. Scores arrive one of two ways: a local
endpoint (`--forge` with `VULNFORGE_SOURCE_ENDPOINT`, which needs the adapter on
that machine), or a scores file (`--forge-scores scores.json`) written by a batch
run somewhere else, usually a free Colab T4.

1. On the audit machine, build the function map. This is a local parse, no model:

   ```
   node packages/cli/dist/bin.js map /path/to/project --out project-map.json
   ```

2. In Colab, score the functions. Upload `project-map.json`, the project folder
   and the adapter folder (or clone the project there):

   ```
   !git clone https://github.com/seif2222/VulnForge /content/VulnForge
   %cd /content/VulnForge
   !pip install -q "peft>=0.21.2" "transformers>=5" accelerate
   !python scripts/forge_score_functions.py --project /content/tomlc99 --map /content/project-map.json --adapter /content/adapter --out /content/forge-scores.json --limit 40
   ```

   `--limit` scores the riskiest functions first (most sinks first), so a small
   run still covers what the audit ranks highly. The script uses the same prompt,
   the same yes/no token check and the same score as the local service, because
   it imports them from `scripts/forge_source_server.py`.

   `scripts/forge_score_colab.ipynb` is the same run as a ready notebook: open it
   in Colab, pick a T4 runtime, set the project, map, evidence and arm C adapter
   paths, and it checks them, scores the functions and prints the top scores
   before you download the file.

3. Download `forge-scores.json` and run the audit against it:

   ```
   node packages/cli/dist/bin.js audit /path/to/project --forge-scores forge-scores.json --out forge-audit
   ```

The file holds `modelId`, `adapterSha256`, `generatedAt`, `scored`, `skipped` and
one entry per function (`functionId`, `file`, `function`, `score`). The audit
matches a score to a lead by function id first, then file and name, then the name
alone when the file holds exactly one entry for it. Leads with no entry stay
unscored, and entries that match nothing are counted in the report notes, so a
stale or wrong-project file shows up instead of quietly scoring the wrong code.

Limits worth knowing: functions longer than 3,500 characters are skipped, not
truncated, exactly as the local service refuses them. A score is the model's
logit margin, not a probability, and importing a file does not mean the model ran
on the machine doing the audit.

## Recorded runs (December 4, 2026)

Real runs against `api.osv.dev`, not recordings:

- `tomlc99` (`cktan/tomlc99`, 98 functions in 5 files, 29 leads): the top 10
  leads were all Forge-only. osv.dev holds no OSS-Fuzz advisory for `tomlc99`.
  The same checkout with `--include-tests` maps 99 functions in 6 files, and its
  top lead is `unittest/t1.c:7 main` (score 20.8): the test file outranks every
  real function, which is why it is skipped by default.
- The same run through the dashboard (`dashboard --audit audit.json`): the
  Forge-only table lists all 10 shown leads with ranker and Forge scores, and
  the known-to-osv.dev table is empty, as the CLI says.
- `json-c` (203 functions, 44 leads, 20 reported): all 20 Forge-only. osv.dev
  holds one advisory for `json-c` (`OSV-2020-252`, naming
  `json_tokener_parse_ex`), which none of the reported leads matched.
- A two-function probe project whose git remote is `json-c` and which defines
  `json_tokener_parse_ex`: that finding came back `known` with
  `https://osv.dev/vulnerability/OSV-2020-252`, and the neighbouring
  `my_own_parser` stayed Forge-only. This exercises the match path on real data.

## What this does not prove

- **Not novelty.** osv.dev not recording a bug means osv.dev does not record it.
  It does not mean the bug is new, unpublished, or real. OSS-Fuzz only covers
  projects that were fuzzed there.
- **Not identity of code.** The match is by function name within a project, not
  by comparing code. Two projects with a same-named function, or a project that
  renamed its folders, can be mislabelled in either direction.
- **Not a severity rating.** No CVE is assigned and no CVSS score is computed.
  The `severity` word on a finding is a heuristic band read off the ranker
  score (see above); it is not a rating of the bug, and source findings never
  enter the dependency scan's `--fail-on` gate.
- **Not a confirmation.** A lead stays a lead until a sanitizer fires on a
  reproducible input. `not-in-osv` plus `potential` is a review candidate, not a
  vulnerability.

## Cost

The check is a handful of HTTPS requests to `api.osv.dev` and nothing else: no
GPU, no local model, no build. A small project finishes in about a second. The
expensive parts of an audit are `--codeql` and `--fuzz`, which compile and run
code; on a laptop with 4 GB of VRAM leave both off unless you mean it, and
neither uses the GPU.
