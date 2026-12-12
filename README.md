# sentinel-harness

**Agentic triage of security-scanner alerts with Mistral models — measured against ground truth, not vibes.**

SAST tools over-report. On the [OWASP Benchmark](https://owasp.org/www-project-benchmark/) (2,740 Java
servlets, each labelled "really vulnerable" or not), Semgrep's Java + OWASP rules flag 1,482 cases and
**512 of those are false alarms**. Every one costs an analyst minutes. This repo puts an LLM agent
between the scanner and the developer: it reads the flagged code, follows the data flow into helper
classes and config, and either keeps the alert or dismisses it with an auditable reason.

The question it answers is the one a security team actually asks before deploying such a thing:
*how many false alarms does it remove, and how many real bugs does it throw away?*

```
Semgrep ──► alerts ──► triage agent (Mistral model + read-only tools) ──► keep / dismiss + reasoning + fix
                                │                                              │
                       scoped workspace                                 append-only audit log
                 (case file, helpers, config only)                (verdicts + full transcripts)
```

## Results — held-out test split

Local **Ministral 3 8B** (Ollama, 8 GB laptop GPU), prompt `triage-v4` frozen on the dev split before
the test split was run once. **334 test-split alerts** (stratified: up to 40 per weakness category;
none of these cases were seen while developing the prompt):

| | precision | false alarms | real bugs kept | Benchmark score (TPR−FPR) |
|---|---|---|---|---|
| Semgrep alone | 0.671 | 110 | 224 | 0.256 |
| Semgrep + triage agent | **0.893** | **26** | 218 | **0.367** |
| Semgrep + same model, no tools (ablation) | 0.872 | 30 | 205 | 0.337 |

- **76% of false alarms removed** (84 of 110; 95% CI 68–83%) while dropping **6 of 224 real bugs
  (2.7%; 95% CI 1.2–5.7%)**. Median 30 s and 2 model calls per alert; 0 crashed alerts (2 hit the step
  limit and stayed open, as designed).
- **Tools matter for safety, not for headline precision.** Without the read tools (same model, same
  prompt, source only) the model removes almost as many false alarms but **drops 19 real bugs instead of
  6** — 3× more missed vulnerabilities, for a 3× latency saving. The agent spends its extra step reading
  helper classes and config, which is exactly where the single-shot model guesses wrong.
- Gains are largest where the scanner is weakest: XPath injection 0.16 → 0.85, path traversal
  0.34 → 0.70, command injection 0.28 → 0.60, LDAP injection 0.10 → 0.55 (Benchmark score per category,
  `runs/test-ministral8b-agent-v4/metrics.json`).
- **Remaining errors, read one by one:** 3 of the 6 dropped real bugs are the model mis-evaluating a
  constant condition or `switch` (e.g. `(7 * 42) - num > 200`) and concluding the tainted value never
  reaches the sink. Next step: a deterministic constant-folding tool rather than asking an 8B model to
  do arithmetic.

### How the prompt got there (dev split, 101 alerts)

| prompt | false alarms left (of 23) | real bugs dropped (of 78) | score |
|---|---|---|---|
| v2 — general rules | 3 | 7 | 0.328 |
| v3 — + "weak-primitive alerts are not about taint" | 3 | 7 | 0.328 |
| **v4 — per-weakness checklist carried in each alert** | 4 | **2** | **0.348** |

Reading the dev misses (`sentinel show <run> <case>`) found systematic causes, not noise: the model
applied injection-style "is the input attacker-controlled?" reasoning to weak-hash alerts, and
dismissed findings as "just test code". A general rule in the system prompt (v3) moved the errors
around; carrying only the relevant checklist in the alert (v4) fixed them. **Every wrong dismissal had
confidence 1.0** — self-reported confidence is useless as a safety threshold here.

Semgrep finds nothing for `weakrand` and `securecookie` with these rulesets, so triage cannot help
there: recall is the scanner's job, precision is the agent's.

## Design decisions

- **Fail-safe by construction.** The agent can only dismiss an alert by submitting a schema-valid
  `false_positive` verdict. Model errors, malformed output, context overflow or running out of steps all
  *keep* the alert open for a human. A triage layer that silently drops findings when it breaks is worse
  than none.
- **The workspace is a security boundary.** Tools are read-only and path-checked: the case under review,
  application helper classes, and two config files. Ground-truth labels, other cases and anything outside
  the checkout are unreachable (tested with traversal attempts).
- **Context engineering over prompt length.** The alert message carries the numbered source (licence
  header stripped, original line numbers kept) and only the checklist for its own weakness type:
  injection checklists trace source → sink; weak-primitive checklists say data flow is irrelevant and ask
  which algorithm actually runs.
- **Honest evaluation.** Deterministic 30/70 dev/test split by hash of case name; prompts change only
  after reading dev failures; each run records model, mode and `PROMPT_VERSION` and refuses to mix
  versions. Latency is reported as a median (a sleeping laptop turned one call into 11 hours).
- **Same harness, cloud or on-prem.** One message format for the Mistral API (`mistralai` SDK) and a
  local Mistral model via Ollama — the deployment choice regulated clients care about.
- **Recover from model mistakes.** When the 8B model writes invalid JSON in a tool call, Ollama returns
  HTTP 500; the loop turns that into a tool error the model can correct instead of a dead alert.

## Run it

```bash
pip install -e ".[dev,scan]"
sentinel fetch-benchmark                # sparse clone: test cases, helpers, labels
sentinel scan                           # Semgrep p/java + p/owasp-top-ten -> data/scans/semgrep.json
sentinel baseline                       # scanner-only metrics per split

ollama pull ministral-3:8b
sentinel triage --run dev-v4 --split dev --per-category 12 --backend ollama
sentinel triage --run api --split dev --per-category 12 --backend mistral --model mistral-medium-latest  # needs MISTRAL_API_KEY
sentinel evaluate dev-v4 --min-confidence 0.0
sentinel show dev-v4 BenchmarkTest00961  # verdict + full transcript + ground truth
```

Runs are resumable: re-running the same command skips finished alerts and retries failed ones.
`--mode single-shot` removes the read tools (ablation: does tool use matter?).

## Layout

| module | role |
|---|---|
| `benchmark.py` | labels, CWE mapping + aliases, dev/test split |
| `scan.py` | Semgrep JSON → findings → one alert per (case, CWE), Benchmark scoring rule |
| `tools.py` | scoped read-only workspace, tool schemas, verdict schema |
| `triage.py` | system prompt, per-weakness playbooks, fail-safe agent loop, resumable runner |
| `llm.py` | Mistral API + Ollama backends, retries, overflow / malformed-call handling |
| `evaluate.py` | confusion matrices, Benchmark score, per-category table, cost |

## Roadmap

1. **M1 (this)** — triage agent, held-out test result, tools-vs-single-shot ablation (done); constant-folding tool; Mistral API vs local.
2. **M2** — lab pentest agent against local vulnerable containers only, behind a scope guard
   (allow-listed hosts/tools, every command logged, destructive actions need approval); metrics include
   *attempted scope violations*.
3. **M3** — per-client scenario configs, MCP server for the tools, one-page solution brief.

## Caveats

- The OWASP Benchmark is public and old enough to be in training data; per-category results and the
  read-the-failures workflow matter more than the headline number.
- Some Benchmark labels encode conventions (e.g. tainted data passed only as an environment variable to
  `Runtime.exec` is *not* command injection). Where a dev failure was a convention rather than a model
  mistake, the checklist states the security reasoning explicitly.

The Benchmark's code is not redistributed here (GPL-2.0, fetched on demand). This repo: Apache-2.0.
