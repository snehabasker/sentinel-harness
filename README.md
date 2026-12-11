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

## Results so far (dev split — prompt development)

Local **Ministral 3 8B** (Ollama, 8 GB laptop GPU), 101 Semgrep alerts sampled across all categories
of the dev split:

| | precision | false alarms | real bugs kept | Benchmark score (TPR−FPR) |
|---|---|---|---|---|
| Semgrep alone | 0.772 | 23 | 78 | 0.285 |
| Semgrep + triage (prompt v3) | **0.960** | **3** | 71 | **0.328** |

- **87% of false alarms removed**; 7 real bugs dropped; median ~30 s and 2 model calls per alert.
- Reading the 7 misses (`sentinel show <run> <case>`) found systematic causes, not noise: the model
  applied injection-style "is the input attacker-controlled?" reasoning to weak-hash alerts, and
  dismissed findings as "just test code". **Every wrong dismissal had confidence 1.0** — self-reported
  confidence is useless as a safety threshold here.
- Prompt v4 (per-weakness checklists carried in the alert, see below) is being evaluated on the same
  alerts. **The held-out test split (70% of cases) is run once, with the final prompt** — those are the
  numbers that will go here.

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

1. **M1 (this)** — triage agent; test-split result; tools-vs-single-shot ablation; Mistral API vs local.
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
