"""The triage agent: one alert in, one auditable decision out.

Fail-safe by construction: the agent can only *dismiss* an alert by submitting a valid false_positive
verdict. Model errors, malformed output, or running out of steps all keep the alert open for a human —
a triage layer that silently drops findings when it breaks is worse than no triage layer.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock

from sentinel.benchmark import Case, case_file
from sentinel.llm import ChatModel
from sentinel.scan import Alert
from sentinel.tools import TOOL_SPECS, ToolError, Workspace, numbered, parse_verdict

PROMPT_VERSION = "triage-v3"
MAX_STEPS = 8

SYSTEM_PROMPT = """\
You are an application-security engineer triaging static-analysis alerts for a Java web application.
A scanner raised the alert below. Scanners over-report: your job is to decide whether the weakness is
really there, so that developers only see real issues. Be rigorous, not optimistic: when the code
really is unsafe, say true_positive.

How to decide:
1. Injection-type alerts (SQL, command, LDAP, XPath, path traversal, XSS, trust boundary):
   trace the value from the HTTP request (parameter, header, cookie, query string) to the sink.
   It is a false positive if the value that reaches the sink is NOT attacker-controlled: e.g. it is
   overwritten by a constant, chosen by a condition that is always true/false at runtime, taken from a
   collection slot that holds a constant, or passed through real neutralisation (parameterised query,
   proper encoding/escaping, strict allowlist). Evaluate constant expressions and branches yourself.
   Also check HOW it reaches the sink: being part of the query/command/path/markup is what matters
   (e.g. for Runtime.exec, a value passed only in the environment array does not inject a command).
2. Weak crypto / hash / randomness / cookie alerts are NOT about taint: where the input data comes
   from is irrelevant (hashing a constant with MD5 is still a weak-hash finding). Decide only whether
   the weak primitive is ACTUALLY used at runtime —
   algorithm names may come from resources/benchmark.properties; java.security.SecureRandom is strong,
   java.util.Random and Math.random() are not; a cookie is secure only if setSecure(true) is called.
3. Helper classes (helpers/...) may transform values; read them when the flow goes through one.

The alert's source file is included below (no need to re-read it). Use the tools for helper classes
and config, then call submit_verdict exactly once. Cite line numbers.
"""


def strip_header(source: str) -> tuple[str, int]:
    """Drop a leading /** ... */ licence comment; return the rest and its first original line number."""
    lines = source.splitlines()
    if lines and lines[0].lstrip().startswith("/*"):
        for i, line in enumerate(lines):
            if "*/" in line:
                return "\n".join(lines[i + 1:]), i + 2
    return source, 1


def alert_message(alert: Alert, case: Case, source: str) -> str:
    rules = "\n".join(
        f"- line {f.line}{'' if f.end_line == f.line else f'-{f.end_line}'}: [{f.rule_id}] {f.message}"
        for f in alert.findings)
    return (f"ALERT {alert.key}\nWeakness: CWE-{alert.cwe} ({case.category})\nFile: {case.name}.java "
            f"(read it again with path 'case')\nScanner findings:\n{rules}\n\n"
            f"Source of {case.name}.java (licence header omitted; original line numbers):\n"
            f"{numbered(*strip_header(source))}")


@dataclass
class Outcome:
    key: str
    case: str
    cwe: int
    category: str
    split: str
    status: str                     # ok | invalid_output | step_limit | model_error
    decision: str                   # dismiss | keep
    verdict: str | None = None
    confidence: float | None = None
    reasoning: str = ""
    evidence_lines: list[int] = field(default_factory=list)
    fix: str = ""
    steps: int = 0
    tool_calls: int = 0
    tool_errors: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0.0
    model: str = ""
    mode: str = ""
    prompt_version: str = PROMPT_VERSION
    error: str = ""


def triage_alert(alert: Alert, case: Case, model: ChatModel, root: Path, mode: str = "agent",
                 max_steps: int = MAX_STEPS) -> tuple[Outcome, list[dict]]:
    """Run the loop for one alert. Returns the outcome and the full transcript (for the audit log)."""
    ws = Workspace(root, case.name)
    tools = TOOL_SPECS if mode == "agent" else [t for t in TOOL_SPECS
                                                if t["function"]["name"] == "submit_verdict"]
    source = case_file(root, case.name).read_text(encoding="utf-8", errors="replace")
    messages: list[dict] = [{"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": alert_message(alert, case, source)}]
    out = Outcome(alert.key, case.name, alert.cwe, case.category, case.split, status="step_limit",
                  decision="keep", model=model.name, mode=mode)
    t0 = time.perf_counter()
    try:
        for step in range(1, max_steps + 1):
            out.steps = step
            res = model.chat(messages, tools)
            out.input_tokens += res.input_tokens
            out.output_tokens += res.output_tokens
            if not res.tool_calls:
                messages.append({"role": "assistant", "content": res.content})
                messages.append({"role": "user", "content":
                                 "Use the tools; finish by calling submit_verdict."})
                out.tool_errors += 1
                continue
            messages.append({"role": "assistant", "content": res.content or "", "tool_calls": [
                {"id": c.id, "type": "function",
                 "function": {"name": c.name, "arguments": c.raw_arguments or json.dumps(c.arguments)}}
                for c in res.tool_calls]})
            for call in res.tool_calls:
                out.tool_calls += 1
                try:
                    if call.parse_error:
                        raise ToolError(call.parse_error)
                    if call.name == "submit_verdict":
                        v = parse_verdict(call.arguments)
                        out.status = "ok"
                        out.verdict, out.confidence = v.verdict, v.confidence
                        out.reasoning, out.evidence_lines, out.fix = v.reasoning, v.evidence_lines, v.fix
                        out.decision = "dismiss" if v.verdict == "false_positive" else "keep"
                        result = "verdict recorded"
                    elif mode != "agent":
                        raise ToolError(f"tool {call.name!r} is not available in {mode} mode")
                    else:
                        result = ws.dispatch(call.name, call.arguments)
                except ToolError as e:
                    out.tool_errors += 1
                    result = f"ERROR: {e}"
                messages.append({"role": "tool", "tool_call_id": call.id, "name": call.name,
                                 "content": result})
            if out.status == "ok":
                break
        else:
            out.error = f"no valid verdict after {max_steps} steps"
    except Exception as e:  # model/transport failure: alert stays open
        out.status, out.decision = "model_error", "keep"
        out.error = f"{type(e).__name__}: {e}"[:500]
    out.seconds = round(time.perf_counter() - t0, 2)
    return out, messages


def load_outcomes(path: Path) -> dict[str, Outcome]:
    if not path.exists():
        return {}
    done = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            o = Outcome(**json.loads(line))
            done[o.key] = o
    return done


def run_triage(alerts: Iterable[Alert], cases: dict[str, Case], model: ChatModel, root: Path,
               out_dir: Path, mode: str = "agent", workers: int = 1, retry_errors: bool = True,
               progress=print) -> dict[str, Outcome]:
    """Triage alerts into out_dir/{verdicts,transcripts}.jsonl. Resumable: finished alerts are skipped
    (model_error ones are retried), so re-running the same command is safe."""
    out_dir.mkdir(parents=True, exist_ok=True)
    verdicts_path, transcripts_path = out_dir / "verdicts.jsonl", out_dir / "transcripts.jsonl"
    done = load_outcomes(verdicts_path)
    todo = [a for a in alerts if a.key not in done
            or (retry_errors and done[a.key].status == "model_error")]
    lock = Lock()

    def one(alert: Alert) -> Outcome:
        outcome, transcript = triage_alert(alert, cases[alert.case], model, root, mode)
        with lock:
            with verdicts_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(outcome)) + "\n")
            with transcripts_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"key": alert.key, "model": model.name, "mode": mode,
                                     "prompt_version": PROMPT_VERSION, "messages": transcript}) + "\n")
            done[alert.key] = outcome
            progress(f"[{len(done)}] {alert.key} {outcome.status} {outcome.decision} "
                     f"({outcome.steps} steps, {outcome.seconds}s)")
        return outcome

    if workers <= 1:
        for a in todo:
            one(a)
    else:
        with ThreadPoolExecutor(workers) as pool:
            list(pool.map(one, todo))
    return load_outcomes(verdicts_path)
