"""sentinel CLI: fetch-benchmark -> scan -> baseline -> triage -> evaluate -> show."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Annotated

import typer

from sentinel.benchmark import BENCHMARK_REPO, SPARSE_PATHS, TESTCODE, Case, load_cases
from sentinel.evaluate import cost, evaluate
from sentinel.llm import make_model
from sentinel.scan import Alert, build_alerts, parse_semgrep
from sentinel.triage import PROMPT_VERSION, load_outcomes, run_triage

app = typer.Typer(add_completion=False, no_args_is_help=True)

BENCH = Path("data/BenchmarkJava")
SCAN = Path("data/scans/semgrep.json")
RUNS = Path("runs")
DEFAULT_RULES = ["p/java", "p/owasp-top-ten"]


def load_dotenv(path: Path = Path(".env")) -> None:
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))


def _load(bench: Path, scan: Path) -> tuple[dict[str, Case], dict[str, Alert]]:
    cases = load_cases(bench)
    return cases, build_alerts(parse_semgrep(scan), cases)


def _order(name: str) -> str:
    return hashlib.sha256(f"order:{name}".encode()).hexdigest()


def select_alerts(alerts: dict[str, Alert], cases: dict[str, Case], split: str,
                  per_category: int | None, categories: list[str] | None = None) -> list[Alert]:
    """Deterministic, stratified sample: up to N alerts per category, in hash order."""
    by_cat: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts.values():
        c = cases[a.case]
        if (split == "all" or c.split == split) and (not categories or c.category in categories):
            by_cat[c.category].append(a)
    chosen = []
    for cat in sorted(by_cat):
        ranked = sorted(by_cat[cat], key=lambda a: _order(a.case))
        chosen.extend(ranked[:per_category] if per_category else ranked)
    return chosen


def _print_table(m: dict) -> None:
    s, t = m["scanner"], m["scanner_plus_triage"]
    typer.echo(f"cases={m['cases']}  alerts triaged={m['coverage']['triaged']}/{m['coverage']['alerts']}"
               f"  statuses={m['statuses']}")
    typer.echo(f"{'':22}{'TPR':>7}{'FPR':>7}{'prec':>7}{'score':>7}{'TP':>6}{'FP':>6}{'FN':>6}")
    for label, d in (("scanner", s), ("scanner + triage", t)):
        typer.echo(f"{label:22}{d['tpr']:7.3f}{d['fpr']:7.3f}{d['precision']:7.3f}{d['score']:7.3f}"
                   f"{d['tp']:6}{d['fp']:6}{d['fn']:6}")
    typer.echo(f"false alarms removed: {m['false_alarms_removed']:.1%}   "
               f"real bugs dropped: {m['real_bugs_dropped']}")
    typer.echo(f"\n{'category':14}{'scanner score':>15}{'triage score':>14}{'FP before':>11}"
               f"{'FP after':>10}{'TP lost':>9}")
    for cat, d in m["per_category"].items():
        typer.echo(f"{cat:14}{d['scanner']['score']:15.3f}{d['triage']['score']:14.3f}"
                   f"{d['scanner']['fp']:11}{d['triage']['fp']:10}{d['scanner']['tp'] - d['triage']['tp']:9}")


@app.command("fetch-benchmark")
def fetch_benchmark(dest: Path = BENCH) -> None:
    """Sparse-clone the OWASP Benchmark (test cases, helpers, labels only)."""
    if dest.exists():
        typer.echo(f"{dest} exists; nothing to do")
        return
    git = shutil.which("git") or "git"
    subprocess.run([git, "clone", "--depth", "1", "--filter=blob:none", "--sparse", BENCHMARK_REPO,
                    str(dest)], check=True)
    subprocess.run([git, "-C", str(dest), "sparse-checkout", "set", "--no-cone", *SPARSE_PATHS],
                   check=True)
    typer.echo(f"{len(load_cases(dest))} labelled cases in {dest}")


@app.command()
def scan(bench: Path = BENCH, out: Path = SCAN,
         config: Annotated[list[str] | None, typer.Option()] = None) -> None:
    """Run Semgrep over the benchmark test cases."""
    exe = shutil.which("semgrep") or typer.echo("semgrep not found: pip install semgrep") or None
    if exe is None:
        raise typer.Exit(1)
    out.parent.mkdir(parents=True, exist_ok=True)
    args = [exe, "scan", "--json", "--metrics", "off", "--quiet", "-o", str(out)]
    for c in config or DEFAULT_RULES:
        args += ["--config", c]
    subprocess.run([*args, str(bench / TESTCODE)], check=True, env={**os.environ, "PYTHONUTF8": "1"})
    typer.echo(f"{len(parse_semgrep(out))} findings -> {out}")


@app.command()
def baseline(bench: Path = BENCH, scan_file: Path = SCAN) -> None:
    """Scanner-alone metrics per split (no LLM)."""
    cases, alerts = _load(bench, scan_file)
    for split in ("dev", "test", "all"):
        subset = [c for c in cases.values() if split == "all" or c.split == split]
        m = evaluate(subset, set(alerts), {}, restrict_to_triaged=False)
        s = m["scanner"]
        typer.echo(f"{split:5} cases={len(subset):5} alerts={m['coverage']['alerts']:5} TPR={s['tpr']:.3f} "
                   f"FPR={s['fpr']:.3f} precision={s['precision']:.3f} score={s['score']:.3f} "
                   f"(FP={s['fp']})")


@app.command()
def triage(
    run: Annotated[str, typer.Option(help="Run name; output in runs/<run>/")],
    split: str = "dev",
    per_category: Annotated[int | None, typer.Option(help="Max alerts per category")] = None,
    category: Annotated[list[str] | None, typer.Option()] = None,
    backend: str = "ollama",
    model: str | None = None,
    mode: Annotated[str, typer.Option(help="agent (tools) or single-shot (source only)")] = "agent",
    workers: int = 1,
    bench: Path = BENCH,
    scan_file: Path = SCAN,
) -> None:
    """Triage scanner alerts with a Mistral model. Resumable."""
    if split == "test":
        typer.echo("note: test split — report these numbers, do not tune prompts on them")
    if mode not in ("agent", "single-shot"):
        raise typer.BadParameter("mode must be agent or single-shot")
    load_dotenv()
    cases, alerts = _load(bench, scan_file)
    chosen = select_alerts(alerts, cases, split, per_category, category)
    chat = make_model(backend, model)
    out = RUNS / run
    meta_path = out / "run.json"
    meta = {"model": chat.name, "mode": mode, "split": split, "per_category": per_category,
            "categories": category, "prompt_version": PROMPT_VERSION, "scan": str(scan_file)}
    if meta_path.exists():
        old = json.loads(meta_path.read_text())
        if {k: old.get(k) for k in ("model", "mode", "prompt_version")} != \
           {k: meta[k] for k in ("model", "mode", "prompt_version")}:
            raise typer.BadParameter(f"run {run} was made with {old}; use a new run name")
    out.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2))
    typer.echo(f"{len(chosen)} alerts -> {out} with {chat.name} ({mode})")
    run_triage(chosen, cases, chat, bench, out, mode=mode, workers=workers)
    _evaluate_run(out, bench, scan_file, 0.0)


def _evaluate_run(out: Path, bench: Path, scan_file: Path, min_confidence: float) -> dict:
    cases, alerts = _load(bench, scan_file)
    meta = json.loads((out / "run.json").read_text())
    outcomes = load_outcomes(out / "verdicts.jsonl")
    subset = [c for c in cases.values() if meta["split"] == "all" or c.split == meta["split"]]
    if meta.get("categories"):
        subset = [c for c in subset if c.category in meta["categories"]]
    m = evaluate(subset, set(alerts), outcomes, min_confidence)
    m["cost"] = cost(outcomes)
    m["run"] = meta
    (out / "metrics.json").write_text(json.dumps(m, indent=2))
    _print_table(m)
    c = m["cost"]
    typer.echo(f"\ncost: {c['mean_steps']} steps, {c['median_seconds']}s median per alert; tokens in/out "
               f"{c['input_tokens']}/{c['output_tokens']}; tool errors {c['tool_errors']}")
    return m


@app.command("evaluate")
def evaluate_cmd(run: str, min_confidence: float = 0.0, bench: Path = BENCH, scan_file: Path = SCAN) -> None:
    """Score a triage run (writes runs/<run>/metrics.json)."""
    _evaluate_run(RUNS / run, bench, scan_file, min_confidence)


@app.command()
def show(run: str, case: str) -> None:
    """Print the verdict and the full transcript for one case — read these before trusting a number."""
    out = RUNS / run
    labels = load_cases(BENCH)
    for line in (out / "transcripts.jsonl").read_text(encoding="utf-8").splitlines():
        t = json.loads(line)
        if t["key"].startswith(case):
            typer.echo(f"== {t['key']}  ground truth: {'REAL' if labels[case].real else 'NOT real'}")
            for m in t["messages"][1:]:
                body = m.get("content") or ""
                calls = m.get("tool_calls") or []
                for c in calls:
                    body += f"\n-> {c['function']['name']}({c['function']['arguments']})"
                typer.echo(f"\n[{m['role']}] {body.strip()[:3000]}")


if __name__ == "__main__":
    app()
