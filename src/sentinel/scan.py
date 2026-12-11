"""Scanner output -> findings -> alerts.

A *finding* is one scanner result. An *alert* is what an analyst would triage: "the scanner says case X
has weakness CWE-Y", backed by one or more findings in that file. Triage decides per alert.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.benchmark import Case, canonical_cwe

_CWE_RE = re.compile(r"CWE-(\d+)")
_CASE_RE = re.compile(r"(BenchmarkTest\d{5})\.java$")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    case: str
    line: int
    end_line: int
    cwes: frozenset[int]
    message: str


@dataclass
class Alert:
    case: str
    cwe: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.case}:CWE-{self.cwe}"


def parse_cwes(meta_cwe: object) -> frozenset[int]:
    """Semgrep metadata.cwe is a string or a list of strings like 'CWE-89: Improper Neutralization ...'."""
    items = meta_cwe if isinstance(meta_cwe, list) else [meta_cwe]
    return frozenset(canonical_cwe(int(m)) for item in items if item for m in _CWE_RE.findall(str(item)))


def parse_semgrep(path: Path) -> list[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("errors"):
        # Parse errors on individual files are tolerated but must not be silent.
        bad = [e for e in data["errors"] if e.get("level") == "error"]
        if bad:
            print(f"warning: semgrep reported {len(bad)} errors; first: {bad[0].get('message', '')[:200]}")
    findings = []
    for r in data.get("results", []):
        m = _CASE_RE.search(r["path"].replace("\\", "/"))
        if not m:
            continue
        extra = r.get("extra", {})
        findings.append(Finding(
            rule_id=r["check_id"],
            case=m.group(1),
            line=r["start"]["line"],
            end_line=r["end"]["line"],
            cwes=parse_cwes(extra.get("metadata", {}).get("cwe")),
            message=" ".join(str(extra.get("message", "")).split())[:400],
        ))
    return findings


def build_alerts(findings: list[Finding], cases: dict[str, Case]) -> dict[str, Alert]:
    """One alert per case whose own CWE the scanner reported (Benchmark scoring rule)."""
    alerts: dict[str, Alert] = {}
    for f in findings:
        case = cases.get(f.case)
        if case is None or case.cwe not in f.cwes:
            continue
        alert = alerts.setdefault(case.name, Alert(case.name, case.cwe))
        if f not in alert.findings:
            alert.findings.append(f)
    for a in alerts.values():
        a.findings.sort(key=lambda f: (f.line, f.rule_id))
    return alerts
