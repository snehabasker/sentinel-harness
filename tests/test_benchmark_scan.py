import json

import pytest

from sentinel.benchmark import load_cases, split_of
from sentinel.cli import select_alerts
from sentinel.scan import build_alerts, parse_cwes, parse_semgrep


def test_load_cases(bench):
    cases = load_cases(bench)
    assert len(cases) == 4
    assert cases["BenchmarkTest00002"].real and not cases["BenchmarkTest00001"].real
    assert cases["BenchmarkTest00003"].cwe == 328


def test_load_cases_rejects_cwe_category_mismatch(bench):
    (bench / "expectedresults-1.2.csv").write_text("BenchmarkTest00001,sqli,true,79\n")
    with pytest.raises(ValueError, match="does not match"):
        load_cases(bench)


def test_split_is_deterministic_and_roughly_30_70():
    names = [f"BenchmarkTest{i:05d}" for i in range(1, 2741)]
    dev = [n for n in names if split_of(n) == "dev"]
    assert [split_of(n) for n in names[:50]] == [split_of(n) for n in names[:50]]
    assert 0.25 < len(dev) / len(names) < 0.35


@pytest.mark.parametrize("meta, expected", [
    ('CWE-89: SQL Injection', {89}),
    (["CWE-338: Weak PRNG"], {330}),           # alias to the Benchmark's CWE
    (["CWE-326: Inadequate", "CWE-327: x"], {327}),
    (None, set()),
    ("no cwe here", set()),
])
def test_parse_cwes(meta, expected):
    assert parse_cwes(meta) == expected


def _semgrep(tmp_path, results):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"results": results, "errors": []}))
    return p


def _r(case, cwe, line=6, rule="java.rule"):
    return {"check_id": rule, "path": f"x\\testcode\\{case}.java", "start": {"line": line},
            "end": {"line": line}, "extra": {"message": "msg", "metadata": {"cwe": [f"CWE-{cwe}: t"]}}}


def test_alerts_follow_benchmark_rule_only_case_cwe_counts(bench, tmp_path):
    cases = load_cases(bench)
    findings = parse_semgrep(_semgrep(tmp_path, [
        _r("BenchmarkTest00001", 89), _r("BenchmarkTest00001", 89, line=7, rule="other"),
        _r("BenchmarkTest00002", 79),          # wrong CWE for an sqli case -> no alert
        _r("BenchmarkTest00003", 916),         # alias of 328 -> alert
        _r("NotACase", 89),
    ]))
    alerts = build_alerts(findings, cases)
    assert set(alerts) == {"BenchmarkTest00001", "BenchmarkTest00003"}
    assert len(alerts["BenchmarkTest00001"].findings) == 2
    assert alerts["BenchmarkTest00003"].key == "BenchmarkTest00003:CWE-328"


def test_select_alerts_is_stratified_and_stable(bench, tmp_path):
    cases = load_cases(bench)
    alerts = build_alerts(parse_semgrep(_semgrep(tmp_path, [
        _r("BenchmarkTest00001", 89), _r("BenchmarkTest00002", 89), _r("BenchmarkTest00003", 328)])), cases)
    one = select_alerts(alerts, cases, "all", per_category=1)
    assert sorted(cases[a.case].category for a in one) == ["hash", "sqli"]
    assert [a.key for a in one] == [a.key for a in select_alerts(alerts, cases, "all", 1)]
    assert [cases[a.case].category for a in select_alerts(alerts, cases, "all", None, ["hash"])] == ["hash"]
