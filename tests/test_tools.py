import pytest

from sentinel.tools import ToolError, Workspace, parse_verdict


@pytest.fixture
def ws(bench):
    return Workspace(bench, "BenchmarkTest00001")


def test_read_case_with_line_numbers(ws):
    out = ws.read_file("case", 4, 5)
    assert out.splitlines()[0].startswith("   4  ") and "getParameter" in out
    assert "bar = \"safe\"" in out.splitlines()[1]


def test_read_helper_and_properties(ws):
    assert "ThingFactory" in ws.read_file("helpers/ThingFactory.java")
    assert "SHA-256" in ws.read_file("resources/benchmark.properties")


@pytest.mark.parametrize("path", [
    "../secret.txt",
    "helpers/../../../../../secret.txt",
    "expectedresults-1.2.csv",                       # ground truth must be unreachable
    "testcode/BenchmarkTest00002.java",              # other cases are out of scope
    "C:/Windows/win.ini",
    "/etc/passwd",
    "resources/../../expectedresults-1.2.csv",
])
def test_scope_rejects_everything_else(ws, path):
    with pytest.raises(ToolError, match="outside the review scope"):
        ws.read_file(path)


def test_missing_helper_and_bad_range(ws):
    with pytest.raises(ToolError, match="does not exist"):
        ws.read_file("helpers/Nope.java")
    with pytest.raises(ToolError, match="empty range"):
        ws.read_file("case", 50, 60)


def test_search(ws):
    assert "case:4:" in ws.search(r"getParameter")
    assert "resources/benchmark.properties:2:" in ws.search("SHA-256")
    assert ws.search("zzz_nothing") == "no matches"
    with pytest.raises(ToolError, match="invalid regex"):
        ws.search("(")


def test_search_never_covers_ground_truth(ws):
    assert ws.search("sqli,false") == "no matches"


def test_dispatch_bad_args_and_unknown_tool(ws):
    with pytest.raises(ToolError, match="bad arguments"):
        ws.dispatch("read_file", {})
    with pytest.raises(ToolError, match="unknown tool"):
        ws.dispatch("run_shell", {"cmd": "id"})


def test_parse_verdict_validates():
    ok = {"verdict": "true_positive", "confidence": 1, "reasoning": "tainted to sink"}
    assert parse_verdict(ok).verdict == "true_positive"
    for bad in ({"verdict": "maybe", "confidence": 0.5, "reasoning": "x" * 20},
                {"verdict": "false_positive", "confidence": 1.5, "reasoning": "x" * 20},
                {"verdict": "false_positive", "confidence": 0.5}):
        with pytest.raises(ToolError, match="invalid verdict"):
            parse_verdict(bad)
