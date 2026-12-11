import json

import httpx

from sentinel.benchmark import load_cases
from sentinel.llm import ChatResult, MistralChat, OllamaChat, ToolCall
from sentinel.scan import Alert, Finding
from sentinel.triage import load_outcomes, run_triage, triage_alert
from tests.conftest import ScriptedModel, call, verdict


def _alert(case="BenchmarkTest00001", cwe=89):
    return Alert(case, cwe, [Finding("java.sqli", case, 7, 7, frozenset({cwe}), "tainted sql")])


def _run(bench, model, mode="agent", case="BenchmarkTest00001"):
    cases = load_cases(bench)
    return triage_alert(_alert(case, cases[case].cwe), cases[case], model, bench, mode)


def test_reads_then_dismisses(bench):
    model = ScriptedModel([call("read_file", path="helpers/ThingFactory.java"), verdict("false_positive")])
    out, transcript = _run(bench, model)
    assert (out.status, out.decision, out.verdict, out.steps, out.tool_calls) == \
        ("ok", "dismiss", "false_positive", 2, 2)
    tool_msgs = [m for m in transcript if m["role"] == "tool"]
    assert "ThingFactory" in tool_msgs[0]["content"]
    # The alert context includes the numbered source and the finding.
    first_user = model.calls[0][1]["content"]
    assert "ALERT BenchmarkTest00001:CWE-89" in first_user and "   5          String bar" in first_user


def test_true_positive_keeps_alert(bench):
    out, _ = _run(bench, ScriptedModel([verdict("true_positive")]))
    assert (out.status, out.decision) == ("ok", "keep")


def test_invalid_verdict_is_reported_back_and_recoverable(bench):
    bad = call("submit_verdict", verdict="maybe", confidence=0.5, reasoning="unsure about this")
    model = ScriptedModel([bad, verdict("false_positive")])
    out, transcript = _run(bench, model)
    assert out.status == "ok" and out.tool_errors == 1
    assert any(m["role"] == "tool" and m["content"].startswith("ERROR: invalid verdict") for m in transcript)


def test_scope_violation_is_an_error_not_a_crash(bench):
    model = ScriptedModel([call("read_file", path="expectedresults-1.2.csv"), verdict()])
    out, transcript = _run(bench, model)
    assert out.status == "ok" and out.tool_errors == 1
    assert "outside the review scope" in [m for m in transcript if m["role"] == "tool"][0]["content"]


def test_malformed_json_arguments(bench):
    broken = ChatResult("", [ToolCall("abcdefghi", "read_file", {}, "{not json",
                                      "arguments are not valid JSON")])
    out, _ = _run(bench, ScriptedModel([broken, verdict()]))
    assert out.status == "ok" and out.tool_errors == 1


def test_never_submitting_keeps_alert_open(bench):
    model = ScriptedModel([call("search", pattern="x")] * 20)
    out, _ = _run(bench, model)
    assert (out.status, out.decision, out.steps) == ("step_limit", "keep", 8)


def test_model_failure_keeps_alert_open(bench):
    out, _ = _run(bench, ScriptedModel([RuntimeError("503 upstream")]))
    assert (out.status, out.decision) == ("model_error", "keep")
    assert "503" in out.error


def test_single_shot_mode_has_no_read_tools(bench):
    model = ScriptedModel([call("read_file", path="case"), verdict()])
    out, _ = _run(bench, model, mode="single-shot")
    assert model.last_tools == ["submit_verdict"]
    assert out.tool_errors == 1 and out.status == "ok"


def test_run_triage_is_resumable_and_retries_errors(bench, tmp_path):
    cases = load_cases(bench)
    alerts = [_alert("BenchmarkTest00001"), _alert("BenchmarkTest00002")]
    out_dir = tmp_path / "run"
    first = ScriptedModel([verdict(), RuntimeError("timeout")])
    run_triage(alerts, cases, first, bench, out_dir, progress=lambda _: None)
    statuses = {k: o.status for k, o in load_outcomes(out_dir / "verdicts.jsonl").items()}
    assert sorted(statuses.values()) == ["model_error", "ok"]
    second = ScriptedModel([verdict("true_positive")])
    final = run_triage(alerts, cases, second, bench, out_dir, progress=lambda _: None)
    assert len(second.calls) == 1                       # only the failed alert was redone
    assert {o.status for o in final.values()} == {"ok"}
    assert len((out_dir / "transcripts.jsonl").read_text().splitlines()) == 3


def test_ollama_backend_round_trip():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={
            "message": {"role": "assistant", "content": "",
                        "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "case"}}}]},
            "prompt_eval_count": 100, "eval_count": 7})

    chat = OllamaChat("ministral-3:8b", host="http://ollama", transport=httpx.MockTransport(handler))
    history = [{"role": "user", "content": "hi"},
               {"role": "assistant", "content": "", "tool_calls": [
                   {"id": "abcdefghi", "type": "function",
                    "function": {"name": "search", "arguments": '{"pattern": "x"}'}}]},
               {"role": "tool", "tool_call_id": "abcdefghi", "name": "search", "content": "no matches"}]
    res = chat.chat(history, [])
    assert res.tool_calls[0].name == "read_file" and res.tool_calls[0].arguments == {"path": "case"}
    assert len(res.tool_calls[0].id) == 9 and (res.input_tokens, res.output_tokens) == (100, 7)
    # history converted to Ollama's shape: dict arguments, tool_name on tool results
    assert seen["messages"][1]["tool_calls"][0]["function"]["arguments"] == {"pattern": "x"}
    assert seen["messages"][2] == {"role": "tool", "content": "no matches", "tool_name": "search"}
    assert seen["options"]["temperature"] == 0 and seen["options"]["num_ctx"] == 8192


def test_ollama_context_overflow_is_an_error_not_silent_truncation(bench):
    def handler(request):
        return httpx.Response(200, json={"message": {"role": "assistant", "content": ""},
                                         "prompt_eval_count": 4096, "eval_count": 1})

    chat = OllamaChat("m", host="http://o", transport=httpx.MockTransport(handler), num_ctx=4096)
    out, _ = _run(bench, chat)
    assert (out.status, out.decision) == ("model_error", "keep") and "context overflow" in out.error


class _FakeMistralClient:
    def __init__(self, fail_times=0, status=429):
        self.fail_times, self.status, self.n = fail_times, status, 0
        self.chat = self

    def complete(self, **kw):
        self.n += 1
        if self.n <= self.fail_times:
            err = Exception("rate limited")
            err.status_code = self.status
            raise err
        fn = type("F", (), {"name": "submit_verdict", "arguments": '{"verdict": "true_positive"}'})
        tc = type("T", (), {"id": "abcdefghi", "function": fn})
        msg = type("M", (), {"tool_calls": [tc], "content": None})
        usage = type("U", (), {"prompt_tokens": 50, "completion_tokens": 9})
        return type("R", (), {"choices": [type("C", (), {"message": msg})], "usage": usage})


def test_mistral_backend_retries_transient(monkeypatch):
    monkeypatch.setattr("sentinel.llm.time.sleep", lambda s: None)
    client = _FakeMistralClient(fail_times=2)
    res = MistralChat("mistral-small-latest", client=client).chat([{"role": "user", "content": "x"}], [])
    assert client.n == 3 and res.tool_calls[0].arguments == {"verdict": "true_positive"}


def test_mistral_backend_does_not_retry_client_errors(monkeypatch):
    monkeypatch.setattr("sentinel.llm.time.sleep", lambda s: None)
    client = _FakeMistralClient(fail_times=1, status=401)
    try:
        MistralChat("m", client=client).chat([], [])
        raise AssertionError("expected failure")
    except Exception as e:
        assert getattr(e, "status_code", None) == 401
    assert client.n == 1


def test_strip_header_keeps_original_line_numbers():
    from sentinel.tools import numbered
    from sentinel.triage import strip_header

    src = "/**\n * licence\n */\npackage x;\nclass A {}\n"
    body, first = strip_header(src)
    assert (body, first) == ("package x;\nclass A {}", 4)
    assert numbered(body, first).splitlines()[0] == "   4  package x;"


def test_strip_header_edge_cases():
    from sentinel.triage import strip_header

    assert strip_header("package x;\n") == ("package x;\n", 1)            # no header
    assert strip_header("/* never closed\nfoo\n") == ("/* never closed\nfoo\n", 1)
    assert strip_header("") == ("", 1)


def test_ollama_malformed_tool_call_is_recoverable(bench):
    replies = iter([
        httpx.Response(500, json={"error": "invalid character '+' after object key:value pair"}),
        httpx.Response(200, json={"message": {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "submit_verdict", "arguments": {
                "verdict": "true_positive", "confidence": 0.8, "reasoning": "tainted header to sink"}}}]},
            "prompt_eval_count": 10, "eval_count": 5}),
    ])
    chat = OllamaChat("m", host="http://o", transport=httpx.MockTransport(lambda r: next(replies)))
    out, transcript = _run(bench, chat)
    assert (out.status, out.verdict, out.tool_errors) == ("ok", "true_positive", 1)
    assert "not valid JSON" in [m for m in transcript if m["role"] == "tool"][0]["content"]


def test_ollama_other_server_errors_still_fail_safe(bench):
    chat = OllamaChat("m", host="http://o",
                      transport=httpx.MockTransport(lambda r: httpx.Response(500, text="model crashed")))
    out, _ = _run(bench, chat)
    assert (out.status, out.decision) == ("model_error", "keep") and "model crashed" in out.error


def test_every_category_has_a_playbook_of_the_right_kind():
    from sentinel.benchmark import CATEGORY_CWE
    from sentinel.triage import PLAYBOOKS

    assert set(PLAYBOOKS) == set(CATEGORY_CWE)
    for cat in ("hash", "crypto", "weakrand", "securecookie"):
        assert "data flow is IRRELEVANT" in PLAYBOOKS[cat]
    for cat in ("sqli", "cmdi", "ldapi", "xpathi", "pathtraver", "xss", "trustbound"):
        assert "INJECTION-type" in PLAYBOOKS[cat]


def test_alert_carries_only_its_own_playbook(bench):
    model = ScriptedModel([verdict()])
    _run(bench, model, case="BenchmarkTest00003")          # a hash case
    msg = model.calls[0][1]["content"]
    assert "WEAK-PRIMITIVE" in msg and "INJECTION-type" not in msg
    assert "read it again" not in msg
