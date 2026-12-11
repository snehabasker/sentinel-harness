from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from sentinel.benchmark import HELPERS, RESOURCES, TESTCODE
from sentinel.llm import ChatResult, ToolCall

CASE_SRC = """package org.owasp.benchmark.testcode;
public class {name} extends HttpServlet {{
    public void doPost(HttpServletRequest request, HttpServletResponse response) {{
        String param = request.getParameter("x");
        String bar = "safe";
        String sql = "SELECT * FROM users WHERE name='" + bar + "'";
        statement.execute(sql);
    }}
}}
"""


@pytest.fixture
def bench(tmp_path: Path) -> Path:
    root = tmp_path / "BenchmarkJava"
    (root / TESTCODE).mkdir(parents=True)
    (root / HELPERS).mkdir(parents=True)
    (root / RESOURCES).mkdir(parents=True)
    rows = ["# test name, category, real vulnerability, cwe, Benchmark version: 1.2",
            "BenchmarkTest00001,sqli,false,89", "BenchmarkTest00002,sqli,true,89",
            "BenchmarkTest00003,hash,true,328", "BenchmarkTest00004,xss,false,79"]
    (root / "expectedresults-1.2.csv").write_text("\n".join(rows) + "\n")
    for i in range(1, 5):
        name = f"BenchmarkTest{i:05d}"
        (root / TESTCODE / f"{name}.java").write_text(CASE_SRC.format(name=name))
    (root / HELPERS / "ThingFactory.java").write_text("class ThingFactory {\n  static Thing create() {}\n}\n")
    (root / RESOURCES / "benchmark.properties").write_text("hashAlg1=MD5\nhashAlg2=SHA-256\n")
    (tmp_path / "secret.txt").write_text("do not read")
    return root


class ScriptedModel:
    """Fake ChatModel: returns pre-scripted turns; records what it was sent."""

    name = "fake:scripted"

    def __init__(self, turns: list[ChatResult | Exception | Callable[[list[dict]], ChatResult]]):
        self.turns = list(turns)
        self.calls: list[list[dict]] = []

    def chat(self, messages: list[dict], tools: list[dict]) -> ChatResult:
        self.calls.append([dict(m) for m in messages])
        self.last_tools = [t["function"]["name"] for t in tools]
        turn = self.turns.pop(0) if self.turns else ChatResult("thinking...", [])
        if isinstance(turn, Exception):
            raise turn
        return turn(messages) if callable(turn) else turn


def call(name: str, **args) -> ChatResult:
    return ChatResult("", [ToolCall(f"id{name[:6]:>06}"[:9], name, args)], 10, 5)


def verdict(v: str = "false_positive", confidence: float = 0.9) -> ChatResult:
    return call("submit_verdict", verdict=v, confidence=confidence,
                reasoning="param is replaced by the constant 'safe' on line 5", evidence_lines=[5])
