"""The triage agent's tools: read-only, scoped to the code under review.

The workspace is a security boundary, not a convenience: the agent may read the case under triage, the
application's helper classes and its config files — nothing else (no ground-truth labels, no other cases,
nothing outside the benchmark checkout). Every path is resolved and checked against that allowlist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from sentinel.benchmark import HELPERS, RESOURCES, TESTCODE

MAX_OUTPUT_CHARS = 6000
MAX_SEARCH_HITS = 40


class ToolError(Exception):
    """An error the model should see and can recover from (bad path, bad regex, bad arguments)."""


class Verdict(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=10, max_length=2000)
    evidence_lines: list[int] = Field(default_factory=list, max_length=20)
    fix: str = Field(default="", max_length=2000)


TOOL_SPECS: list[dict] = [
    {"type": "function", "function": {
        "name": "read_file",
        "description": (
            "Read lines of a file in the application under review, with line numbers. Allowed paths: "
            "'case' (the file the alert is in), 'helpers/<Name>.java' (application helper classes, e.g. "
            "helpers/ThingFactory.java), 'resources/benchmark.properties', 'resources/thing.properties'."),
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "minimum": 1},
            "end_line": {"type": "integer", "minimum": 1},
        }, "required": ["path"]},
    }},
    {"type": "function", "function": {
        "name": "search",
        "description": (
            "Regex search (Python syntax) over the allowed files; returns 'path:line: text' hits. "
            "Use it to find where a helper method or property is defined."),
        "parameters": {"type": "object", "properties": {
            "pattern": {"type": "string"},
            "path": {"type": "string", "description": "Optional: limit to one allowed path."},
        }, "required": ["pattern"]},
    }},
    {"type": "function", "function": {
        "name": "submit_verdict",
        "description": (
            "Submit the final decision for this alert. true_positive: attacker-controlled data really "
            "reaches the sink unsafely (or the weak primitive really is used). false_positive: it does "
            "not, e.g. the tainted value is replaced by a constant, a branch is never taken, input is "
            "properly sanitised/parameterised, or the algorithm/config actually used is strong."),
        "parameters": {"type": "object", "properties": {
            "verdict": {"type": "string", "enum": ["true_positive", "false_positive"]},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "reasoning": {"type": "string", "description": "Source -> transformations -> sink, briefly."},
            "evidence_lines": {"type": "array", "items": {"type": "integer"}},
            "fix": {"type": "string", "description": "If true_positive: the minimal code fix."},
        }, "required": ["verdict", "confidence", "reasoning"]},
    }},
]


def numbered(text: str, start: int = 1) -> str:
    return "\n".join(f"{i:4d}  {line}" for i, line in enumerate(text.splitlines(), start))


def _clip(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n... [truncated, {len(text) - MAX_OUTPUT_CHARS} more chars]"


@dataclass
class Workspace:
    root: Path
    case: str

    def __post_init__(self) -> None:
        self.root = self.root.resolve()

    def resolve(self, path: str) -> Path:
        p = path.strip().replace("\\", "/")
        if p in ("case", f"{self.case}.java", f"testcode/{self.case}.java"):
            target = self.root / TESTCODE / f"{self.case}.java"
        elif re.fullmatch(r"helpers/(?:[A-Za-z0-9_]+/)?[A-Za-z0-9_]+\.java", p):
            target = self.root / HELPERS / p.removeprefix("helpers/")
        elif p in ("resources/benchmark.properties", "resources/thing.properties"):
            target = self.root / RESOURCES / p.removeprefix("resources/")
        else:
            raise ToolError(f"path {path!r} is outside the review scope; allowed: 'case', "
                            "'helpers/<Name>.java', 'resources/benchmark.properties', "
                            "'resources/thing.properties'")
        target = target.resolve()
        if not target.is_relative_to(self.root):
            raise ToolError(f"path {path!r} is outside the review scope")
        if not target.is_file():
            raise ToolError(f"{path!r} does not exist")
        return target

    def allowed_files(self) -> dict[str, Path]:
        files = {"case": self.resolve("case")}
        for f in sorted((self.root / HELPERS).rglob("*.java")):
            files["helpers/" + f.relative_to(self.root / HELPERS).as_posix()] = f
        for name in ("benchmark.properties", "thing.properties"):
            f = self.root / RESOURCES / name
            if f.is_file():
                files[f"resources/{name}"] = f
        return files

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        lines = self.resolve(path).read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), int(end_line) if end_line else len(lines))
        if start > end:
            raise ToolError(f"empty range {start}-{end} (file has {len(lines)} lines)")
        return _clip(numbered("\n".join(lines[start - 1:end]), start))

    def search(self, pattern: str, path: str | None = None) -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ToolError(f"invalid regex: {e}") from e
        files = {path: self.resolve(path)} if path else self.allowed_files()
        hits = []
        for label, f in files.items():
            for i, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{label}:{i}: {line.strip()}")
                    if len(hits) >= MAX_SEARCH_HITS:
                        return _clip("\n".join(hits) + "\n... [more hits omitted]")
        return _clip("\n".join(hits) or "no matches")

    def dispatch(self, name: str, args: dict) -> str:
        """Run a read tool. Raises ToolError for anything the model should be told about."""
        try:
            if name == "read_file":
                return self.read_file(args["path"], args.get("start_line", 1), args.get("end_line"))
            if name == "search":
                return self.search(args["pattern"], args.get("path"))
        except (KeyError, TypeError, ValueError) as e:
            raise ToolError(f"bad arguments for {name}: {e}") from e
        raise ToolError(f"unknown tool {name!r}")


def parse_verdict(args: dict) -> Verdict:
    try:
        return Verdict.model_validate(args)
    except ValidationError as e:
        raise ToolError(f"invalid verdict: {e.errors(include_url=False)}") from e
