"""OWASP Benchmark (Java, v1.2): labelled test cases and a fixed dev/test split.

Every test case is one servlet with exactly one *intended* weakness category and a label saying whether
that weakness is really exploitable. Scoring follows the Benchmark's own rule: a tool "flags" a case when
it reports the case's CWE in the case's file; findings of other CWEs in that file are ignored.
"""

from __future__ import annotations

import csv
import hashlib
from dataclasses import dataclass
from pathlib import Path

BENCHMARK_REPO = "https://github.com/OWASP-Benchmark/BenchmarkJava.git"
TESTCODE = Path("src/main/java/org/owasp/benchmark/testcode")
HELPERS = Path("src/main/java/org/owasp/benchmark/helpers")
RESOURCES = Path("src/main/resources")
EXPECTED = Path("expectedresults-1.2.csv")
SPARSE_PATHS = [
    "/expectedresults-1.2.csv",
    "/LICENSE",
    f"/{TESTCODE.as_posix()}/",
    f"/{HELPERS.as_posix()}/",
    f"/{RESOURCES.as_posix()}/benchmark.properties",
    f"/{RESOURCES.as_posix()}/thing.properties",
]

CATEGORY_CWE = {
    "cmdi": 78,
    "crypto": 327,
    "hash": 328,
    "ldapi": 90,
    "pathtraver": 22,
    "securecookie": 614,
    "sqli": 89,
    "trustbound": 501,
    "weakrand": 330,
    "xpathi": 643,
    "xss": 79,
}

# Scanner rules tag findings with the CWE they consider most precise; the Benchmark uses one CWE per
# category. These are the synonyms we accept (child/sibling CWEs of the same weakness). Anything not
# listed here does not count towards a case — kept small and explicit so the mapping can be reviewed.
CWE_ALIASES = {
    23: 22, 36: 22, 73: 22,          # path traversal variants / external control of file name
    77: 78,                          # command injection (generic) -> OS command injection
    80: 79, 83: 79,                  # XSS variants
    564: 89, 943: 89,                # Hibernate / NoSQL-style query injection -> SQLi
    326: 327, 696: 327,              # inadequate strength / incorrect order -> broken crypto
    916: 328, 759: 328, 760: 328,    # weak password hash variants -> weak hash
    338: 330,                        # weak PRNG for security -> insufficient randomness
    1004: 614, 315: 614,             # cookie without Secure / sensitive cookie
}

DEV_PERCENT = 30


def canonical_cwe(cwe: int) -> int:
    return CWE_ALIASES.get(cwe, cwe)


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    real: bool
    cwe: int

    @property
    def split(self) -> str:
        return split_of(self.name)


def split_of(name: str) -> str:
    """Deterministic split by hash of the case name: ~30% dev (prompt work), ~70% test (reporting only)."""
    bucket = int(hashlib.sha256(name.encode()).hexdigest(), 16) % 100
    return "dev" if bucket < DEV_PERCENT else "test"


def load_cases(root: Path) -> dict[str, Case]:
    cases: dict[str, Case] = {}
    with (root / EXPECTED).open(newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            if category not in CATEGORY_CWE:
                raise ValueError(f"unknown category {category!r} for {name}")
            if int(cwe) != CATEGORY_CWE[category]:
                raise ValueError(f"{name}: CWE {cwe} does not match category {category}")
            cases[name] = Case(name, category, real.lower() == "true", int(cwe))
    if not cases:
        raise ValueError(f"no cases in {root / EXPECTED}")
    return cases


def case_file(root: Path, name: str) -> Path:
    return root / TESTCODE / f"{name}.java"
