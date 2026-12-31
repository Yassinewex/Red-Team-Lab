"""Measure, honestly, how much of the attack my own detection rules would catch.

This reads the real rule files of my blue-team projects (Detection-Lab, and the
Windows rules of Cloud-SOC), pulls the MITRE technique out of each one, and
checks every attack step against them. A step is *detected* when a rule carries
its technique (exactly, or the parent/child of it). A step with no such rule is
a *blind spot* — the honest gap this lab is meant to reveal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .attack import Scenario, Step, steps

# Detection-Lab grouped "impair the defenses" under its own numbers. Here we map
# the one this lab touches back to the standard ATT&CK id, out in the open.
ALIASES = {"T1685.005": "T1070.001"}

TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.I)   # Sigma: tags: attack.t1003.001
BARE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")              # Sentinel yaml: relevantTechniques


def rule_techniques(paths: list[Path]) -> dict[str, list[str]]:
    """technique id -> the rule files that carry it, across every given folder."""
    found: dict[str, set[str]] = {}
    for base in paths:
        if not base.exists():
            continue
        for f in sorted(base.rglob("*.y*ml")):
            text = f.read_text(encoding="utf-8")
            ids = {m.upper() for m in TAG.findall(text)}
            if not ids:                       # not a Sigma file: read Sentinel-style ids
                ids = set(BARE.findall(text))
            for t in ids:
                # The stem, not the file name: the same rule in a .yml and a .yaml counts once.
                found.setdefault(ALIASES.get(t, t), set()).add(f.stem)
    return {t: sorted(v) for t, v in found.items()}


def _hits(technique: str, catalog: dict[str, list[str]]) -> list[str]:
    # Exact technique match only. Crediting a rule tagged with the broad parent
    # (e.g. T1558) for every child (Kerberoasting, AS-REP, Golden Ticket alike)
    # would flatter the score; a rule earns a step only when it names that technique.
    return sorted(catalog.get(technique, []))


@dataclass(frozen=True)
class Row:
    scenario: str
    step: Step
    rules: tuple[str, ...]

    @property
    def detected(self) -> bool:
        return bool(self.rules)


@dataclass(frozen=True)
class Report:
    rows: tuple[Row, ...]

    @property
    def detected(self) -> tuple[Row, ...]:
        return tuple(r for r in self.rows if r.detected)

    @property
    def blind(self) -> tuple[Row, ...]:
        return tuple(r for r in self.rows if not r.detected)

    @property
    def score(self) -> str:
        return f"{len(self.detected)} of {len(self.rows)}"


def measure(scenarios: list[Scenario], rule_paths: list[Path]) -> Report:
    catalog = rule_techniques(rule_paths)
    rows = tuple(
        Row(scenario=sc.name, step=st, rules=tuple(_hits(st.technique, catalog)))
        for sc, st in steps(scenarios)
    )
    return Report(rows=rows)


def default_rule_paths() -> list[Path]:
    """Where the blue-team rules sit when the projects are cloned side by side."""
    root = Path(__file__).resolve().parent.parent
    # Detection-Lab is the source of the Windows rules (Cloud-SOC runs the same ones in
    # Sentinel), so measuring against it alone is deterministic and avoids double counting.
    # CI clones it inside the repo; a developer usually has it as a sibling folder.
    for base in (root / "Detection-Lab" / "rules", root.parent / "Detection-Lab" / "rules"):
        if base.exists():
            return [base]
    return []
