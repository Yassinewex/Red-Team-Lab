"""Load the attack scenarios and check that each one is well formed.

A scenario is one YAML file in `scenarios/`. It is an ordered chain of steps.
Each step is one attacker move, tied to a MITRE ATT&CK technique, with:
  - the commands to run in your OWN lab (`lab`),
  - what the move leaves in the logs (`leaves`),
  - how to stop it (`fix`).

Whether a step is *detected* is not written here. It is measured by
`redteam.coverage` against the real detection rules of my other projects, so
the number cannot be faked.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from . import mitre

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"

STEP_KEYS = {"name", "technique", "story", "lab", "leaves", "fix"}


@dataclass(frozen=True)
class Step:
    name: str
    technique: str
    story: str
    lab: tuple[str, ...]
    leaves: tuple[str, ...]
    fix: str

    @property
    def tactic(self) -> str:
        return mitre.tactic(self.technique)


@dataclass(frozen=True)
class Scenario:
    key: str          # the file name without .yaml
    name: str
    goal: str
    steps: tuple[Step, ...]


def _load_file(path: Path) -> Scenario:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    steps = tuple(
        Step(
            name=s["name"],
            technique=s["technique"],
            story=s["story"],
            lab=tuple(s.get("lab", [])),
            leaves=tuple(s.get("leaves", [])),
            fix=s["fix"],
        )
        for s in raw["steps"]
    )
    return Scenario(key=path.stem, name=raw["name"], goal=raw["goal"], steps=steps)


def load(folder: Path = SCENARIOS) -> list[Scenario]:
    return [_load_file(p) for p in sorted(folder.glob("*.yaml"))]


def steps(scenarios: list[Scenario]) -> list[tuple[Scenario, Step]]:
    return [(sc, st) for sc in scenarios for st in sc.steps]


def problems(scenarios: list[Scenario]) -> list[str]:
    """Everything wrong with the scenarios, as plain sentences. Empty means fine."""
    out: list[str] = []
    if not scenarios:
        out.append("No scenario was found.")
    seen_ids: set[str] = set()
    for sc in scenarios:
        raw = yaml.safe_load((SCENARIOS / f"{sc.key}.yaml").read_text(encoding="utf-8"))
        for i, s in enumerate(raw["steps"], 1):
            where = f"{sc.key} step {i}"
            extra = set(s) - STEP_KEYS
            if extra:
                out.append(f"{where}: unknown key(s) {', '.join(sorted(extra))}")
            for req in ("name", "technique", "story", "fix"):
                if not s.get(req):
                    out.append(f"{where}: missing {req}")
            t = s.get("technique", "")
            if not mitre.ID.match(t):
                out.append(f"{where}: '{t}' is not a technique id like T1558.003")
            elif not mitre.known(t):
                out.append(f"{where}: {t} is not in mitre/techniques.json")
            if not s.get("lab"):
                out.append(f"{where}: no lab command, so nobody can reproduce it")
            if not s.get("leaves"):
                out.append(f"{where}: 'leaves' is empty, so there is nothing to detect on")
        for st in sc.steps:
            seen_ids.add(st.technique)
    _ = seen_ids
    return out
