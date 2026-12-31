"""Write the files made from the scenarios: the attack chain and the coverage table.

`python -m redteam build` regenerates them, and the tests check they are up to date,
so the repository never drifts from the scenarios.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import mitre
from .attack import Scenario, load, steps
from .coverage import Report, default_rule_paths, measure

ROOT = Path(__file__).resolve().parent.parent


def attack_chain_md(scenarios: list[Scenario], report: Report) -> str:
    verdict = {id(r.step): r for r in report.rows}
    out = [
        "# The attack chain",
        "",
        "Written by `python -m redteam build`. Each step is one attacker move, tied to a",
        "[MITRE ATT&CK](https://attack.mitre.org) technique, with the lab command, what it leaves",
        "in the logs, and how to stop it. **Detected / blind** is measured against the rules of",
        "[Detection-Lab](https://github.com/Yassinewex/Detection-Lab) and",
        "[Cloud-SOC](https://github.com/Yassinewex/Cloud-SOC) by `python -m redteam coverage`.",
        "",
        f"**Score: {report.score} steps are caught by a rule I already have.** "
        "The rest are the blind spots this lab is meant to show.",
        "",
    ]
    for sc in scenarios:
        out += [f"## {sc.name}", "", f"_{sc.goal}_", ""]
        for st in sc.steps:
            row = verdict[id(st)]
            mark = "✅ detected" if row.detected else "🔴 blind spot"
            rules = (" · " + ", ".join(f"`{r}`" for r in row.rules)) if row.rules else ""
            out += [
                f"### {st.name}",
                "",
                f"**{mitre.name(st.technique)}** · [{st.technique}]({mitre.url(st.technique)}) "
                f"· {st.tactic} · {mark}{rules}",
                "",
                st.story.strip(),
                "",
                "```",
                *st.lab,
                "```",
                "",
                "**Leaves.** " + "; ".join(st.leaves),
                "",
                "**Fix.** " + st.fix.strip(),
                "",
            ]
    return "\n".join(out).rstrip() + "\n"


def coverage_json(report: Report) -> str:
    data = {
        "score": report.score,
        "detected": len(report.detected),
        "blind": len(report.blind),
        "total": len(report.rows),
        "steps": [
            {
                "scenario": r.scenario,
                "step": r.step.name,
                "technique": r.step.technique,
                "detected": r.detected,
                "rules": list(r.rules),
            }
            for r in report.rows
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def build(root: Path = ROOT, rule_paths: list[Path] | None = None) -> list[str]:
    scenarios = load()
    report = measure(scenarios, rule_paths if rule_paths is not None else default_rule_paths())
    writes = {
        root / "docs" / "ATTACK_CHAIN.md": attack_chain_md(scenarios, report),
        root / "coverage.json": coverage_json(report),
    }
    changed = []
    for path, text in writes.items():
        old = path.read_text(encoding="utf-8") if path.exists() else None
        if old != text:
            path.write_text(text, encoding="utf-8", newline="\n")
            changed.append(path.name)
    _ = steps
    return changed
