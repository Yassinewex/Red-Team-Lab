"""Command line for the lab.

  python -m redteam check                 check every scenario is well formed
  python -m redteam coverage [--rules D]  measure how much my rules would catch
  python -m redteam chain                 print the attack chain as text
  python -m redteam report [--out F]      write the HTML report
  python -m redteam build                 rewrite docs/ATTACK_CHAIN.md and coverage.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import mitre
from .attack import load, problems, steps
from .coverage import default_rule_paths, measure
from .docs import build as build_docs
from .report import write as write_report


def _rule_paths(args) -> list[Path]:
    if args.rules:
        return [Path(p) for p in args.rules]
    found = default_rule_paths()
    if not found:
        print("No rules found next door. Clone Detection-Lab and/or Cloud-SOC beside this repo,")
        print("or pass --rules <folder>. Measuring against nothing would be dishonest.", file=sys.stderr)
    return found


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="redteam", description="Attack a lab AD, then measure the defense.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    for name in ("coverage", "report", "build", "chain"):
        q = sub.add_parser(name)
        if name in ("coverage", "report", "build"):
            q.add_argument("--rules", nargs="+", help="folders of detection rules to measure against")
        if name == "report":
            q.add_argument("--out", default="report.html")
    args = p.parse_args(argv)

    scenarios = load()

    if args.cmd == "check":
        errs = problems(scenarios)
        for e in errs:
            print("  -", e)
        print(f"{len(steps(scenarios))} steps in {len(scenarios)} scenarios: "
              f"{'all valid' if not errs else str(len(errs)) + ' problem(s)'}")
        return 1 if errs else 0

    if args.cmd == "chain":
        for sc in scenarios:
            print(f"\n== {sc.name} :: {sc.goal}")
            for st in sc.steps:
                print(f"  [{st.technique}] {st.tactic:18} {st.name}  ({mitre.name(st.technique)})")
        return 0

    if args.cmd == "coverage":
        rep = measure(scenarios, _rule_paths(args))
        for r in rep.rows:
            mark = "OK  " if r.detected else "MISS"
            rules = ("  <- " + ", ".join(r.rules)) if r.rules else ""
            print(f"  {mark} [{r.step.technique}] {r.step.name}{rules}")
        print(f"\n{rep.score} steps are caught. {len(rep.blind)} blind spot(s).")
        return 0

    if args.cmd == "report":
        out = write_report(Path(args.out))
        print("Wrote", out)
        return 0

    if args.cmd == "build":
        changed = build_docs(rule_paths=_rule_paths(args))
        print("Updated: " + (", ".join(changed) if changed else "nothing to change"))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
