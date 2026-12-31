"""One self-contained HTML page: the attack chain, and the purple-team coverage matrix."""
from __future__ import annotations

import html
from pathlib import Path

from . import mitre
from .attack import Scenario, load
from .coverage import Report, default_rule_paths, measure

CSS = """
*{box-sizing:border-box} body{margin:0;background:#0b0f14;color:#dbe4ee;
font-family:'Segoe UI',system-ui,-apple-system,Helvetica,Arial,sans-serif;line-height:1.5}
.wrap{max-width:1000px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:30px;margin:0 0 4px} .sub{color:#8aa0b6;margin:0 0 28px}
.cards{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 36px}
.card{flex:1;min-width:150px;background:#111926;border:1px solid #1f2d3d;border-radius:14px;padding:18px 20px}
.card b{font-size:30px;display:block} .card span{color:#8aa0b6;font-size:13px}
h2{font-size:20px;margin:34px 0 4px} .goal{color:#8aa0b6;margin:0 0 14px;font-style:italic}
.step{background:#111926;border:1px solid #1f2d3d;border-radius:12px;padding:14px 18px;margin:10px 0}
.row{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap}
.name{font-weight:600} .tag{font-size:12px;color:#8aa0b6}
.pill{font-size:12px;font-weight:600;padding:2px 10px;border-radius:999px;white-space:nowrap}
.ok{background:#10351f;color:#6ee7a0} .no{background:#3a1620;color:#ff8da1}
.story{color:#c3d0de;margin:8px 0} code,pre{font-family:'Cascadia Code',Consolas,monospace}
pre{background:#0a1018;border:1px solid #1b2636;border-radius:8px;padding:10px 12px;overflow:auto}
pre{font-size:13px;color:#b9c7d6}
.meta{font-size:13px;color:#8aa0b6;margin:6px 0 0} .meta b{color:#dbe4ee}
.rules{font-size:12px;color:#6ee7a0} a{color:#6fb7ff}
"""


def _step_html(step, row) -> str:
    pill = '<span class="pill ok">detected</span>' if row.detected else '<span class="pill no">blind spot</span>'
    rules = f'<div class="rules">caught by: {", ".join(html.escape(r) for r in row.rules)}</div>' if row.rules else ""
    lab = html.escape("\n".join(step.lab))
    link = f'<a href="{mitre.url(step.technique)}">{step.technique}</a>'
    tag = f"{html.escape(mitre.name(step.technique))} · {link} · {step.tactic}"
    return f"""
    <div class="step">
      <div class="row"><span class="name">{html.escape(step.name)}</span>
        <span class="tag">{tag}</span></div>
      <div class="story">{html.escape(step.story.strip())}</div>
      <pre>{lab}</pre>
      <div class="meta"><b>Leaves.</b> {html.escape("; ".join(step.leaves))}</div>
      <div class="meta"><b>Fix.</b> {html.escape(step.fix.strip())}</div>
      <div class="meta">{pill} {rules}</div>
    </div>"""


def render(scenarios: list[Scenario], report: Report) -> str:
    verdict = {id(r.step): r for r in report.rows}
    body = []
    for sc in scenarios:
        body.append(f'<h2>{html.escape(sc.name)}</h2><p class="goal">{html.escape(sc.goal)}</p>')
        body += [_step_html(st, verdict[id(st)]) for st in sc.steps]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Red-Team-Lab report</title>
<style>{CSS}</style></head><body><div class="wrap">
<h1>Red-Team-Lab report</h1>
<p class="sub">One attack on a lab Active Directory, step by step, measured against my own detection rules.</p>
<div class="cards">
  <div class="card"><b>{len(report.rows)}</b><span>attacker steps</span></div>
  <div class="card"><b>{len(report.detected)}</b><span>caught by a rule I have</span></div>
  <div class="card"><b>{len(report.blind)}</b><span>blind spots to close</span></div>
  <div class="card"><b>{len({r.step.technique for r in report.rows})}</b><span>MITRE techniques</span></div>
</div>
{"".join(body)}
</div></body></html>"""


def write(path: Path) -> Path:
    scenarios = load()
    report = measure(scenarios, default_rule_paths())
    path.write_text(render(scenarios, report), encoding="utf-8", newline="\n")
    return path
