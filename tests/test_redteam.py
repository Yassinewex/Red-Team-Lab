"""Tests: the scenarios are well formed, the MITRE ids are real, the coverage number is honest,
and the generated files are up to date. Coverage runs against the real Detection-Lab rules,
which CI clones beside the repo.
"""
import json
from pathlib import Path

import pytest

from redteam import mitre
from redteam.attack import load, problems, steps
from redteam.coverage import default_rule_paths, measure, rule_techniques
from redteam.docs import build

ROOT = Path(__file__).resolve().parent.parent
SCEN = load()
RULES = default_rule_paths()
needs_rules = pytest.mark.skipif(not RULES, reason="Detection-Lab rules not found next to the repo")


def test_scenarios_are_valid():
    assert problems(SCEN) == []


def test_there_are_several_scenarios_and_steps():
    assert len(SCEN) >= 5
    assert len(steps(SCEN)) >= 15


def test_every_technique_is_known_and_well_formed():
    for _, st in steps(SCEN):
        assert mitre.ID.match(st.technique), st.technique
        assert mitre.known(st.technique), st.technique
        assert mitre.tactic(st.technique) in mitre.TACTICS


def test_technique_url_shape():
    assert mitre.url("T1558.003") == "https://attack.mitre.org/techniques/T1558/003/"
    assert mitre.url("T1047") == "https://attack.mitre.org/techniques/T1047/"


def test_scenario_chain_covers_a_real_attack_path():
    tactics = {st.tactic for _, st in steps(SCEN)}
    for needed in ("initial-access", "credential-access", "lateral-movement", "persistence"):
        assert needed in tactics


@needs_rules
def test_coverage_is_the_published_number():
    rep = measure(SCEN, RULES)
    assert len(rep.rows) == 19
    assert len(rep.detected) == 13
    assert len(rep.blind) == 6


@needs_rules
def test_the_blind_spots_are_the_expected_ones():
    rep = measure(SCEN, RULES)
    blind = {r.step.technique for r in rep.blind}
    # AS-REP roasting, Pass-the-Hash and the Golden Ticket have no rule yet; so does recon.
    assert {"T1558.004", "T1550.002", "T1558.001"} <= blind
    assert "T1087.002" in blind


@needs_rules
def test_a_covered_step_names_a_real_rule_file():
    rep = measure(SCEN, RULES)
    dcsync = next(r for r in rep.rows if r.step.technique == "T1003.006")
    assert "dcsync" in dcsync.rules


@needs_rules
def test_alias_credits_the_log_clearing_rule():
    cat = rule_techniques(RULES)
    assert "T1070.001" in cat  # event_log_cleared is tagged with Detection-Lab's own number


@needs_rules
def test_generated_files_are_up_to_date():
    assert build(rule_paths=RULES) == [], "run: python -m redteam build"


def test_coverage_json_matches_scenarios():
    data = json.loads((ROOT / "coverage.json").read_text(encoding="utf-8"))
    assert data["total"] == len(steps(SCEN))
