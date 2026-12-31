"""The small slice of MITRE ATT&CK the lab uses, read from mitre/techniques.json.

Everything is checked offline, so the lab needs no network and no API key.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "mitre" / "techniques.json"

# A technique id looks like T1558 or T1558.003.
ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# The tactics of the enterprise matrix, in the order of an attack.
TACTICS = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]


@lru_cache(maxsize=1)
def _table() -> dict[str, dict]:
    data = json.loads(TABLE.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if ID.match(k)}


def known(technique: str) -> bool:
    return technique in _table()


def name(technique: str) -> str:
    return _table()[technique]["name"]


def tactic(technique: str) -> str:
    return _table()[technique]["tactic"]


def url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def parent(technique: str) -> str:
    """T1558.003 -> T1558. A technique that is already a parent stays itself."""
    return technique.split(".")[0]


def family(technique: str) -> set[str]:
    """A technique, its parent, and (for a parent) every child in the table."""
    out = {technique, parent(technique)}
    if "." not in technique:
        out |= {t for t in _table() if parent(t) == technique}
    return out
