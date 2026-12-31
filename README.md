<div align="center">

# 🎯 Red-Team-Lab

**Attack a lab Active Directory on purpose, step by step — then measure how much of it my own detection rules actually catch.**

[![tests](https://github.com/Yassinewex/Red-Team-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Red-Team-Lab/actions/workflows/tests.yml)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C0392B)
![Purple team](https://img.shields.io/badge/approach-purple%20team-8957e5)
![Scope](https://img.shields.io/badge/scope-your%20own%20lab%20only-2ea36b)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/chain.svg" alt="An attacker crosses six phases on a lab Active Directory, from foothold to taking the whole domain. Each phase shows how many of its steps my own detection rules catch." width="900">

[Try it](#-try-it) · [The attack](#-the-attack) · [Results](#-results-the-honest-part) · [Scope](#-scope-and-ethics) · [Full chain](docs/ATTACK_CHAIN.md) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 Overview
My other projects **defend**. This one **attacks**, so I can prove the defense is real. It walks one full attack
across a lab Active Directory — from the phishing email to owning the whole domain — and for every step it checks:
**would a rule I already wrote catch this?**

It is a **purple-team** project: red team (the attack) on the left, blue team (the detection) on the right, honest number in the middle.

| Part | What it is |
|---|---|
| **Scenarios** | 6 attack phases, 19 steps, each tied to a [MITRE ATT&CK](https://attack.mitre.org) technique, with the lab command, what it leaves in the logs, and how to stop it |
| **Coverage** | A tool that reads the real rules of [Detection-Lab](https://github.com/Yassinewex/Detection-Lab) and marks each step **detected** or a **blind spot** — the number cannot be hand-typed |
| **Report** | One HTML page: the whole attack, with the detection verdict on every step |

The attack is **documentation and a measuring tool**, not a weapon: the steps are standard, well-known techniques,
meant to be reproduced **only in a lab you own**. See [Scope and ethics](#-scope-and-ethics).

---

## 🚀 Try it

You need Python 3.11 or newer. No lab, no Windows, no network — the measuring runs on the rule files.

```
git clone https://github.com/Yassinewex/Red-Team-Lab
cd Red-Team-Lab
git clone https://github.com/Yassinewex/Detection-Lab   # the rules to measure against
pip install -r requirements.txt
python -m redteam report --out report.html
```

Then open `report.html`.

| Command | What it does |
|---|---|
| `python -m redteam chain` | Print the whole attack, phase by phase |
| `python -m redteam coverage` | For each step: caught by one of my rules, or a blind spot |
| `python -m redteam report` | Write the HTML report |
| `python -m redteam check` | Check every scenario is well formed |

To reproduce the attack itself, build the lab from my
[Active Directory lab](https://github.com/Yassinewex/Active-Directory-IIS-Lab) and run the steps there, on your own machines.

---

## 🗺️ The attack

Six phases, from the first click to the whole domain. The full version — every command, every log, every fix — is in
**[docs/ATTACK_CHAIN.md](docs/ATTACK_CHAIN.md)**.

| Phase | What the attacker does | Caught |
|---|---|---|
| **1. Foothold** | The phishing attachment runs, then hidden PowerShell | **3 / 3** |
| **2. Recon** | Reads the whole directory over LDAP (BloodHound) to find a path to admin | **0 / 3** |
| **3. Credentials** | Password spraying, AS-REP roasting, Kerberoasting | **2 / 3** |
| **4. Lateral move** | Dumps LSASS, re-uses a hash, runs commands over WinRM and WMI | **3 / 4** |
| **5. Domain takeover** | DCSync pulls every hash, then a Golden Ticket | **2 / 3** |
| **6. Persist & clean** | Scheduled task, Run key, wipes the Security log | **3 / 3** |

---

## 📸 Screenshots

**The report: every step of the attack, with the detection verdict**

<img src="docs/images/report.png" alt="The Red-Team-Lab report: each attack step with its MITRE technique, the lab command, what it leaves, the fix, and a green 'detected' or red 'blind spot' tag" width="860">

---

## 📊 Results (the honest part)

**13 of the 19 attack steps are caught by a rule I already have. 6 are blind spots.** That number is *measured*
by `python -m redteam coverage` against the real [Detection-Lab](https://github.com/Yassinewex/Detection-Lab) rules — the
test suite fails if the generated files disagree with it, so it cannot drift.

The **6 blind spots are the point of the project**, not a weakness to hide:

| Blind spot | Why it is quiet | How I would close it |
|---|---|---|
| Domain recon (LDAP / BloodHound) | Looks like normal directory traffic | An identity tool (Defender for Identity), or honey accounts |
| AS-REP roasting | Rare event 4768 with no rule yet | A rule on pre-auth type 0 from an unusual host |
| Pass-the-Hash | An ordinary-looking NTLM logon | LAPS, workstation firewall, NTLM-where-Kerberos-expected rule |
| Golden Ticket | A forged ticket looks valid | Rotate krbtgt twice, short ticket lifetimes, identity tool |

So the lab both **shows the attack works** and **names exactly where my defense does not reach yet** — which is the next
thing to build in Detection-Lab and Cloud-SOC. That loop (attack → measure → close the gap) is *defense in depth*.

**Honest limits**
- This measures *technique coverage* on paper (does a rule exist for this ATT&CK id), not a live run. A rule can exist and still miss a clever variant.
- The attack was not executed end to end against a production domain — it is written to be reproduced in a lab you own.
- The scenarios are a teaching path, not every AD attack that exists.

---

## 🛡️ Scope and ethics

- Everything here is for a **lab you own** — my [Active Directory lab](https://github.com/Yassinewex/Active-Directory-IIS-Lab), or your own test domain.
- The techniques are **public and well documented**; the value is the attack-and-detect-and-fix loop, not any single command.
- Do **not** run these against systems you are not allowed to test. Nothing here is a ready-made weapon or an exploit for a specific target.
- Every step ends with how to **detect and stop it** — the goal is a better defender.

---

## 🧩 With my other projects

One attack, six projects. Red team breaks in; blue team catches it.

| Project | Side | Its part |
|---|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | 🔵 | Attacks the running app before launch and proves it survives — ship / don't-ship (DAST) |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | 🔵 | Reads the email that starts the attack and names the bad site |
| 🎯 **Red-Team-Lab** | 🔴 | Runs the attack across the lab, and measures what gets caught |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | 🔵 | The Windows rules this lab is measured against |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | 🔵 | Runs those rules in Microsoft Sentinel, plus the cloud |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | 🔵 | Where the alerts land, for triage and investigation |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | 🔵 | Hardens the cloud before the attack (CSPM) |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | 🔵 | Blocks vulnerable code before it ships (DevSecOps / CI gate) |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | 🎯 | The domain to attack and defend |

The coverage number is read straight from Detection-Lab's rules, so the red side and the blue side always agree.

---

## ✅ Tests

| Test | What it checks |
|---|---|
| Scenarios | Every step is well formed, with a real MITRE id and a tactic |
| Coverage | The 13 / 19 number, and that the named blind spots really have no rule |
| Docs | `ATTACK_CHAIN.md` and `coverage.json` match the scenarios |
| Lint | `ruff` clean |

CI clones Detection-Lab at a pinned commit, so the measured number is reproducible.

## 🗂️ Files

```
scenarios/   the attack, one YAML file per phase
redteam/     load the scenarios, measure coverage, write the report
mitre/        the slice of ATT&CK the lab uses, checked offline
docs/        the full attack chain (generated) and the diagram
tests/        the checks above
```

## 🎓 Skills shown
Red teaming · Active Directory attacks · MITRE ATT&CK · Purple teaming · Detection engineering · Kerberos (Kerberoasting, AS-REP, Golden Ticket) · Lateral movement · Threat-informed defense · Python · Continuous testing
