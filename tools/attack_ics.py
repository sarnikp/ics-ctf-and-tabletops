#!/usr/bin/env python3
"""Validate ATT&CK for ICS references and build an ATT&CK Navigator layer.

    python3 tools/attack_ics.py validate [--stix ics-attack.json]
    python3 tools/attack_ics.py layer    [--stix ics-attack.json]   # writes tabletops/navigator/*.json

Without --stix the current ics-attack.json is downloaded from MITRE's attack-stix-data repo.
Validation fails on revoked/deprecated/unknown IDs, and on technique names in mapping tables
that don't match MITRE's (sub-techniques are written "Parent: Child").
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"
ID_RE = re.compile(r"\bT[01]\d{3}(?:\.\d{3})?\b")
ROW_RE = re.compile(r"^\| ([^|]+?) \| (T[01]\d{3}(?:\.\d{3})?) \| ([^|]*) \|$", re.M)
SOURCES = sorted([*ROOT.glob("challenges/*/README.md"), *ROOT.glob("tabletops/TT*.md")])


def load_stix(path: str | None) -> dict:
    if path:
        return json.loads(Path(path).read_text())
    with urllib.request.urlopen(STIX_URL, timeout=60) as r:  # noqa: S310 (fixed MITRE URL)
        return json.loads(r.read())


def techniques(stix: dict) -> tuple[dict[str, str], set[str], str]:
    names, retired = {}, set()
    for o in stix["objects"]:
        if o.get("type") != "attack-pattern":
            continue
        tid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not tid:
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            retired.add(tid)
        else:
            names[tid] = o["name"]
    full = {t: (f"{names[t.split('.')[0]]}: {n}" if "." in t and t.split(".")[0] in names else n)
            for t, n in names.items()}
    version = next((o.get("x_mitre_version", "?") for o in stix["objects"]
                    if o.get("type") == "x-mitre-collection"), "?")
    return full, retired, version


def validate(stix: dict) -> int:
    names, retired, version = techniques(stix)
    errors = 0
    for f in SOURCES:
        text = f.read_text()
        for tid in sorted(set(ID_RE.findall(text))):
            if tid in retired:
                print(f"{f.relative_to(ROOT)}: {tid} is revoked/deprecated in ATT&CK for ICS v{version}")
                errors += 1
            elif tid not in names:
                print(f"{f.relative_to(ROOT)}: {tid} is not an ATT&CK for ICS technique")
                errors += 1
        mapping = text.split("## ATT&CK for ICS mapping")[-1] if "## ATT&CK for ICS mapping" in text else ""
        for name, tid, _ in ROW_RE.findall(mapping):
            if tid in names and name.strip() != names[tid]:
                print(f"{f.relative_to(ROOT)}: '{name.strip()}' should be '{names[tid]}' for {tid}")
                errors += 1
    print(f"checked {len(SOURCES)} files against ATT&CK for ICS v{version}: {errors} problem(s)")
    return 1 if errors else 0


def layer(stix: dict) -> int:
    names, _retired, version = techniques(stix)
    out_dir = ROOT / "tabletops" / "navigator"
    out_dir.mkdir(parents=True, exist_ok=True)
    usage: dict[str, list[str]] = {}
    for f in SOURCES:
        label = f.parent.name if f.name == "README.md" else f.stem
        for tid in sorted(set(ID_RE.findall(f.read_text()))):
            if tid in names:
                usage.setdefault(tid, []).append(label)
    max_uses = max(len(v) for v in usage.values())
    doc = {
        "name": "ICS CTF + IR tabletop coverage",
        "versions": {"layer": "4.5", "navigator": "5.1.0", "attack": str(version)},
        "domain": "ics-attack",
        "description": "Techniques exercised by the challenges and tabletops in ics-ctf-and-tabletops. Score = number of exercises.",
        "gradient": {"colors": ["#dbeafe", "#1d4ed8"], "minValue": 0, "maxValue": max_uses},
        "techniques": [{"techniqueID": t, "score": len(v), "comment": ", ".join(v), "enabled": True}
                       for t, v in sorted(usage.items())],
        "legendItems": [],
        "showTacticRowBackground": True,
    }
    path = out_dir / "ics-ctf-and-tabletops-layer.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {path.relative_to(ROOT)} with {len(usage)} techniques")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["validate", "layer"])
    ap.add_argument("--stix")
    a = ap.parse_args()
    stix = load_stix(a.stix)
    return validate(stix) if a.cmd == "validate" else layer(stix)


if __name__ == "__main__":
    sys.exit(main())
