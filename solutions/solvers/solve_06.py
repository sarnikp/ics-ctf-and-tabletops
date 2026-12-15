#!/usr/bin/env python3
"""Challenge 06 solver: find when the level reading stopped telling the truth."""
import csv, re
from _common import CH

d = CH / "06-historian-forensics/files"
rows = list(csv.DictReader(open(d / "historian_export.csv")))

# A real tank level moves whenever the pump runs. Find the first sample from which
# LIT101.PV stays inside a +/-0.5 band for the rest of the export while P101 keeps running.
lv = [float(r["LIT101.PV"]) for r in rows]
start = None
for i in range(len(rows) - 30):
    window = lv[i:]
    if max(window) - min(window) <= 0.5:
        start = i
        break
ts = rows[start]["timestamp_utc"][11:19]
pump_on = sum(int(r["P101.RUN"]) for r in rows[start:]) / len(rows[start:])
print(f"LIT101.PV flat from {ts} (pump running {pump_on:.0%} of the time afterwards)")

account = None
for line in open(d / "audit.log"):
    if "TAG_OVERRIDE" in line and "LIT101.PV" in line:
        account = re.search(r"user=(\S+)", line).group(1)
        print("override:", line.strip())
print(f"ICSCTF{{{ts}_LIT101.PV_{account}}}")
