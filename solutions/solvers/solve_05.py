#!/usr/bin/env python3
"""Challenge 05 solver: diff the approved logic against what is running."""
import difflib, hashlib, re
from _common import CH

d = CH / "05-plc-logic-review/files"
approved = (d / "LIFT_STATION_approved_r7.st").read_text()
running = (d / "LIFT_STATION_running_on_plc.st").read_text()
print("running sha256:", hashlib.sha256(running.encode()).hexdigest())
diff = [l for l in difflib.unified_diff(approved.splitlines(), running.splitlines(), lineterm="") if l[:1] in "+-"]
print("\n".join(diff))

xor_key = int(re.search(r"XOR 16#([0-9A-F]+)", running).group(1), 16)
target = int(re.search(r"wDiagKey = 16#([0-9A-F]+)", running).group(1), 16)
trigger = xor_key ^ target
limit = re.search(r"rHiHiLimit\s*: REAL := ([0-9.]+)", running).group(1)
bypassed = re.search(r"IF xDiagMode THEN\s+(\w+) := FALSE", running).group(1)
print(f"trigger word = 0x{trigger:04X} = {trigger}")
print(f"ICSCTF{{{trigger}_{bypassed}_{limit}}}")
