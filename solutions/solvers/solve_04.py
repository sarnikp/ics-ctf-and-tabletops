#!/usr/bin/env python3
"""Challenge 04 solver: what stopped the CPU and what did the attacker look at first?"""
import struct
from _common import CH
from pcaplib import read_pcap
from protocols import parse_s7

stopper, reads = None, {}
for p in read_pcap(CH / "04-s7comm-plc-stop/files/plc_stop.pcap"):
    if p.dport != 102 or not p.payload:
        continue
    s7 = parse_s7(p.payload)
    if not s7:
        continue
    rosctr, _ref, param, _data = s7
    if rosctr == 1 and param[0] == 0x04:
        db = struct.unpack(">H", param[8:10])[0]
        reads.setdefault(p.src, set()).add(db)
    if rosctr == 1 and param[0] == 0x29:
        stopper = p.src
        func = param[0]
        print(f"frame {p.index}: {p.src} sent PLC STOP, service {param[7:].decode()}")

db = sorted(reads[stopper])[0]
print("DBs read per host:", {k: sorted(v) for k, v in reads.items()})
print(f"ICSCTF{{{stopper}_DB{db}_0x{func:02x}}}")
