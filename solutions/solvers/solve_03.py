#!/usr/bin/env python3
"""Challenge 03 solver: who operated a breaker, and how?"""
from _common import CH
from pcaplib import read_pcap
from protocols import parse_dnp3
import struct

FUNCS = {3: "SELECT", 4: "OPERATE", 5: "DIRECT_OPERATE", 6: "DIRECT_OPERATE_NR"}
master_ip = None
for p in read_pcap(CH / "03-dnp3-direct-operate/files/substation_dnp3.pcap"):
    if p.dport != 20000 or not p.payload:
        continue
    d = parse_dnp3(p.payload)
    if master_ip is None and d["func"] == 1:
        master_ip = p.src                       # first host doing integrity polls = real master
    if d["func"] in FUNCS:
        obj = d["objects"]
        index = struct.unpack("<H", obj[5:7])[0]
        code = obj[7]
        print(f"frame {p.index}: {p.src} (DNP3 src {d['src']}) {FUNCS[d['func']]} idx {index} code 0x{code:02x}")
        if p.src != master_ip:
            print(f"ICSCTF{{{p.src}_{index}_0x{code:02x}}}")
