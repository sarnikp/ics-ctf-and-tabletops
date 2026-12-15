#!/usr/bin/env python3
"""Challenge 02 solver: reconstruct the attacker's reconnaissance."""
from collections import Counter
from _common import CH
from pcaplib import read_pcap, SYN, ACK
from protocols import parse_mbap

pkts = list(read_pcap(CH / "02-modbus-recon/files/recon.pcap"))
syns = Counter(p.src for p in pkts if p.flags == SYN and p.dport == 502)
scanner = syns.most_common(1)[0][0]
open_hosts = sorted({p.src for p in pkts if p.dst == scanner and p.sport == 502 and p.flags == SYN | ACK})

vendor_of, answered_units = {}, set()
for p in pkts:
    if p.src not in open_hosts or p.dst != scanner or not p.payload:
        continue
    for _tid, unit, pdu in parse_mbap(p.payload):
        if pdu[:2] == b"\x2b\x0e":
            n, off, objs = pdu[6], 7, []
            for _ in range(n):
                ln = pdu[off + 1]
                objs.append(pdu[off + 2: off + 2 + ln].decode())
                off += 2 + ln
            vendor_of[p.src] = objs[0]
        elif pdu[0] == 3 and p.src == "10.10.30.21":
            answered_units.add(unit)

print("scanner:", scanner, "| port 502 open on:", open_hosts)
print("vendors:", vendor_of, "| gateway units answering:", sorted(answered_units))
print(f"ICSCTF{{{scanner}_{len(open_hosts)}_{vendor_of['10.10.30.21'].replace(' ', '')}_{len(answered_units)}}}")
