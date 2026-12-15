#!/usr/bin/env python3
"""Challenge 01 solver: find the Modbus write that nobody approved."""
from _common import CH
from pcaplib import read_pcap
from protocols import parse_mbap
import struct

APPROVED = {("10.10.20.50", 3)}           # CHG-1042: EWS may change HR3
HMI = "10.10.20.10"                      # HMI alarm-ack writes are normal

for pkt in read_pcap(CH / "01-modbus-rogue-write/files/rogue_write.pcap"):
    if pkt.dport != 502 or not pkt.payload:
        continue
    for _tid, _unit, pdu in parse_mbap(pkt.payload):
        if pdu[0] == 6:
            reg, val = struct.unpack(">HH", pdu[1:5])
            print(f"frame {pkt.index}: {pkt.src} -> {pkt.dst} write HR{reg} = {val}")
            if pkt.src != HMI and (pkt.src, reg) not in APPROVED:
                print(f"ICSCTF{{{pkt.src}_hr{reg}_{val}}}")
