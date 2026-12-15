#!/usr/bin/env python3
"""Regenerate every challenge artifact deterministically.

    python3 generators/build_challenges.py          # write files
    python3 generators/build_challenges.py --check  # verify committed files are up to date

All addresses are RFC 1918 lab addresses in a fictional plant. Nothing here
talks to a network: it only writes files.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from pcaplib import PcapWriter, TcpSession  # noqa: E402
import protocols as p  # noqa: E402

CH = ROOT / "challenges"


# ---------------------------------------------------------------------------- 01 rogue write

def ch01_rogue_write() -> dict[str, bytes]:
    rng = random.Random(101)
    pc = PcapWriter()
    hmi, ews, rogue = "10.10.20.10", "10.10.20.50", "10.10.20.66"
    plc_a, plc_b = "10.10.30.11", "10.10.30.12"

    regs_a = [612, 41, 870, 750, 950, 200, 0, 0, 1, 0, 900, 1]
    regs_b = [55, 1200, 1, 0, 0, 0, 0, 1, 0, 0]

    s_a = TcpSession(pc, hmi, plc_a, 49812, 502, c_seq=0x1A2B0000, s_seq=0x5C000000)
    s_b = TcpSession(pc, hmi, plc_b, 49813, 502, c_seq=0x1A2C0000, s_seq=0x5D000000)
    s_a.handshake()
    s_b.handshake()
    tid = 0
    t = 0.0
    events = {31.0: "hmi_ack", 62.0: "ews", 203.0: "rogue"}
    done = set()
    while t < 300:
        # process drift
        regs_a[0] = max(150, min(980, regs_a[0] + rng.choice([-3, -2, -1, 0, 1, 2, 3])))
        regs_a[1] = 38 + rng.randrange(0, 7)
        regs_a[2] = min(regs_a[10], 860 + rng.randrange(0, 20))
        regs_b[0] = 53 + rng.randrange(0, 5)
        regs_b[1] = 1190 + rng.randrange(0, 25)

        tid = (tid + 1) & 0xFFFF
        s_a.request(p.mbap(tid, 1, p.mb_read_holding_req(0, 12)), gap=0.002)
        s_a.response(p.mbap(tid, 1, p.mb_read_holding_resp(regs_a)))
        tid = (tid + 1) & 0xFFFF
        s_b.request(p.mbap(tid, 1, p.mb_read_holding_req(0, 10)), gap=0.003)
        s_b.response(p.mbap(tid, 1, p.mb_read_holding_resp(regs_b)))

        for at, name in events.items():
            if t >= at and name not in done:
                done.add(name)
                if name == "hmi_ack":
                    # operator acknowledges alarm on PLC B (normal HMI write)
                    tid += 1
                    s_b.request(p.mbap(tid, 1, p.mb_write_single_reg(7, 0)))
                    s_b.response(p.mbap(tid, 1, p.mb_write_single_reg(7, 0)))
                    regs_b[7] = 0
                elif name == "ews":
                    # approved change CHG-1042: level setpoint 750 -> 780
                    e = TcpSession(pc, ews, plc_a, 51022, 502, c_seq=0x22000000, s_seq=0x61000000)
                    e.handshake()
                    e.request(p.mbap(1, 1, p.mb_read_holding_req(0, 12)))
                    e.response(p.mbap(1, 1, p.mb_read_holding_resp(regs_a)))
                    e.request(p.mbap(2, 1, p.mb_write_single_reg(3, 780)))
                    e.response(p.mbap(2, 1, p.mb_write_single_reg(3, 780)))
                    regs_a[3] = 780
                    e.close()
                elif name == "rogue":
                    r = TcpSession(pc, rogue, plc_a, 40117, 502, c_seq=0x0BAD0000, s_seq=0x63000000)
                    r.handshake()
                    r.request(p.mbap(0x0101, 1, p.mb_read_holding_req(0, 12)))
                    r.response(p.mbap(0x0101, 1, p.mb_read_holding_resp(regs_a)))
                    r.request(p.mbap(0x0102, 1, p.mb_write_single_reg(10, 1450)))
                    r.response(p.mbap(0x0102, 1, p.mb_write_single_reg(10, 1450)))
                    regs_a[10] = 1450
                    r.request(p.mbap(0x0103, 1, p.mb_read_holding_req(10, 1)))
                    r.response(p.mbap(0x0103, 1, p.mb_read_holding_resp([1450])))
                    r.close()
        pc.advance(2.0)
        t += 2.0
    s_a.close()
    s_b.close()
    return {"files/rogue_write.pcap": pc.to_bytes()}


# ---------------------------------------------------------------------------- 02 recon

def ch02_recon() -> dict[str, bytes]:
    pc = PcapWriter(start_ts=1767254400.0)
    scanner = "10.10.20.77"
    hmi = "10.10.20.10"
    open_hosts = {
        "10.10.30.11": ["NorthBay Automation", "NB-PLC-220", "V3.4.1"],
        "10.10.30.12": ["NorthBay Automation", "NB-PLC-220", "V3.4.1"],
        "10.10.30.21": ["Kessel Drives", "KD-GW-8", "V1.9.0"],
    }
    closed_hosts = {"10.10.30.5", "10.10.30.14", "10.10.30.40"}  # alive, port 502 closed

    # background HMI polling the two PLCs
    bg = [TcpSession(pc, hmi, h, 49900 + i, 502, c_seq=0x30000000 + i, s_seq=0x70000000 + i)
          for i, h in enumerate(["10.10.30.11", "10.10.30.12"])]
    for s in bg:
        s.handshake()
    tid = 0

    def poll():
        nonlocal tid
        for s in bg:
            tid += 1
            s.request(p.mbap(tid, 1, p.mb_read_holding_req(0, 8)), gap=0.01)
            s.response(p.mbap(tid, 1, p.mb_read_holding_resp([100 + tid % 7, 40, 1, 0, 0, 0, 0, 1])))

    for _ in range(5):
        poll()
        pc.advance(2.0)

    # 1) TCP SYN sweep of 10.10.30.1-50 on 502
    from pcaplib import build_tcp_frame, SYN, RST, ACK
    sport = 61000
    for last in range(1, 51):
        ip = f"10.10.30.{last}"
        sport += 1
        pc.add(build_tcp_frame(scanner, ip, sport, 502, 0x7E57_0000 + last, 0, SYN, ip_id=pc.next_ip_id(), window=1024), gap=0.02)
        if ip in open_hosts:
            pc.add(build_tcp_frame(ip, scanner, 502, sport, 0x4400_0000 + last, 0x7E57_0000 + last + 1, SYN | ACK, ip_id=pc.next_ip_id()))
            pc.add(build_tcp_frame(scanner, ip, sport, 502, 0x7E57_0000 + last + 1, 0, RST, ip_id=pc.next_ip_id(), window=0))
        elif ip in closed_hosts:
            pc.add(build_tcp_frame(ip, scanner, 502, sport, 0, 0x7E57_0000 + last + 1, RST | ACK, ip_id=pc.next_ip_id(), window=0))
        if last % 10 == 0:
            poll()

    pc.advance(4.0)
    poll()

    # 2) Read Device Identification against every open host
    for i, (ip, objs) in enumerate(open_hosts.items()):
        s = TcpSession(pc, scanner, ip, 41500 + i, 502, c_seq=0x5CA00000 + i * 0x1000, s_seq=0x4500_0000 + i)
        s.handshake(gap=0.3)
        s.request(p.mbap(0x0001, 0xFF if ip != "10.10.30.21" else 1, p.mb_read_device_id_req()))
        s.response(p.mbap(0x0001, 0xFF if ip != "10.10.30.21" else 1, p.mb_read_device_id_resp(objs)))
        s.close()

    poll()

    # 3) Unit-ID sweep behind the gateway (units 1..10)
    gw = TcpSession(pc, scanner, "10.10.30.21", 41600, 502, c_seq=0x5CB00000, s_seq=0x4600_0000)
    gw.handshake(gap=0.5)
    answering = {1: [4012, 1, 0, 0], 2: [3990, 1, 0, 0], 4: [0, 0, 0, 3]}
    for unit in range(1, 11):
        gw.request(p.mbap(0x0100 + unit, unit, p.mb_read_holding_req(0, 4)), gap=0.15)
        if unit in answering:
            gw.response(p.mbap(0x0100 + unit, unit, p.mb_read_holding_resp(answering[unit])))
        else:
            gw.response(p.mbap(0x0100 + unit, unit, p.mb_exception(3, 0x0B)), gap=0.5)
    gw.close()

    for _ in range(3):
        pc.advance(2.0)
        poll()
    for s in bg:
        s.close()
    return {"files/recon.pcap": pc.to_bytes()}


# ---------------------------------------------------------------------------- 03 dnp3

def ch03_dnp3() -> dict[str, bytes]:
    rng = random.Random(303)
    pc = PcapWriter(start_ts=1767340800.0)
    master_ip, outstation_ip, attacker_ip = "10.20.0.5", "10.20.1.20", "10.20.0.99"
    master_addr, out_addr = 1, 10

    breakers = [True, True, False, True]          # BI0..3: breaker closed?
    analogs = [1312, 1298, 0, 1405, 498, 502]      # line currents/voltages (scaled)
    s = TcpSession(pc, master_ip, outstation_ip, 50120, 20000, c_seq=0x0D000000, s_seq=0x0E000000)
    s.handshake()
    seq = 0
    oseq = 0

    def master_send(func, objs, sess=s, src=master_addr):
        nonlocal seq
        seq = (seq + 1) & 0x0F
        sess.request(p.dnp3_frame(out_addr, src, True, p.dnp3_apdu(seq, func, objs, transport_seq=seq)))
        return seq

    def out_reply(objs, aseq, sess=s, dest=master_addr):
        nonlocal oseq
        oseq = (oseq + 1) & 0x3F
        sess.response(p.dnp3_frame(dest, out_addr, False,
                                   p.dnp3_apdu(aseq, 0x81, objs, iin=b"\x00\x00", transport_seq=oseq)))

    t = 0
    while t < 240:
        for i in range(len(analogs)):
            if analogs[i]:
                analogs[i] += rng.randrange(-4, 5)
        a = master_send(0x01, p.dnp3_class0_read())
        out_reply(p.dnp3_static_objects(breakers, analogs), a)

        if t == 60:
            # legitimate select-before-operate CLOSE of breaker 2 by the SCADA master
            crob = p.dnp3_crob(2, 0x41)
            a = master_send(0x03, crob)          # SELECT
            out_reply(crob, a)
            a = master_send(0x04, crob)          # OPERATE
            out_reply(crob, a)
            breakers[2] = True
            analogs[2] = 1180
        if t == 150:
            # rogue: direct operate TRIP of breaker 3 from an unexpected IP, spoofing master DNP3 address 1
            r = TcpSession(pc, attacker_ip, outstation_ip, 44312, 20000, c_seq=0x0BAD1000, s_seq=0x0F000000)
            r.handshake(gap=0.4)
            crob = p.dnp3_crob(3, 0x81)
            r.request(p.dnp3_frame(out_addr, master_addr, True, p.dnp3_apdu(3, 0x05, crob, transport_seq=3)))
            r.response(p.dnp3_frame(master_addr, out_addr, False,
                                     p.dnp3_apdu(3, 0x81, crob, iin=b"\x00\x00", transport_seq=1)))
            r.close()
            breakers[3] = False
            analogs[3] = 0
        pc.advance(5.0)
        t += 5
    s.close()
    return {"files/substation_dnp3.pcap": pc.to_bytes()}


# ---------------------------------------------------------------------------- 04 s7comm

def ch04_s7() -> dict[str, bytes]:
    rng = random.Random(404)
    pc = PcapWriter(start_ts=1767427200.0)
    hmi, ews, attacker, plc = "10.30.0.10", "10.30.0.20", "10.30.0.42", "10.30.1.5"

    def connect(client, cport, cseq, sseq):
        s = TcpSession(pc, client, plc, cport, 102, c_seq=cseq, s_seq=sseq)
        s.handshake()
        s.request(p.cotp_cr(src_ref=cport & 0xFFFF))
        s.response(p.cotp_cr(src_ref=cport & 0xFFFF, confirm=True))
        s.request(p.s7_pdu(1, 0x0100, p.s7_setup_comm_param()))
        s.response(p.s7_pdu(3, 0x0100, p.s7_setup_comm_param()))
        return s

    def read_db(s, ref, db, start, length, data):
        s.request(p.s7_pdu(1, ref, p.s7_read_db_param(db, start, length)))
        prm, dat = p.s7_read_resp(1, data)
        s.response(p.s7_pdu(3, ref, prm, dat))

    h = connect(hmi, 49200, 0x11000000, 0x21000000)
    ref = 0x0200
    t = 0
    while t < 180:
        ref += 1
        read_db(h, ref, 1, 0, 16, bytes(rng.randrange(0, 256) for _ in range(16)))
        ref += 1
        read_db(h, ref, 2, 0, 8, bytes([0, 1, 0, 0, 0x42, 0x48, 0, 0]))
        if t == 42:
            e = connect(ews, 50300, 0x12000000, 0x22000000)
            read_db(e, 0x0300, 1, 0, 16, bytes(16))
            prm, dat = p.s7_szl_request(0x0011, 0x0000)
            e.request(p.s7_pdu(7, 0x0301, prm, dat))
            e.close()
        if t == 120:
            a = connect(attacker, 44102, 0x0BAD2000, 0x23000000)
            prm, dat = p.s7_szl_request(0x0011, 0x0000)
            a.request(p.s7_pdu(7, 0x0A01, prm, dat))
            rec = struct_record()
            prm, dat = p.s7_szl_response(0x0011, 0x0000, rec)
            a.response(p.s7_pdu(7, 0x0A01, prm, dat))
            read_db(a, 0x0A02, 7, 0, 4, bytes([0x00, 0x01, 0x00, 0x00]))   # recipe/run state DB
            a.request(p.s7_pdu(1, 0x0A03, p.PLC_STOP_PARAM))
            a.response(p.s7_pdu(3, 0x0A03, bytes([0x29])))
            a.close()
        pc.advance(3.0)
        t += 3
    h.close()
    return {"files/plc_stop.pcap": pc.to_bytes()}


def struct_record() -> bytes:
    import struct as st
    mlfb = b"CTF-CPU 315-LAB-0001"  # fictional order number, 20 bytes
    return st.pack(">H", 1) + mlfb[:20].ljust(20, b" ") + st.pack(">HHH", 0, 0x0001, 0x0001)


# ---------------------------------------------------------------------------- 06 historian

def ch06_historian() -> dict[str, bytes]:
    rng = random.Random(606)
    out = io.StringIO()
    out.write("timestamp_utc,LIT101.PV,LIC101.SP,P101.RUN,FIT201.PV,MV201.POS,LIT301.PV\n")
    level, sp, pump, mv, level3 = 640.0, 650.0, 1, 50.0, 410.0
    frozen_value = None
    freeze_start = 2 * 3600 + 17 * 60 + 40   # 02:17:40
    sp_change = 2 * 3600 + 19 * 60 + 10       # 02:19:10
    end = 3 * 3600
    for sec in range(2 * 3600, end, 10):
        hh, mm, ss = sec // 3600, sec % 3600 // 60, sec % 60
        ts = f"2026-01-05T{hh:02d}:{mm:02d}:{ss:02d}Z"
        if sec >= sp_change:
            sp = 1250.0   # above the physical overflow height (1200 cm)
        # simple tank physics: inflow from P101, outflow via MV201
        inflow = 15.0 if pump else 0.0
        outflow = 10.0 * mv / 50.0
        raw = level + inflow - outflow + rng.uniform(-0.4, 0.4)
        spill = max(0.0, raw - 1200.0)
        level = max(0.0, min(1200.0, raw))
        # controller (real one, running on the PLC) chases the *setpoint*
        pump = 1 if level < sp else 0
        mv = 50.0 + rng.uniform(-1.5, 1.5)
        level3 = level3 + rng.uniform(-0.6, 0.6) + spill * 0.6   # overflow lands in downstream tank T-301
        flow = (15.0 * 6 if pump else 0.0) + rng.uniform(-2, 2)
        shown = level
        if sec >= freeze_start:
            if frozen_value is None:
                frozen_value = round(level, 1)
            shown = frozen_value + rng.choice([-0.1, 0.0, 0.0, 0.1])   # replayed / pinned value with tiny jitter
        out.write(f"{ts},{shown:.1f},{sp:.1f},{pump},{flow:.1f},{mv:.1f},{level3:.1f}\n")

    audit = """\
2026-01-05T01:58:02Z HMI-02 INFO  user=op.kowal       action=LOGIN        result=SUCCESS src=10.40.2.21
2026-01-05T02:03:44Z HMI-02 INFO  user=op.kowal       action=ACK_ALARM    tag=FIT201.LO result=SUCCESS
2026-01-05T02:09:15Z EWS-01 INFO  user=eng.nowak      action=LOGIN        result=SUCCESS src=10.40.3.10
2026-01-05T02:09:51Z EWS-01 INFO  user=eng.nowak      action=ONLINE_VIEW  target=PLC-100 result=SUCCESS
2026-01-05T02:11:02Z EWS-01 INFO  user=eng.nowak      action=LOGOUT       result=SUCCESS
2026-01-05T02:14:27Z HIST-01 WARN user=svc_hist_bkp   action=LOGIN        result=FAILURE src=10.40.9.88 reason=bad_password
2026-01-05T02:14:31Z HIST-01 WARN user=svc_hist_bkp   action=LOGIN        result=FAILURE src=10.40.9.88 reason=bad_password
2026-01-05T02:14:40Z HIST-01 INFO user=svc_hist_bkp   action=LOGIN        result=SUCCESS src=10.40.9.88
2026-01-05T02:15:03Z HIST-01 INFO user=svc_hist_bkp   action=OPC_BROWSE   target=PLC-100 result=SUCCESS
2026-01-05T02:17:38Z HIST-01 INFO user=svc_hist_bkp   action=TAG_OVERRIDE tag=LIT101.PV mode=SUBSTITUTE result=SUCCESS
2026-01-05T02:19:09Z HMI-02 INFO  user=svc_hist_bkp   action=WRITE        tag=LIC101.SP old=650.0 new=1250.0 result=SUCCESS src=10.40.9.88
2026-01-05T02:21:30Z HMI-02 INFO  user=op.kowal       action=VIEW_TREND   tag=LIT101.PV result=SUCCESS
2026-01-05T02:40:12Z HMI-02 WARN  system              action=ALARM        tag=LIT301.HI state=ACTIVE
2026-01-05T02:41:05Z HMI-02 INFO  user=op.kowal       action=ACK_ALARM    tag=LIT301.HI result=SUCCESS
2026-01-05T02:52:44Z HIST-01 INFO user=svc_hist_bkp   action=LOGOUT       result=SUCCESS
"""
    return {"files/historian_export.csv": out.getvalue().encode(),
            "files/audit.log": audit.encode()}


BUILDERS = {
    "01-modbus-rogue-write": ch01_rogue_write,
    "02-modbus-recon": ch02_recon,
    "03-dnp3-direct-operate": ch03_dnp3,
    "04-s7comm-plc-stop": ch04_s7,
    "06-historian-forensics": ch06_historian,
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if committed artifacts differ")
    args = ap.parse_args()
    stale = []
    for chal, fn in BUILDERS.items():
        for rel, blob in fn().items():
            path = CH / chal / rel
            if args.check:
                if not path.exists() or path.read_bytes() != blob:
                    stale.append(str(path.relative_to(ROOT)))
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
            print(f"wrote {path.relative_to(ROOT)}  sha256={hashlib.sha256(blob).hexdigest()[:16]}  {len(blob)} bytes")
    if stale:
        print("Out of date (run generators/build_challenges.py):", *stale, sep="\n  ")
        return 1
    if args.check:
        print("all generated artifacts are up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
