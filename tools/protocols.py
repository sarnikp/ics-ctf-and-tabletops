"""Minimal builders/parsers for Modbus/TCP, DNP3 and S7comm used by generators and solvers.

These are intentionally small and readable so learners can study them next to
Wireshark's dissectors. They are NOT complete protocol stacks.
"""
from __future__ import annotations

import struct

# ============================================================================ Modbus/TCP

def mbap(tid: int, unit: int, pdu: bytes) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def mb_read_holding_req(start: int, qty: int) -> bytes:
    return struct.pack(">BHH", 3, start, qty)


def mb_read_holding_resp(values: list[int]) -> bytes:
    return struct.pack(">BB", 3, len(values) * 2) + b"".join(struct.pack(">H", v & 0xFFFF) for v in values)


def mb_write_single_reg(addr: int, value: int) -> bytes:
    return struct.pack(">BHH", 6, addr, value)


def mb_write_multiple_regs_req(addr: int, values: list[int]) -> bytes:
    body = b"".join(struct.pack(">H", v) for v in values)
    return struct.pack(">BHHB", 16, addr, len(values), len(body)) + body


def mb_write_multiple_regs_resp(addr: int, count: int) -> bytes:
    return struct.pack(">BHH", 16, addr, count)


def mb_exception(func: int, code: int) -> bytes:
    return struct.pack(">BB", func | 0x80, code)


def mb_read_device_id_req(object_id: int = 0) -> bytes:
    # FC 43 / MEI 14, Read Device ID code 01 (basic)
    return struct.pack(">BBBB", 0x2B, 0x0E, 0x01, object_id)


def mb_read_device_id_resp(objects: list[str]) -> bytes:
    out = struct.pack(">BBBBBBB", 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, len(objects))
    for i, val in enumerate(objects):
        raw = val.encode()
        out += struct.pack(">BB", i, len(raw)) + raw
    return out


def parse_mbap(payload: bytes):
    """Yield (tid, unit, pdu) for every Modbus/TCP ADU in a TCP payload."""
    off = 0
    while off + 7 <= len(payload):
        tid, proto, length, unit = struct.unpack(">HHHB", payload[off:off + 7])
        if proto != 0:
            return
        pdu = payload[off + 7: off + 6 + length]
        yield tid, unit, pdu
        off += 6 + length

# ============================================================================ DNP3

def _dnp_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return ~crc & 0xFFFF


def dnp3_frame(dest: int, src: int, from_master: bool, tpdu: bytes) -> bytes:
    """Link layer frame (unconfirmed user data) with per-block CRCs."""
    ctrl = 0xC4 if from_master else 0x44
    hdr = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(tpdu), ctrl, dest, src)
    out = hdr + struct.pack("<H", _dnp_crc(hdr))
    for i in range(0, len(tpdu), 16):
        block = tpdu[i:i + 16]
        out += block + struct.pack("<H", _dnp_crc(block))
    return out


def dnp3_apdu(seq: int, func: int, objects: bytes = b"", iin: bytes | None = None,
              transport_seq: int = 0) -> bytes:
    th = 0xC0 | (transport_seq & 0x3F)
    ac = 0xC0 | (seq & 0x0F)
    body = bytes([ac, func]) + (iin if iin is not None else b"") + objects
    return bytes([th]) + body


def dnp3_class0_read() -> bytes:
    return bytes([60, 1, 0x06])  # g60v1, qualifier 0x06 (all)


def dnp3_static_objects(binaries: list[bool], analogs: list[int]) -> bytes:
    out = bytes([1, 2, 0x00, 0, len(binaries) - 1])
    out += bytes(0x81 if b else 0x01 for b in binaries)
    out += bytes([30, 2, 0x00, 0, len(analogs) - 1])
    for a in analogs:
        out += struct.pack("<Bh", 0x01, a)
    return out


def dnp3_crob(index: int, code: int, on_ms: int = 1000, off_ms: int = 0, status: int = 0) -> bytes:
    # g12v1, qualifier 0x28 (2-byte count, 2-byte index prefix)
    return bytes([12, 1, 0x28]) + struct.pack("<HH", 1, index) + struct.pack(
        "<BBIIB", code, 1, on_ms, off_ms, status)


def parse_dnp3(payload: bytes):
    """Return dict with link + application fields for a single-fragment DNP3 frame."""
    if len(payload) < 10 or payload[:2] != b"\x05\x64":
        return None
    length, ctrl, dest, src = struct.unpack("<BBHH", payload[2:8])
    user_len = length - 5
    data, off = b"", 10
    while len(data) < user_len:
        take = min(16, user_len - len(data))
        data += payload[off:off + take]
        off += take + 2
    app = data[1:]
    func = app[1]
    has_iin = func in (0x81, 0x82, 0x83)
    objects = app[4:] if has_iin else app[2:]
    return {"ctrl": ctrl, "dest": dest, "src": src, "func": func, "objects": objects,
            "app_seq": app[0] & 0x0F}

# ============================================================================ S7comm (S7-300/400 classic)

def tpkt(payload: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def cotp_cr(src_ref: int = 1, dst_tsap: int = 0x0102, confirm: bool = False) -> bytes:
    """COTP Connection Request (client) or Connection Confirm (server, confirm=True)."""
    params = bytes([0xC0, 1, 0x0A]) + bytes([0xC1, 2, 0x01, 0x00]) + bytes([0xC2, 2]) + struct.pack(">H", dst_tsap)
    if confirm:
        body = bytes([0xD0]) + struct.pack(">HHB", src_ref, 0x0044, 0) + params
    else:
        body = bytes([0xE0]) + struct.pack(">HHB", 0, src_ref, 0) + params
    return tpkt(bytes([len(body)]) + body)


def s7_pdu(rosctr: int, pdu_ref: int, param: bytes, data: bytes = b"") -> bytes:
    hdr = struct.pack(">BBHHHH", 0x32, rosctr, 0, pdu_ref, len(param), len(data))
    if rosctr in (2, 3):
        hdr += b"\x00\x00"  # error class / code
    return tpkt(b"\x02\xF0\x80" + hdr + param + data)


def s7_setup_comm_param() -> bytes:
    return bytes([0xF0, 0x00]) + struct.pack(">HHH", 1, 1, 480)


def s7_read_db_param(db: int, start_byte: int, length: int) -> bytes:
    addr = start_byte * 8
    item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack(">HH", length, db) + bytes([0x84]) + addr.to_bytes(3, "big")
    return bytes([0x04, 0x01]) + item


def s7_read_resp(param_count: int, data: bytes) -> tuple[bytes, bytes]:
    return bytes([0x04, param_count]), bytes([0xFF, 0x04]) + struct.pack(">H", len(data) * 8) + data


PLC_STOP_PARAM = bytes([0x29, 0, 0, 0, 0, 0, 0x09]) + b"P_PROGRAM"


def s7_szl_request(szl_id: int, index: int) -> tuple[bytes, bytes]:
    param = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
    data = bytes([0xFF, 0x09]) + struct.pack(">HHH", 4, szl_id, index)
    return param, data


def s7_szl_response(szl_id: int, index: int, record: bytes) -> tuple[bytes, bytes]:
    param = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x84, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00])
    body = struct.pack(">HHHH", szl_id, index, len(record), 1) + record
    data = bytes([0xFF, 0x09]) + struct.pack(">H", len(body)) + body
    return param, data


def parse_s7(payload: bytes):
    """Return (rosctr, pdu_ref, param, data) for an S7comm PDU inside TPKT/COTP-DT, else None."""
    if len(payload) < 7 or payload[0] != 3 or payload[5] != 0xF0:
        return None
    s7 = payload[7:]
    if not s7 or s7[0] != 0x32:
        return None
    rosctr, _red, ref, plen, dlen = struct.unpack(">BHHHH", s7[1:10])
    hl = 12 if rosctr in (2, 3) else 10
    param = s7[hl:hl + plen]
    data = s7[hl + plen: hl + plen + dlen]
    return rosctr, ref, param, data
