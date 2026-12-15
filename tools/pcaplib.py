"""Tiny dependency-free PCAP writer/reader used by the challenge generators and solvers.

Only what the challenges need: Ethernet II / IPv4 / TCP with correct checksums,
simple TCP session bookkeeping, and a reader that hands back TCP payloads.
Everything is deterministic (fixed timestamps, fixed ISNs) so the generated
files are byte-for-byte reproducible and CI can verify them.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Iterator

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip(addr: str) -> bytes:
    return ipaddress.IPv4Address(addr).packed


def mac_for(ip: str) -> bytes:
    """Stable locally-administered MAC derived from the IP (02:00:xx:xx:xx:xx)."""
    return b"\x02\x00" + _ip(ip)


def build_tcp_frame(src: str, dst: str, sport: int, dport: int, seq: int, ack: int,
                    flags: int, payload: bytes = b"", ip_id: int = 0, ttl: int = 64,
                    window: int = 64240) -> bytes:
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                          5 << 4, flags, window, 0, 0)
    pseudo = _ip(src) + _ip(dst) + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    csum = _checksum(pseudo + tcp_hdr + payload)
    tcp_hdr = tcp_hdr[:16] + struct.pack("!H", csum) + tcp_hdr[18:]
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, ttl, 6, 0,
                         _ip(src), _ip(dst))
    ip_hdr = ip_hdr[:10] + struct.pack("!H", _checksum(ip_hdr)) + ip_hdr[12:]
    eth = mac_for(dst) + mac_for(src) + b"\x08\x00"
    return eth + ip_hdr + tcp_hdr + payload


class PcapWriter:
    def __init__(self, start_ts: float = 1767225600.0):  # 2026-01-01T00:00:00Z
        self.ts = start_ts
        self.frames: list[tuple[float, bytes]] = []
        self._ip_id = 0x1000

    def advance(self, seconds: float) -> None:
        self.ts += seconds

    def add(self, frame: bytes, gap: float = 0.0005) -> None:
        self.ts += gap
        self.frames.append((self.ts, frame))

    def next_ip_id(self) -> int:
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        return self._ip_id

    def to_bytes(self) -> bytes:
        out = [struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)]
        for ts, frame in self.frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            out.append(frame)
        return b"".join(out)

    def save(self, path) -> None:
        with open(path, "wb") as fh:
            fh.write(self.to_bytes())


@dataclass
class TcpSession:
    """Client/server TCP conversation with automatic seq/ack tracking."""
    pcap: PcapWriter
    client: str
    server: str
    cport: int
    sport: int
    c_seq: int = 1000
    s_seq: int = 5000
    open: bool = field(default=False)

    def _send(self, from_client: bool, flags: int, payload: bytes = b"", gap: float = 0.0005):
        if from_client:
            frame = build_tcp_frame(self.client, self.server, self.cport, self.sport,
                                    self.c_seq, self.s_seq if flags & ACK else 0, flags, payload,
                                    self.pcap.next_ip_id())
            self.c_seq += len(payload) + (1 if flags & (SYN | FIN) else 0)
        else:
            frame = build_tcp_frame(self.server, self.client, self.sport, self.cport,
                                    self.s_seq, self.c_seq, flags, payload,
                                    self.pcap.next_ip_id())
            self.s_seq += len(payload) + (1 if flags & (SYN | FIN) else 0)
        self.pcap.add(frame, gap)

    def handshake(self, gap: float = 0.001):
        self._send(True, SYN, gap=gap)
        self._send(False, SYN | ACK)
        self._send(True, ACK)
        self.open = True

    def request(self, payload: bytes, gap: float = 0.001):
        self._send(True, PSH | ACK, payload, gap)

    def response(self, payload: bytes, gap: float = 0.004):
        self._send(False, PSH | ACK, payload, gap)

    def ack_from_client(self):
        self._send(True, ACK)

    def close(self, gap: float = 0.001):
        self._send(True, FIN | ACK, gap=gap)
        self._send(False, FIN | ACK)
        self._send(True, ACK)
        self.open = False

    def refused(self):
        """SYN answered by RST (closed port)."""
        self._send(True, SYN)
        self._send(False, RST | ACK)


# ----------------------------------------------------------------------------- reader

@dataclass
class Packet:
    index: int          # 1-based frame number, matches Wireshark
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    flags: int
    payload: bytes


def read_pcap(path) -> Iterator[Packet]:
    with open(path, "rb") as fh:
        data = fh.read()
    magic = struct.unpack("<I", data[:4])[0]
    if magic != PCAP_MAGIC:
        raise ValueError("only little-endian microsecond pcap is supported")
    off, idx = 24, 0
    while off + 16 <= len(data):
        sec, usec, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
        frame = data[off + 16: off + 16 + incl]
        off += 16 + incl
        idx += 1
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        if frame[23] != 6:
            continue
        ip_start = 14
        total_len = struct.unpack("!H", frame[16:18])[0]
        src = str(ipaddress.IPv4Address(frame[26:30]))
        dst = str(ipaddress.IPv4Address(frame[30:34]))
        t = ip_start + ihl
        sport, dport = struct.unpack("!HH", frame[t:t + 4])
        doff = (frame[t + 12] >> 4) * 4
        flags = frame[t + 13]
        payload = frame[t + doff: ip_start + total_len]
        yield Packet(idx, sec + usec / 1e6, src, dst, sport, dport, flags, payload)
