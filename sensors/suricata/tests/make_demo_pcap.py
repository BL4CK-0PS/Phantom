#!/usr/bin/env python3
"""Write a small synthetic pcap of the PHANTOM demo scenario (no capture needed).

Usage: make_demo_pcap.py OUTPUT.pcap

Flows (documentation addresses only; the lab bridge is 172.30.99.0/24):
  1. 198.51.100.20:51000 -> decoy 172.30.99.10:22   SSH handshake + version banners
  2. decoy DNS query 172.30.99.10:53000 -> 192.0.2.53:53 (no answer: egress dropped)
  3. decoy 172.30.99.10:40000 -> 198.51.100.7:80     SYN + 2 retransmits (dropped)
  4. decoy ICMP echo -> 198.51.100.7                  (dropped)

Packets are synthetic: they exercise Suricata's real decoders, rules and EVE
output, but they are not a capture of real attacker traffic.
"""
import struct
import sys
from datetime import datetime, timezone

T0 = datetime(2026, 12, 4, 6, 0, 0, tzinfo=timezone.utc).timestamp()
MAC_A, MAC_B = bytes.fromhex("02420a000001"), bytes.fromhex("02421e639e0a")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def ipv4(src, dst, proto, payload, ident):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def pseudo(src, dst, proto, length):
    return ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(src, sport, dst, dport, seq, ack, flags, data=b""):
    offs = 5 << 12
    fl = {"S": 0x02, "A": 0x10, "P": 0x08, "F": 0x01}
    bits = sum(fl[c] for c in flags)
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offs | bits, 64240, 0, 0)
    c = csum(pseudo(src, dst, 6, len(hdr) + len(data)) + hdr + data)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + data


def udp(src, sport, dst, dport, data):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    c = csum(pseudo(src, dst, 17, len(hdr) + len(data)) + hdr + data) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + data


def icmp_echo(ident, seq, data=b"phantom-isolation-test"):
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return hdr[:2] + struct.pack("!H", csum(hdr + data)) + hdr[4:] + data


def dns_query(qid, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def main(path):
    pkts = []  # (time, src, dst, proto, l4)
    ident = [1000]

    def add(t, src, dst, proto, l4):
        ident[0] += 1
        pkts.append((T0 + t, ipv4(src, dst, proto, l4, ident[0])))

    c, cp, s, sp = "198.51.100.20", 51000, "172.30.99.10", 22
    cs, ss = 1_000_000, 2_000_000
    srv_banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"
    cli_banner = b"SSH-2.0-OpenSSH_9.7\r\n"
    add(1.250, c, s, 6, tcp(c, cp, s, sp, cs, 0, "S"))
    add(1.251, s, c, 6, tcp(s, sp, c, cp, ss, cs + 1, "SA"))
    add(1.252, c, s, 6, tcp(c, cp, s, sp, cs + 1, ss + 1, "A"))
    add(1.300, s, c, 6, tcp(s, sp, c, cp, ss + 1, cs + 1, "PA", srv_banner))
    add(1.301, c, s, 6, tcp(c, cp, s, sp, cs + 1, ss + 1 + len(srv_banner), "A"))
    add(1.310, c, s, 6, tcp(c, cp, s, sp, cs + 1, ss + 1 + len(srv_banner), "PA", cli_banner))
    add(1.311, s, c, 6, tcp(s, sp, c, cp, ss + 1 + len(srv_banner), cs + 1 + len(cli_banner), "A"))
    add(5.000, c, s, 6, tcp(c, cp, s, sp, cs + 1 + len(cli_banner), ss + 1 + len(srv_banner), "FA"))
    add(5.001, s, c, 6, tcp(s, sp, c, cp, ss + 1 + len(srv_banner), cs + 2 + len(cli_banner), "FA"))
    add(5.002, c, s, 6, tcp(c, cp, s, sp, cs + 2 + len(cli_banner), ss + 2 + len(srv_banner), "A"))

    add(29.500, s, "192.0.2.53", 17, udp(s, 53000, "192.0.2.53", 53, dns_query(0x1d2e, "updates.example.com")))

    d = "198.51.100.7"
    for i, t in enumerate((30.0, 31.0, 33.0)):
        add(t, s, d, 6, tcp(s, 40000, d, 80, 3_000_000, 0, "S"))
    add(31.500, s, d, 1, icmp_echo(7, 1))

    pkts.sort(key=lambda p: p[0])
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, ip in pkts:
            frame = MAC_B + MAC_A + b"\x08\x00" + ip
            sec, usec = int(t), int(round((t - int(t)) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
    print("wrote %d packets to %s" % (len(pkts), path))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip().splitlines()[2])
    main(sys.argv[1])
