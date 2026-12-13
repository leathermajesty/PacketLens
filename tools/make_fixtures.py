"""Generate synthetic test captures for the browser analyzer, plus scapy's own reading of them.

    .venv/bin/python tools/make_fixtures.py

Writes tests/fixtures/:
  protocols.pcap      one or more packets of every Phase 1 protocol (Ethernet, little-endian, µs)
  protocols.pcapng    the same packets as PCAPNG (scapy's writer)
  linktypes/*.pcap    the same IPv4 DNS query over raw IP, Linux SLL, SLL2 and BSD loopback
  expected.json       what scapy decodes for every packet in protocols.pcap: the reference
                      the JS decoder is cross-checked against (tests/js/crosscheck.test.mjs)

Only documentation addresses are used (RFC 5737 / RFC 3849 / RFC 7042), never real traffic.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (ICMPv6EchoRequest, ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6NDOptDstLLAddr,
                                ICMPv6NDOptSrcLLAddr, IPv6, IPv6ExtHdrHopByHop)
from scapy.layers.l2 import ARP, LLC, STP, Dot1Q, Dot3, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, wrpcap

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
T0 = 1_700_000_000.0

GW = ("192.0.2.1", "00:00:5e:00:53:01")         # gateway
PC = ("192.0.2.10", "00:00:5e:00:53:10")         # laptop
PHONE = ("192.0.2.20", "02:00:5e:00:53:20")      # phone with a locally administered MAC
WEB = "203.0.113.80"                             # "internet" server (TEST-NET-3)
DNS_SRV = "198.51.100.53"                        # "internet" resolver (TEST-NET-2)
V6_PC, V6_GW, V6_WEB = "fe80::10", "fe80::1", "2001:db8::80"
BC = "ff:ff:ff:ff:ff:ff"


def _ext(typ: int, body: bytes) -> bytes:
    return struct.pack("!HH", typ, len(body)) + body


def tls_client_hello(sni: str, alpn: list[str]) -> bytes:
    """A TLS 1.3-style ClientHello record, built by hand (RFC 8446 §4.1.2)."""
    name = sni.encode()
    exts = (_ext(0x0a0a, b"")                                                      # GREASE
            + _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)     # server_name
            + _ext(16, (lambda l: struct.pack("!H", len(l)) + l)(b"".join(bytes([len(a)]) + a.encode() for a in alpn)))
            + _ext(43, bytes([4]) + struct.pack("!HH", 0x0304, 0x0303)))           # supported_versions
    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0xc02f)
    body = (struct.pack("!H", 0x0303) + bytes(range(32)) + bytes([0]) + struct.pack("!H", len(ciphers)) + ciphers
            + bytes([1, 0]) + struct.pack("!H", len(exts)) + exts)
    hs = bytes([1]) + len(body).to_bytes(3, "big") + body
    return bytes([22]) + struct.pack("!HH", 0x0301, len(hs)) + hs


def tls_server_hello() -> bytes:
    exts = _ext(43, struct.pack("!H", 0x0304))
    body = struct.pack("!H", 0x0303) + bytes(range(32, 64)) + bytes([0]) + struct.pack("!H", 0x1301) + bytes([0]) + struct.pack("!H", len(exts)) + exts
    hs = bytes([2]) + len(body).to_bytes(3, "big") + body
    return bytes([22]) + struct.pack("!HH", 0x0303, len(hs)) + hs


def eth(src, dst, typ=None):
    return Ether(src=src, dst=dst) if typ is None else Ether(src=src, dst=dst, type=typ)


def build() -> list:
    pc_out = lambda: eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB)      # noqa: E731
    web_in = lambda: eth(GW[1], PC[1]) / IP(src=WEB, dst=PC[0])      # noqa: E731
    hello = Raw(tls_client_hello("www.example.com", ["h2", "http/1.1"]))
    server_hello = Raw(tls_server_hello())
    quic_initial = bytes([0xc3]) + struct.pack("!I", 1) + bytes([8]) + bytes.fromhex("0011223344556677") + bytes([0]) + bytes(40)
    pkts = [
        # ARP
        eth(PC[1], BC) / ARP(op=1, hwsrc=PC[1], psrc=PC[0], pdst=GW[0]),
        eth(GW[1], PC[1]) / ARP(op=2, hwsrc=GW[1], psrc=GW[0], hwdst=PC[1], pdst=PC[0]),
        # DHCP DORA for the phone
        eth(PHONE[1], BC) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
        / BOOTP(chaddr=bytes.fromhex("02005e005320"), xid=0x1234) / DHCP(options=[("message-type", "discover"), ("hostname", b"test-phone"), ("vendor_class_id", b"android-dhcp-14"), "end"]),
        eth(GW[1], BC) / IP(src=GW[0], dst="255.255.255.255") / UDP(sport=67, dport=68)
        / BOOTP(op=2, yiaddr=PHONE[0], chaddr=bytes.fromhex("02005e005320"), xid=0x1234)
        / DHCP(options=[("message-type", "offer"), ("server_id", GW[0]), ("subnet_mask", "255.255.255.0"), ("router", GW[0]), "end"]),
        eth(PHONE[1], BC) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
        / BOOTP(chaddr=bytes.fromhex("02005e005320"), xid=0x1234) / DHCP(options=[("message-type", "request"), ("requested_addr", PHONE[0]), ("hostname", b"test-phone"), "end"]),
        eth(GW[1], BC) / IP(src=GW[0], dst="255.255.255.255") / UDP(sport=67, dport=68)
        / BOOTP(op=2, yiaddr=PHONE[0], chaddr=bytes.fromhex("02005e005320"), xid=0x1234)
        / DHCP(options=[("message-type", "ack"), ("server_id", GW[0]), ("subnet_mask", "255.255.255.0"), ("router", GW[0]), "end"]),
        # DNS query + response (with name compression in the answer)
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=DNS_SRV) / UDP(sport=53001, dport=53) / DNS(id=0xbeef, rd=1, qd=DNSQR(qname="www.example.com")),
        eth(GW[1], PC[1]) / IP(src=DNS_SRV, dst=PC[0]) / UDP(sport=53, dport=53001)
        / DNS(id=0xbeef, qr=1, rd=1, ra=1, qd=DNSQR(qname="www.example.com"), an=DNSRR(rrname="www.example.com", type="A", ttl=300, rdata=WEB)),
        # mDNS announcement
        eth(PHONE[1], "01:00:5e:00:00:fb") / IP(src=PHONE[0], dst="224.0.0.251") / UDP(sport=5353, dport=5353)
        / DNS(qr=1, aa=1, qd=[], an=DNSRR(rrname="test-phone.local", type="A", ttl=120, rdata=PHONE[0])),
        # TCP handshake + TLS + HTTP
        pc_out() / TCP(sport=50000, dport=443, flags="S", seq=100, options=[("MSS", 1460), ("WScale", 7), ("SAckOK", b"")]),
        web_in() / TCP(sport=443, dport=50000, flags="SA", seq=900, ack=101),
        pc_out() / TCP(sport=50000, dport=443, flags="A", seq=101, ack=901),
        pc_out() / TCP(sport=50000, dport=443, flags="PA", seq=101, ack=901) / hello,
        web_in() / TCP(sport=443, dport=50000, flags="PA", seq=901, ack=101 + len(hello)) / server_hello,
        pc_out() / TCP(sport=50000, dport=443, flags="FA", seq=101 + len(hello), ack=901 + len(server_hello)),
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / TCP(sport=50001, dport=80, flags="PA", seq=1, ack=1)
        / Raw(b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: fixture\r\nCookie: session=SECRET\r\n\r\n"),
        eth(GW[1], PC[1]) / IP(src=WEB, dst=PC[0]) / TCP(sport=80, dport=50001, flags="PA", seq=1, ack=90)
        / Raw(b"HTTP/1.1 404 Not Found\r\nServer: fixture\r\nContent-Length: 0\r\n\r\n"),
        # SSH banner, port-only protocol, rejected connection
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / TCP(sport=50002, dport=22, flags="PA") / Raw(b"SSH-2.0-OpenSSH_9.6\r\n"),
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / TCP(sport=50003, dport=3306, flags="PA") / Raw(b"\x00\x01\x02\x03"),
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / TCP(sport=50004, dport=23, flags="S"),
        eth(GW[1], PC[1]) / IP(src=WEB, dst=PC[0]) / TCP(sport=23, dport=50004, flags="RA"),
        # QUIC long-header Initial on UDP 443
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / UDP(sport=50005, dport=443) / Raw(quic_initial),
        # ICMP echo + port unreachable quoting a UDP packet
        eth(PC[1], GW[1]) / IP(src=PC[0], dst=WEB) / ICMP(type=8, id=7, seq=1) / Raw(b"ping"),
        eth(GW[1], PC[1]) / IP(src=WEB, dst=PC[0]) / ICMP(type=0, id=7, seq=1) / Raw(b"ping"),
        eth(GW[1], PC[1]) / IP(src=WEB, dst=PC[0]) / ICMP(type=3, code=3) / IP(src=PC[0], dst=WEB) / UDP(sport=50006, dport=9999),
        # IPv6: NDP, echo with a hop-by-hop header, TCP to a documentation address
        eth(PC[1], "33:33:ff:00:00:01") / IPv6(src=V6_PC, dst="ff02::1:ff00:1") / ICMPv6ND_NS(tgt=V6_GW) / ICMPv6NDOptSrcLLAddr(lladdr=PC[1]),
        eth(GW[1], PC[1]) / IPv6(src=V6_GW, dst=V6_PC) / ICMPv6ND_NA(tgt=V6_GW, R=1, S=1) / ICMPv6NDOptDstLLAddr(lladdr=GW[1]),
        eth(PC[1], GW[1]) / IPv6(src=V6_PC, dst=V6_GW) / IPv6ExtHdrHopByHop() / ICMPv6EchoRequest(id=1, seq=1),
        eth(PC[1], GW[1]) / IPv6(src="2001:db8:1::10", dst=V6_WEB) / TCP(sport=50007, dport=443, flags="S"),
        # VLAN-tagged DNS query
        eth(PC[1], GW[1]) / Dot1Q(vlan=42) / IP(src=PC[0], dst=DNS_SRV) / UDP(sport=53002, dport=53) / DNS(id=2, qd=DNSQR(qname="vlan.example.org", qtype="AAAA")),
        # IPv4 fragments (first + second)
        *[eth(PC[1], GW[1]) / f for f in __import__("scapy.layers.inet", fromlist=["fragment"]).fragment(
            IP(src=PC[0], dst=WEB, id=0x4242) / UDP(sport=50008, dport=5000) / Raw(bytes(range(256)) * 8), fragsize=1000)[:2]],
        # Things that must be reported, not guessed: LLDP (recognised), unknown EtherType, STP over LLC
        eth(GW[1], "01:80:c2:00:00:0e", 0x88cc) / Raw(bytes(20)),
        eth(GW[1], PC[1], 0x88b6) / Raw(b"mystery protocol"),
        Dot3(src=GW[1], dst="01:80:c2:00:00:00") / LLC() / STP(),
        # IGMP (recognised, not decoded)
        eth(PHONE[1], "01:00:5e:00:00:16") / IP(src=PHONE[0], dst="224.0.0.22", proto=2) / Raw(bytes(8)),
    ]
    for i, p in enumerate(pkts):
        p.time = T0 + i * 0.25
    return pkts


def expectation(p) -> dict:
    """What scapy sees in a packet: the independent reference."""
    e: dict = {"len": len(bytes(p)), "time": round(float(p.time), 6)}
    if p.haslayer(Ether):
        e["srcMac"], e["dstMac"] = p[Ether].src, p[Ether].dst
    ip = p[IP] if p.haslayer(IP) else p[IPv6] if p.haslayer(IPv6) else None
    if ip is not None:
        e["src"], e["dst"] = ip.src, ip.dst
    if p.haslayer(TCP) and not (p.haslayer(ICMP)):
        e["sport"], e["dport"], e["tcpFlags"] = p[TCP].sport, p[TCP].dport, int(p[TCP].flags)
    elif p.haslayer(UDP) and not p.haslayer(ICMP):
        e["sport"], e["dport"] = p[UDP].sport, p[UDP].dport
    if p.haslayer(ARP):
        e["arp"] = {"op": p[ARP].op, "spa": p[ARP].psrc, "tpa": p[ARP].pdst}
    if p.haslayer(DNS) and not p.haslayer(ICMP):
        d = p[DNS]
        e["dns"] = {"id": d.id, "qr": d.qr, "qname": d.qd[0].qname.decode().rstrip(".") if d.qd else None,
                    "answers": [rr.rdata for rr in (d.an or []) if rr.type in (1, 28)]}
    if p.haslayer(DHCP):
        opts = {o[0]: o[1] for o in p[DHCP].options if isinstance(o, tuple)}
        host = opts.get("hostname")
        e["dhcp"] = {"type": opts.get("message-type"), "hostname": host.decode() if host else None, "yiaddr": p[BOOTP].yiaddr}
    if p.haslayer(TCP) and p.haslayer(Raw) and bytes(p[Raw])[:1] == b"\x16" and bytes(p[Raw])[5:6] == b"\x01":
        e["sni"] = "www.example.com"   # hand-built above; scapy's TLS layer is not used as a reference
    if p.haslayer(ICMP) and p[ICMP].type in (0, 8, 3):
        e["icmp"] = {"type": p[ICMP].type, "code": p[ICMP].code}
    return e


def linktype_fixtures() -> None:
    """The same IPv4 DNS query on four link layers."""
    ip = bytes(IP(src=PC[0], dst=DNS_SRV) / UDP(sport=53003, dport=53) / DNS(id=3, qd=DNSQR(qname="link.example.net")))
    mac = bytes.fromhex(PC[1].replace(":", ""))
    sll = struct.pack("!HHH", 4, 1, 6) + mac + b"\0\0" + struct.pack("!H", 0x0800)
    sll2 = struct.pack("!HHIHBB", 0x0800, 0, 2, 1, 4, 6) + mac + b"\0\0"
    null = struct.pack("<I", 2)                       # AF_INET in little-endian host order
    d = OUT / "linktypes"
    d.mkdir(parents=True, exist_ok=True)
    for name, linktype, frame in [("raw", 101, ip), ("sll", 113, sll + ip), ("sll2", 276, sll2 + ip), ("null", 0, null + ip)]:
        header = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)
        record = struct.pack("<IIII", int(T0), 500000, len(frame), len(frame)) + frame
        (d / f"{name}.pcap").write_bytes(header + record)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    pkts = build()
    wrpcap(str(OUT / "protocols.pcap"), pkts)
    with PcapNgWriter(str(OUT / "protocols.pcapng")) as w:
        for p in pkts:
            w.write(p)
    (OUT / "expected.json").write_text(json.dumps([expectation(p) for p in pkts], indent=1, default=str) + "\n")
    linktype_fixtures()
    print(f"Wrote {len(pkts)} packets to {OUT}")


if __name__ == "__main__":
    main()
