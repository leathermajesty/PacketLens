"""Scan detection: spot a machine probing the network, e.g. with nmap.

Each source (a device, or a remote IP behind the router) gets a one-minute sliding window
per behaviour. When a window holds more distinct targets than a threshold, it's an alert:

    arp_sweep   ARP "who has?" for many different IPs        nmap -sn on the local subnet
    ping_sweep  ICMP echo to many different LAN hosts        nmap -sn -PE, ping sweeps
    host_sweep  TCP/UDP connection attempts to many LAN hosts  nmap scanning a range
    port_scan   connection attempts to many ports on one host  nmap -sS / -sT / -sU
    failed      many refused connections (RST, ICMP port unreachable) coming back
    syn_rate    a burst of connection requests (TCP SYN) to the LAN
    stealth     TCP packets with flags no real connection uses: NULL, FIN, Xmas (nmap -sN/-sF/-sX)

What this Mac can see on Wi-Fi decides what can be caught: ARP sweeps are broadcasts, so
any device sweeping the LAN is visible; port scans and pings are unicast, so they're only
visible when they target *this* Mac (or in a wired / monitor-mode / replayed capture).

Not counted, on purpose: this Mac's own ARP requests (PacketLens' own scan and check-ins)
and the router's ARP requests (a gateway asks "who has?" for every client it forwards to).
"""

from __future__ import annotations

import ipaddress
from collections import Counter, deque
from dataclasses import dataclass, field

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

WINDOW = 60.0            # seconds of history per behaviour
REALERT = 300.0          # the same alert for the same source at most every 5 minutes
ACTIVE_FOR = 300.0       # a source stays marked as "scanning" this long after its last alert
MAX_SOURCES = 500
MAX_EVENTS = 5000        # per window

# rule -> (threshold, title, what it means: "{n}" distinct targets, "{target}" for port scans)
RULES = {
    "arp_sweep": (20, "ARP sweep", "asked who has {n} different IP addresses"),
    "ping_sweep": (10, "Ping sweep", "pinged {n} different hosts"),
    "host_sweep": (15, "Host sweep", "tried to connect to {n} different hosts"),
    "port_scan": (15, "Port scan", "tried {n} different ports on {target}"),
    "failed": (20, "Failed connections", "had {n} connection attempts refused"),
    "syn_rate": (100, "Connection burst", "sent {n} connection requests"),
    "stealth": (5, "Stealth scan", "sent {n} TCP packets with NULL/FIN/Xmas flags (nmap -sN/-sF/-sX)"),
}
NMAP_SYN_WINDOWS = {1024, 2048, 3072, 4096}


@dataclass
class Track:
    """Events of one kind from one source within the window, with a distinct-target count."""
    events: deque = field(default_factory=lambda: deque(maxlen=MAX_EVENTS))
    targets: Counter = field(default_factory=Counter)

    def add(self, ts: float, target) -> None:
        if len(self.events) == self.events.maxlen:
            self._drop()
        self.events.append((ts, target))
        self.targets[target] += 1
        self.prune(ts)

    def prune(self, now: float) -> None:
        while self.events and now - self.events[0][0] > WINDOW:
            self._drop()

    def _drop(self) -> None:
        _ts, target = self.events.popleft()
        self.targets[target] -= 1
        if self.targets[target] <= 0:
            del self.targets[target]

    @property
    def distinct(self) -> int:
        return len(self.targets)


@dataclass
class Source:
    key: str                  # a MAC, or "ip:<addr>" for a remote host behind the router
    mac: str | None
    ip: str | None
    tracks: dict = field(default_factory=dict)      # "rule" or "port_scan|<dst ip>" -> Track
    alerted: dict = field(default_factory=dict)     # same keys -> last alert time
    findings: dict = field(default_factory=dict)    # same keys -> latest finding (for the UI)
    hints: set = field(default_factory=set)
    last: float = 0.0

    def track(self, name: str) -> Track:
        t = self.tracks.get(name)
        if t is None:
            t = self.tracks[name] = Track()
        return t


def _nmap_syn(tcp) -> bool:
    """nmap's SYN scan probe: window 1024/2048/3072/4096 and a lone MSS option."""
    opts = [o[0] for o in (tcp.options or [])]
    return tcp.window in NMAP_SYN_WINDOWS and opts == ["MSS"]


class ScanDetector:
    def __init__(self, subnet: str | None = None):
        self._net = ipaddress.ip_network(subnet, strict=False) if subnet else None
        self.sources: dict[str, Source] = {}

    # ------------------------------------------------------------ helpers

    def _lan(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self._net is not None:
            return addr in self._net
        return addr.is_private

    def _key(self, mac: str | None, ip: str | None, router_mac: str | None) -> tuple[str, str | None]:
        """Who is responsible? Traffic from the internet arrives with the router's MAC, so a
        remote scanner is told apart by its IP instead."""
        if mac and mac == router_mac and ip and not self._lan(ip):
            return f"ip:{ip}", None
        return mac or f"ip:{ip}", mac

    def _source(self, key: str, mac: str | None, ip: str | None) -> Source:
        src = self.sources.get(key)
        if src is None:
            if len(self.sources) >= MAX_SOURCES:
                oldest = min(self.sources, key=lambda k: self.sources[k].last)
                del self.sources[oldest]
            src = self.sources[key] = Source(key, mac, ip)
        if ip and (src.ip is None or self._lan(ip)):
            src.ip = ip
        return src

    # --------------------------------------------------------------- input

    def note(self, pkt, ts: float, self_mac: str | None, router_mac: str | None, names=None) -> list[dict]:
        """Look at one packet. Returns the alerts it triggered (usually none)."""
        if not pkt.haslayer(Ether):
            return []
        eth = pkt[Ether]
        src_mac, dst_mac = (eth.src or "").lower(), (eth.dst or "").lower()
        names = names or {}

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            asker = (arp.hwsrc or src_mac).lower()
            if (arp.op == 1 and asker not in (self_mac, router_mac)
                    and arp.psrc not in ("0.0.0.0", arp.pdst)):      # skip probes and announcements
                key, mac = self._key(asker, arp.psrc, router_mac)
                return self._add(self._source(key, mac, arp.psrc), "arp_sweep", ts, arp.pdst, names)
            return []

        if not pkt.haslayer(IP):
            return []
        ip = pkt[IP]
        alerts = []

        # Replies that tell us a connection attempt failed: count them for the *asker*.
        if pkt.haslayer(TCP) and pkt[TCP].flags & 0x04:                     # RST: "port closed"
            key, mac = self._key(dst_mac, ip.dst, router_mac)
            return self._add(self._source(key, mac, ip.dst), "failed", ts, (ip.src, pkt[TCP].sport), names)
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 3 and pkt[ICMP].code == 3:  # port unreachable
            # The ICMP error quotes the UDP packet it refused; count each refused port once.
            quoted = pkt[ICMP].payload
            port = getattr(getattr(quoted, "payload", None), "dport", None)
            key, mac = self._key(dst_mac, ip.dst, router_mac)
            return self._add(self._source(key, mac, ip.dst), "failed", ts,
                             (ip.src, f"udp/{port}" if port is not None else ts), names)

        key, mac = self._key(src_mac, ip.src, router_mac)
        lan_dst = self._lan(ip.dst) and not dst_mac.startswith(("ff:", "01:", "33:33"))

        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8:                      # echo request
            if lan_dst:
                alerts += self._add(self._source(key, mac, ip.src), "ping_sweep", ts, ip.dst, names)
            return alerts

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = int(tcp.flags)
            syn, ack = flags & 0x02, flags & 0x10
            stealth = not ack and (flags == 0 or flags == 0x01 or flags & 0x29 == 0x29)  # NULL, FIN, Xmas
            if not (syn and not ack) and not stealth:
                return alerts                     # ordinary established traffic
            src = self._source(key, mac, ip.src)
            if stealth:
                alerts += self._add(src, "stealth", ts, (ip.dst, tcp.dport), names)
                src.hints.add("TCP packets with no SYN/ACK flags at all (NULL, FIN or Xmas): only "
                              "scanners send these")
            elif _nmap_syn(tcp):
                src.hints.add(f"SYNs with window {tcp.window} and a lone MSS option: nmap's SYN scan (-sS)")
            alerts += self._add(src, f"port_scan|{ip.dst}", ts, tcp.dport, names, about=ip.dst)
            if lan_dst:
                alerts += self._add(src, "host_sweep", ts, ip.dst, names)
                if syn:
                    alerts += self._add(src, "syn_rate", ts, (ip.dst, tcp.dport, ts), names)
            return alerts

        if pkt.haslayer(UDP) and lan_dst:
            udp = pkt[UDP]
            src = self._source(key, mac, ip.src)
            alerts += self._add(src, f"port_scan|{ip.dst}", ts, f"udp/{udp.dport}", names, about=ip.dst)
            alerts += self._add(src, "host_sweep", ts, ip.dst, names)
        return alerts

    def _add(self, src: Source, name: str, ts: float, target, names, about: str | None = None) -> list[dict]:
        """Record one event; return an alert if this pushed the window over its threshold.
        `about` is the attacked host's IP, for port scans."""
        src.last = max(src.last, ts)
        track = src.track(name)
        track.add(ts, target)
        rule = name.split("|", 1)[0]
        threshold, title, what = RULES[rule]
        n = track.distinct if rule != "syn_rate" else len(track.events)
        if n < threshold:
            return []
        who = names.get(about, about) if about else None
        finding = {"rule": rule, "title": title, "count": n, "last": ts,
                   "text": what.format(n=n, target=who or "one host"), "target": about}
        src.findings[name] = finding
        if ts - src.alerted.get(name, float("-inf")) < REALERT:
            return []
        src.alerted[name] = ts
        return [{**finding, "key": src.key, "mac": src.mac, "ip": src.ip}]

    # ------------------------------------------------------------- output

    def active(self, now: float) -> dict[str, dict]:
        """key -> summary of every source that raised an alert in the last ACTIVE_FOR seconds."""
        out = {}
        for key, src in self.sources.items():
            recent = [f for f in src.findings.values() if now - f["last"] <= ACTIVE_FOR]
            if not recent:
                continue
            recent.sort(key=lambda f: -f["count"])
            out[key] = {"key": key, "mac": src.mac, "ip": src.ip, "findings": recent,
                        "hints": sorted(src.hints), "last": max(f["last"] for f in recent)}
        return out
