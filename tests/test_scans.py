"""Scan detection: each behaviour fires, and ordinary traffic doesn't."""

import unittest

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from packetlens import demo
from packetlens.engine import Engine
from packetlens.netinfo import NetworkInfo
from packetlens.scans import ScanDetector

ME = (demo.SELF_IP, demo.SELF_MAC)
ROUTER = (demo.ROUTER_IP, demo.ROUTER_MAC)
EVIL = ("192.168.50.66", "02:00:5e:00:53:66")     # the scanner (doc MAC, locally administered)
OTHER = ("192.168.50.77", "02:00:5e:00:53:77")


def ip(src, dst):
    return Ether(src=src[1], dst=dst[1]) / IP(src=src[0], dst=dst[0])


def host(n):
    return (f"192.168.50.{n}", f"02:00:5e:00:54:{n:02x}")


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.d = ScanDetector(demo.SUBNET)
        self.alerts = []

    def feed(self, pkts, start=100.0, step=0.05):
        for i, p in enumerate(pkts):
            self.alerts += self.d.note(p, start + i * step, demo.SELF_MAC, demo.ROUTER_MAC)

    def rules(self):
        return [a["rule"] for a in self.alerts]


class TestBehaviours(ScanTest):
    def test_arp_sweep(self):          # "repeated ARP requests to different devices"
        self.feed([Ether(src=EVIL[1], dst="ff:ff:ff:ff:ff:ff")
                   / ARP(op=1, hwsrc=EVIL[1], psrc=EVIL[0], pdst=f"192.168.50.{n}") for n in range(1, 30)])
        self.assertEqual(self.rules(), ["arp_sweep"])
        self.assertEqual(self.alerts[0]["mac"], EVIL[1])

    def test_ping_sweep(self):         # "ping requests to different devices"
        self.feed([ip(EVIL, host(n)) / ICMP(type=8) for n in range(1, 15)])
        self.assertEqual(self.rules(), ["ping_sweep"])

    def test_port_scan_with_refusals_and_nmap_fingerprint(self):   # "many ports on one device"
        pkts = []
        for port in range(1, 31):
            pkts.append(ip(EVIL, ME) / TCP(sport=40000, dport=port, flags="S", window=1024,
                                           options=[("MSS", 1460)]))
            pkts.append(ip(ME, EVIL) / TCP(sport=port, dport=40000, flags="RA"))
        self.feed(pkts)
        self.assertEqual(sorted(self.rules()), ["failed", "port_scan"])   # + "failed or incomplete"
        port_scan = next(a for a in self.alerts if a["rule"] == "port_scan")
        self.assertEqual(port_scan["target"], ME[0])
        hints = self.d.active(200)[EVIL[1]]["hints"]
        self.assertTrue(any("nmap" in h for h in hints))

    def test_host_sweep(self):         # "packets to many different IP addresses"
        self.feed([ip(EVIL, host(n)) / TCP(dport=22, flags="S") for n in range(1, 20)])
        self.assertIn("host_sweep", self.rules())

    def test_udp_port_scan(self):
        pkts = []
        for port in range(1000, 1025):
            pkts.append(ip(EVIL, ME) / UDP(dport=port))
            pkts.append(ip(ME, EVIL) / ICMP(type=3, code=3) / IP(src=EVIL[0], dst=ME[0]) / UDP(dport=port))
        self.feed(pkts)
        self.assertEqual(sorted(self.rules()), ["failed", "port_scan"])

    def test_connection_burst(self):   # "unusually high number of connection requests"
        self.feed([ip(EVIL, ME) / TCP(sport=40000 + i, dport=443, flags="S") for i in range(120)], step=0.01)
        self.assertEqual(self.rules(), ["syn_rate"])

    def test_stealth_scan(self):       # nmap -sN / -sF / -sX
        self.feed([ip(EVIL, ME) / TCP(dport=p, flags=f) for p, f in zip(range(1, 7), ["", "F", "FPU"] * 2)])
        self.assertEqual(self.rules(), ["stealth"])

    def test_alert_not_repeated_every_packet(self):
        sweep = [Ether(src=EVIL[1]) / ARP(op=1, hwsrc=EVIL[1], psrc=EVIL[0], pdst=f"192.168.50.{n}")
                 for n in range(1, 200)]
        self.feed(sweep)
        self.assertEqual(self.rules(), ["arp_sweep"])

    def test_slow_scan_spread_over_minutes_is_not_flagged(self):
        self.feed([ip(EVIL, ME) / TCP(dport=p, flags="S") for p in range(1, 30)], step=10.0)
        self.assertEqual(self.rules(), [])

    def test_marked_active_then_forgotten(self):
        self.feed([ip(EVIL, host(n)) / ICMP(type=8) for n in range(1, 15)])
        self.assertIn(EVIL[1], self.d.active(110))
        self.assertNotIn(EVIL[1], self.d.active(1000))


class TestNoFalseAlarms(ScanTest):
    def test_our_own_arp_scan_and_checkins(self):
        self.feed([Ether(src=ME[1]) / ARP(op=1, hwsrc=ME[1], psrc=ME[0], pdst=f"192.168.50.{n}")
                   for n in range(1, 255)])
        self.assertEqual(self.rules(), [])

    def test_router_asking_for_its_clients(self):
        self.feed([Ether(src=ROUTER[1]) / ARP(op=1, hwsrc=ROUTER[1], psrc=ROUTER[0], pdst=f"192.168.50.{n}")
                   for n in range(1, 60)])
        self.assertEqual(self.rules(), [])

    def test_arp_probes_and_announcements(self):
        self.feed([Ether(src=OTHER[1]) / ARP(op=1, hwsrc=OTHER[1], psrc="0.0.0.0", pdst=f"192.168.50.{n}")
                   for n in range(1, 40)])
        self.assertEqual(self.rules(), [])

    def test_busy_browsing_is_not_a_scan(self):
        """Lots of connections, but to a few servers on the internet, all answered."""
        servers = [(f"142.250.0.{n}", ROUTER[1]) for n in range(1, 6)]
        pkts = []
        for i in range(60):
            srv = servers[i % 5]
            pkts.append(Ether(src=OTHER[1], dst=ROUTER[1]) / IP(src=OTHER[0], dst=srv[0])
                        / TCP(sport=50000 + i, dport=443, flags="S"))
            pkts.append(Ether(src=ROUTER[1], dst=OTHER[1]) / IP(src=srv[0], dst=OTHER[0])
                        / TCP(sport=443, dport=50000 + i, flags="SA"))
            pkts.append(Ether(src=OTHER[1], dst=ROUTER[1]) / IP(src=OTHER[0], dst=srv[0])
                        / TCP(sport=50000 + i, dport=443, flags="A"))
        self.feed(pkts)
        self.assertEqual(self.rules(), [])

    def test_whole_demo_only_flags_the_lab_laptop(self):
        for p in demo.build_demo_packets():
            self.alerts += self.d.note(p, float(p.time), demo.SELF_MAC, demo.ROUTER_MAC)
        self.assertEqual({a["mac"] for a in self.alerts}, {demo.NEW_LAPTOP[1]})
        self.assertEqual(set(self.rules()), {"arp_sweep", "port_scan", "failed"})


class TestRemoteScanner(ScanTest):
    def test_internet_scanner_is_named_by_ip_not_router_mac(self):
        attacker = "203.0.113.9"          # TEST-NET-3, documentation range
        self.feed([Ether(src=ROUTER[1], dst=ME[1]) / IP(src=attacker, dst=ME[0]) / TCP(dport=p, flags="S")
                   for p in range(1, 25)])
        self.assertEqual(self.alerts[0]["key"], f"ip:{attacker}")
        self.assertIsNone(self.alerts[0]["mac"])


class TestEngineScans(unittest.TestCase):
    def test_demo_scan_reaches_log_and_snapshot(self):
        net = NetworkInfo(iface=None, ip=demo.SELF_IP, mac=demo.SELF_MAC, cidr=demo.SUBNET,
                          gateway_ip=demo.ROUTER_IP, gateway_mac=demo.ROUTER_MAC)
        engine = Engine(net, source="demo")
        for pkt in demo.build_demo_packets():
            engine._feed(pkt)
        s = engine.snapshot()
        laptop = next(d for d in s["devices"] if d["mac"] == demo.NEW_LAPTOP[1])
        self.assertIsNotNone(laptop["scan"])
        self.assertEqual([sc["mac"] for sc in s["scanners"]], [demo.NEW_LAPTOP[1]])
        warns = [e["text"] for e in s["log"] if e["level"] == "warn"]
        self.assertTrue(any("Lab-Laptop" in w and "Port scan" in w and "this Mac" in w for w in warns), warns)
        others = [d for d in s["devices"] if d["mac"] != demo.NEW_LAPTOP[1]]
        self.assertTrue(all(d["scan"] is None for d in others))


if __name__ == "__main__":
    unittest.main()
