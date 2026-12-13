# PacketLens

> Wireshark shows you the packets. PacketLens helps you understand the story behind them.

PacketLens is a privacy-first network forensics tool that runs entirely in your browser. Open a
PCAP or PCAPNG file and get an overview of the capture, a logical map of who talked to whom,
a fast packet table with details and hex, conversations and flows, and device profiles.
Everything links back to the packets it came from, and every conclusion says whether it was
**observed** in a packet or **inferred**.

**Your capture never leaves your computer.** The file is read and analysed in a Web Worker
inside the browser tab. There is no server-side processing, no upload, no analytics, and the
page's Content-Security-Policy blocks network requests to other sites.

It also still contains the original **live mode** (macOS, Python): a live Wi-Fi dashboard that
watches devices join and leave. See [Live mode](#live-mode-macos-python) below.

## Analyzer (browser)

### Run it locally

It's a static site with no build step and no dependencies. Any static file server works; it
needs to be served over http(s) (not opened as a file) because it uses a module Web Worker:

```bash
python3 -m http.server 8090 --bind 127.0.0.1 --directory app
```

Then open <http://127.0.0.1:8090/>, drop a capture on the page (or choose one), or click
*Open the synthetic sample*. Deployment to GitHub Pages / Cloudflare Pages:
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### What Phase 1 does

| View | What you get |
|---|---|
| Overview | packets, bytes, time span, devices, addresses, conversations, flows; traffic over time; protocol distribution; top talkers; internal vs external traffic and *how* "internal" was decided; capture file facts with the SHA-256; a capture-quality list (snapped, malformed, unsupported or undecoded packets, gaps, drops) |
| Network topology | a logical communication graph: devices, external hosts and grouped multicast/broadcast; line thickness = bytes; drag, pan, zoom; click a node or line for details and evidence |
| Packets | a virtualised table that stays fast at millions of packets, a filter language (`dns`, `ip==192.0.2.0/24`, `tcp and port 443 and not syn`, `name~example.com`, `flow==12`, ...), and packet details with a layer tree linked to the hex dump |
| Conversations | IP conversations and transport flows with client/server direction and TCP handshake state |
| Device profiles | each MAC with its IP addresses, names, roles and type hint, every item tagged observed/inferred with a link to its packet |

**Formats:** PCAP (µs and ns, both byte orders) and PCAPNG (multiple interfaces and link types,
`if_tsresol`/`if_tsoffset`, comments, statistics). **Link layers:** Ethernet (+802.1Q / QinQ),
Linux cooked SLL and SLL2, BSD loopback, raw IPv4/IPv6. **Protocols:** ARP, IPv4, IPv6 with
extension headers, TCP, UDP, ICMP, ICMPv6 with NDP, DNS, mDNS, LLMNR, DHCP, HTTP/1.x, TLS
handshake metadata (version, SNI, ALPN, cipher; nothing is decrypted), QUIC long-header
metadata, SSH banners. Anything else is shown as *not supported* or *recognised but not
decoded*, never guessed. Protocol names that come only from a port number are marked `*`.

**Measured performance** (Node 24, Apple M1, see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)):
1 million packets (432 MB) analysed in 6.7 s, with about 130 MB of index memory.

The other sections in the sidebar (Time Machine, Threat Detection, Investigation, Compare,
Protocol Journeys, Privacy, Capture Visibility, Reports, Labs) are **planned, not built**.
Their pages say so. The plan is in [ROADMAP.md](ROADMAP.md) and the design in
[ARCHITECTURE.md](ARCHITECTURE.md).

### Tests

```bash
node --test 'tests/js/*.test.mjs'
```

The decoders are checked packet by packet against two independent tools: scapy (the expected
values in `tests/fixtures/expected.json`, written by `tools/make_fixtures.py`) and tcpdump:

```bash
node tools/crosscheck_tcpdump.mjs tests/fixtures/protocols.pcap samples/demo.pcap
```

Benchmark: `node --expose-gc tools/bench.mjs`.

Captures in this repository are synthetic and use documentation addresses only
(RFC 5737 / RFC 3849 / RFC 7042).

---

## Live mode (macOS, Python)

The original tool: a live dashboard showing your Wi-Fi network, the devices already on it, a
topology map that adds a new device the moment the router gives it an IP address (and fades
it out when it leaves), a details panel for every device, and a Wireshark-style live packet
table.

### Quick start (macOS)

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# Try it without a real network (built-in example)
.venv/bin/python -m packetlens --demo

# Live on your Wi-Fi
.venv/bin/python -m packetlens
```

The dashboard opens at <http://127.0.0.1:8000/>. It only listens on your own machine, so nobody else on the Wi-Fi can open it.

Live capture needs access to `/dev/bpf*`. If you get a permission error, install Wireshark
(its *ChmodBPF* helper grants access) or run with `sudo`.

#### Options

| Option | What it does |
|---|---|
| `--demo` | Replay a built-in example network (no devices needed) |
| `--pcap FILE` | Replay a saved capture, e.g. from Wireshark |
| `-i en0` | Capture on a specific interface (default: the one with your default route) |
| `-f "not port 443"` | Capture filter (BPF, same syntax as Wireshark's *capture* filter); default: everything. ARP and DHCP are always added, because joins and presence need them |
| `--ssid NAME` | Wi-Fi name to display (macOS hides the real one, see below) |
| `--no-scan` | Don't ARP-scan the subnet at start |
| `--checkin 30` | Seconds between ARP check-ins on quiet devices (`0` = off, fully passive) |
| `--speed 5` | Replay 5x faster |
| `--port 8000` | Dashboard port |

### How it works

```
                                ┌─► device tracker ──┐
Wi-Fi (en0) ──► sniffer (scapy) ┤   (ARP + DHCP)     ├─► local web server ──► browser dashboard
                                └─► packet buffer ───┘   Server-Sent Events   devices, topology,
                                    (last 2,000)                              packets, details
```

#### Reading the dashboard

- **Top bar:** devices online / idle / offline / joined, the number of alerts, and packets per
  second. Click a number to filter the device list (or the activity log, for alerts).
- **Live topology** stays calm on purpose. On a small network every device is drawn; on a big
  one (more than 12 devices) only the router, this Mac and devices that **joined or left
  recently** are drawn, and everything else folds into one **"N quiet devices"** bubble.
  Click the bubble to expand it, click any dot for its name, MAC and details, *Collapse* to fold
  it back. **Drag** any node, the router included, to arrange the map your way; it stays
  there (even after a reload) until *Reset layout*. Only devices with a known name get a label; MAC addresses appear only on the selected
  device.
- **Devices** list: search by name, IP, MAC, vendor or type; filter by status; sort by IP,
  recent activity or name. Click a device for its details.
- **Activity** has tabs: *Joins* (the DHCP steps), *Leaves*, and *Alerts* (rogue DHCP, refused
  or unconfirmed requests). Click an entry to jump to that device.
- **Theme:** the *Auto / Light / Dark* button in the top bar.

**On a network you don't own** (a campus or office Wi-Fi), run passively:
`.venv/bin/python -m packetlens --no-scan --checkin 0`. Listening to broadcasts is harmless, but
the ARP scan and the check-ins send packets to everyone's devices. Subnets bigger than /22 are
never scanned anyway.

#### The live packet table

Every captured packet gets a row, like Wireshark's packet list:

| Column | Meaning |
|---|---|
| No. | Packet number since PacketLens started |
| Time | Seconds since the first packet |
| Source / Destination | IP addresses, or MAC addresses for non-IP packets like ARP |
| Protocol | The most specific protocol PacketLens recognises (ARP, DHCP, DNS, TCP, TLS, HTTP, QUIC…) |
| Length | Bytes on the wire |
| Info | A one-line summary: DNS question, TCP flags, HTTP request line, "Who has…?" |

- **Click a row** (or use ↑/↓) to decode it layer by layer, with a hex dump, and highlight both
  devices on the topology.
- **Filter** shows rows containing every word you type: `dns`, `tcp 192.168.1.5`, `syn`, a MAC…
  It matches the protocol layers too, so `udp` also shows DNS and DHCP.
- **Pause** stops adding rows (capture keeps running); **Clear** empties the table.

Protocol names for TCP/UDP come from well-known ports (443 → TLS, 5353 → mDNS), so a service on
an unusual port shows as plain TCP/UDP. Wireshark does deeper detection.

**Try the demo:** run `--demo`, click the `POST /login` HTTP packet, and read the password in
the payload. That's why router admin pages (and everything else) should use HTTPS.

#### Traffic on the topology

- **Links flash** the moment a device sends or receives a packet. Devices folded into the
  bubble flash the bubble's link, so you can see the crowd chattering without unfolding it.
- **Link thickness** follows how much a device has talked in the last 10 seconds: thin under
  200 B/s, thicker and brighter above 2 kB/s and 20 kB/s.
- **A thin curve between two devices** means they talked to each other directly in the last
  30 seconds (IP traffic, not ARP). Hover it for bytes and protocols; click it to open the
  other device.
- **Busiest: …** in the topology header names the device with the most traffic right now
  (this Mac and the router are left out: they'd always win). Click it to open the device.
- **Device details → Traffic:** the rate now, a 60-second sparkline, the protocol mix, and
  **Talks with**, the list of devices it had conversations with. Click one to jump to it.

What your Mac can and can't see on Wi-Fi, which explains the numbers:

| Traffic | Seen? |
|---|---|
| Anything to or from this Mac | Yes, completely |
| Broadcasts and multicasts from any device (ARP, DHCP, mDNS, SSDP, NetBIOS…) | Yes |
| Another device talking to the router or the internet | No |
| Two other devices talking to each other | No - unless it's a made-up or monitor-mode capture |

So in the demo, the iPad streaming to the TV draws a curve; on your real Wi-Fi you'd only see
that in monitor mode (Step 6). Rates and bytes for other devices are a floor, not the truth.

#### Finding devices that are already connected

1. **ARP cache:** devices your Mac has recently talked to (`arp -an`). Passive.
2. **ARP scan:** an ARP "who has 192.168.1.x?" for every address in the subnet. Every
   connected device must answer, because that's how Ethernet/Wi-Fi delivers packets to it.
3. **ARP traffic:** any device that sends an ARP while we're listening.

#### Detecting a new device joining (the DHCP "DORA" exchange)

After a device connects to Wi-Fi (the WPA2 password handshake), it asks the router for an IP:

| # | Packet | Sent to | Your Mac sees it? |
|---|---|---|---|
| 1 | **Discover**: "I need an IP" | everyone (broadcast) | yes |
| 2 | **Offer**: "you can have .23" | often only the device | sometimes |
| 3 | **Request**: "I'll take .23" | everyone (broadcast) | yes |
| 4 | **ACK**: ".23 is yours" | often only the device | sometimes |

Because the ACK is often unicast, PacketLens adds a device to the topology when it sees either:

- the **DHCP ACK**, or
- a **DHCP Request** followed by an **ARP probe/announcement** from that device for the same IP
  (devices do this right after getting an IP, to check nobody else is using it).

A Request with no confirmation within 60 seconds is dropped. If a DHCP Offer or ACK comes from
anything other than your router, PacketLens warns about a **possible rogue DHCP server** (once
every 5 minutes per server, not once per packet). On big networks this is often a second,
legitimate DHCP server - telling the two apart is a Step 7 job.

#### Detecting a device leaving

When a device disconnects, it usually **doesn't announce it**. Phones that walk out of range,
laptops that sleep, or devices that switch Wi-Fi off simply go quiet:

| Event | What's on the air | Visible to your Mac? |
|---|---|---|
| Wi-Fi switched off / network forgotten | 802.11 *Deauthentication* or *Disassociation* to the router | Only in monitor mode (a later step) |
| Walked out of range, battery died | Nothing - it just stops | Only by noticing the silence |
| Clean shutdown (some laptops) | DHCP *Release* | Yes |

So PacketLens tracks presence itself:

| Status | Meaning |
|---|---|
| **Online** | Sent something in the last 60 s |
| **Idle** | Quiet for 60 s+, but still answers our ARP check-ins (e.g. a phone with the screen off) |
| **Offline** | Didn't answer 3 check-ins in a row: about 1 minute after its last packet |
| **Left** | Sent a DHCP Release |

A **check-in** is an ARP "who has 192.168.1.x? tell *me*" sent to each device that's been
quiet for 30 s. If it doesn't answer within 5 s, it's asked again every 10 s, and the device
list says *Not answering · 1 of 3 check-ins missed* meanwhile. The timeline for a phone that
switches Wi-Fi off:

| Seconds after its last packet | What happens |
|---|---|
| 0–30 | Nothing: plenty of devices are quiet for half a minute |
| 30 | First check-in. No answer by 35 → *1 of 3 missed* |
| 40, 50 | Asked again. No answers → *2 of 3*, then *3 of 3* |
| ~55 | **Offline**: the node fades, "left the network" in the log, a *Device left* pop-up |

`--checkin 15` shortens the first wait (≈ 40 s in total); `--checkin 0` turns check-ins off,
and then only a DHCP Release can mark a device as gone. It is broadcast, because phones in power-save mode only wake for broadcasts on schedule; unicast frames to a sleeping phone wait at the router. Every connected device must answer ARP, so silence is a strong sign it is gone.
The tracker watches for our own questions in the capture and waits 5 s for any packet back. It
only counts *our* questions, because replies to the router's ARP requests go to the router and
never reach us. Any packet from an offline device brings it straight back online.

It's a strong guess, not a certainty: a phone in deep sleep can occasionally miss a check-in.
Only monitor mode sees the actual "goodbye" frame.

#### Try it

1. Run `.venv/bin/python -m packetlens`.
2. On your phone: Settings → Wi-Fi → *Forget this network*, then reconnect with the password.
3. Watch the Join activity log go Discover → Request → ACK/ARP, and the phone appear in green.
4. Turn the phone's Wi-Fi off. About a minute later it fades to *Offline* with
   "left the network". Turn Wi-Fi back on and it returns.

To see the same packets in Wireshark, use the display filter `dhcp || arp`. The demo capture is
in `samples/demo.pcap` (regenerate it with `.venv/bin/python -m packetlens.demo`).

#### Device details

Click a device in the list or on the topology to see what PacketLens knows about it:

| Field | Where it comes from |
|---|---|
| **Vendor** | The first 3 bytes of the MAC (the *OUI*) are assigned to manufacturers by the IEEE. PacketLens uses the table that ships with scapy (from Wireshark), so it works offline |
| **Announced name** | The *hostname* the device put in its DHCP request (option 12), or the name it announced over **mDNS** ("Living-Room-TV.local is at 192.168.1.20"). The DHCP name wins if both exist |
| **Looks like** | A guess from the DHCP *vendor class* (option 60: `android-dhcp-14` → Android 14, `MSFT 5.0` → Windows) or the name (`iPhone`, `DESKTOP-…`) |
| **MAC type** | *Private* if the "locally administered" bit is set: the MAC is random, so the vendor is hidden |
| **First / last seen** | When PacketLens first and last saw a packet from it |
| **IP address** | Current IP and any earlier ones. A device changing IP is logged |
| **Packets** | Packets and bytes it sent and received **that your Mac could see** |
| **History** | Its joins, departures, renames and IP changes from the activity log |

- **Show its packets** filters the packet table to that device's MAC address.
- **Name it** gives a device your own nickname. It is saved in your browser only, not sent anywhere.

Everything here is something the device **says about itself**, so any of it can be faked:
a laptop can call itself `iPhone`, and an attacker can copy another device's MAC address.
That's why later steps look at *behaviour* (Step 7).

Why are the packet counts so low? On Wi-Fi your Mac only receives broadcasts, multicasts and
traffic addressed to it. Other devices' private traffic, like their web browsing, is never
delivered to you (unlike an old Ethernet hub). Monitor mode (Step 6) captures more of the air.

#### Things you'll notice

- **"private MAC"**: phones use a random MAC per Wi-Fi network (the "locally administered" bit
  is set), so the same phone looks different on different networks.
- **The Wi-Fi name is hidden:** macOS only shows the SSID to apps with Location Services
  permission. Use `--ssid` or the Rename button.
- **Personal hotspot:** the phone becomes the router (172.20.10.x) and may not forward other
  clients' broadcasts to you, so joins can be harder to see than on a home router.

#### Spotting a network scan (nmap and friends)

Ordinary devices talk to a handful of hosts and ports. A scanner touches *many* of them in
a short time, and most of its attempts fail. PacketLens keeps a one-minute sliding window per
source and per behaviour, and raises an alert when one goes over its threshold:

| Alert | Behaviour | Fires at (per minute) | Typical cause |
|---|---|---|---|
| **ARP sweep** | ARP "who has?" for many different IPs | 20 addresses | `nmap -sn 192.168.1.0/24`, `arp-scan`, `netdiscover` |
| **Ping sweep** | ICMP echo requests to many LAN hosts | 10 hosts | `nmap -sn -PE`, `fping -g` |
| **Host sweep** | TCP/UDP attempts to many LAN hosts | 15 hosts | scanning one port across the network |
| **Port scan** | attempts on many ports of one host | 15 ports | `nmap -sS`, `-sT`, `-sU` |
| **Failed connections** | many refusals coming back (TCP RST, ICMP port unreachable) | 20 refusals | closed ports answering a scan |
| **Connection burst** | a flood of TCP SYNs to the LAN | 100 SYNs | aggressive scans, SYN floods |
| **Stealth scan** | TCP packets with NULL, FIN-only or Xmas flags | 5 packets | `nmap -sN`, `-sF`, `-sX` |

On top of that it recognises **nmap's fingerprint**: its SYN-scan probes use a TCP window of
1024–4096 with only an MSS option, which real operating systems don't send.

When a device is flagged, its node gets a pulsing red ring (it's never folded into the
quiet-devices bubble), its row says *Possible network scan · Port scan*, a pop-up appears, the
**Alerts** tab gets an entry, and the device details open with a *Possible network scan*
section listing what it did. The mark clears 5 minutes after the last alert.

Not counted, so they don't cause false alarms: this Mac's own ARP scan and check-ins, the
router asking "who has?" for its clients, ARP probes and announcements from devices joining,
and connections to servers on the internet (many connections to a *few* hosts is browsing,
not scanning). A scan spread over many minutes (`nmap -T0`/`-T1`) stays under the thresholds:
that's the trade-off for not shouting at every busy laptop.

**What can be seen on Wi-Fi:** ARP requests are broadcasts, so an ARP sweep by *any* device
on your network shows up. Port scans and pings are unicast: PacketLens sees them when they
target this Mac (or in a replayed capture or monitor mode). nmap's default discovery on a
local network is an ARP sweep, so a scanner is usually caught at that first step.

**Try it** on your own network: from another device of yours, run
`nmap -sn 192.168.1.0/24` (an ARP sweep), then `nmap <this Mac's IP>` (a port scan), and watch
the device turn red. The demo (`--demo`) shows the Lab-Laptop doing both.

### Project layout

```
app/            the browser analyzer, a static site: js/core = engine, js/ui = views
docs/           benchmarks, deployment
tools/          fixture generator, tcpdump cross-check, benchmark
packetlens/
  __main__.py   command line, starts everything
  netinfo.py    interface, IP/MAC, router, Wi-Fi details (macOS tools)
  scanner.py    ARP scan of the subnet, ARP check-ins
  tracker.py    the device list: "joined with an IP" rule, presence, names, IP history
  vendors.py    MAC vendor lookup (OUI) and "looks like" guesses
  traffic.py    per-device rates, protocol mix and conversations (who talks to whom)
  scans.py      scan detection: sweeps, port scans, failed connections, nmap fingerprints
  packets.py    packet table rows + Wireshark-style layer details and hex dump
  engine.py     live capture / replay, packet buffer, feeds the tracker
  server.py     local web server + live updates
  demo.py       made-up example network
  web/          dashboard (HTML, CSS, JS - no internet needed)
tests/          Python tests for live mode; tests/js and tests/fixtures for the analyzer
samples/        synthetic demo capture (also copied to app/samples/)
```

Run the live-mode tests:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

### Live-mode roadmap

Live mode is kept working as it is. Step 6 and the rest of Step 7 now continue as offline
detections in the analyzer (ROADMAP.md, Phase 3).

- [x] **Step 1:** Wi-Fi info, existing devices, live topology, new device on DHCP IP assignment
- [x] **Step 2:** live packet table beside the topology, packet details + hex dump, filter
- [x] **Step 3:** presence: online / idle / offline via ARP check-ins, devices fade when they leave
- [x] **Step 4:** device details on click: vendor, announced name (DHCP/mDNS), type guess,
  first/last seen, IP history, packet counts, nicknames; dashboard that scales to hundreds of
  devices (grouped topology, search/filter, stats, alerts tab, theme)
- [x] **Step 5:** traffic on the topology: links flash and thicken, curves between devices
  talking to each other, busiest device, per-device sparkline / protocol mix / conversations
- [ ] **Step 6:** monitor mode: the WPA2 4-way handshake ("device entered the right password")
  and deauthentication frames ("device disconnected" - or a deauth attack)
- [ ] **Step 7:** attack detection: ~~port scans~~ (done: ARP/ping/host sweeps, port scans,
  failed connections, SYN bursts, stealth scans, nmap fingerprint), ARP spoofing, rogue DHCP

Only capture and scan networks you own or have permission to test.
