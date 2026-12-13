// Address formatting and classification. Every function here takes untrusted bytes or
// strings and never throws on odd input.

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function macAt(b, o) {
  return `${HEX[b[o]]}:${HEX[b[o + 1]]}:${HEX[b[o + 2]]}:${HEX[b[o + 3]]}:${HEX[b[o + 4]]}:${HEX[b[o + 5]]}`;
}

export function ipv4At(b, o) {
  return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
}

/** RFC 5952 text form: lowercase, longest run of zero groups (≥2) compressed to "::". */
export function ipv6At(b, o) {
  const g = new Array(8);
  for (let i = 0; i < 8; i++) g[i] = (b[o + 2 * i] << 8) | b[o + 2 * i + 1];
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  // IPv4-mapped (::ffff:a.b.c.d)
  if (bestStart === 0 && bestLen === 5 && g[5] === 0xffff) return `::ffff:${ipv4At(b, o + 12)}`;
  const hex = (x) => x.toString(16);
  if (bestStart < 0) return g.map(hex).join(":");
  return `${g.slice(0, bestStart).map(hex).join(":")}::${g.slice(bestStart + bestLen).map(hex).join(":")}`;
}

export function isGroupMac(mac) {
  return (parseInt(mac.slice(0, 2), 16) & 1) === 1;      // broadcast or multicast
}

/** Locally administered: phones' private / randomised MACs set this bit. */
export function isLocalMac(mac) {
  return (parseInt(mac.slice(0, 2), 16) & 2) === 2;
}

export function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

/** Parse IPv6 text to 8 groups (array of numbers), or null. */
export function parseIPv6(s) {
  if (typeof s !== "string" || !s.includes(":")) return null;
  let tail4 = null;
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    const v4 = parseIPv4(s.slice(lastColon + 1));
    if (v4 === null) return null;
    tail4 = [v4 >>> 16, v4 & 0xffff];
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (h) => (h === "" ? [] : h.split(":").map((x) => (/^[0-9a-fA-F]{1,4}$/.test(x) ? parseInt(x, 16) : NaN)));
  const head = parse(halves[0]);
  const rest = halves.length === 2 ? parse(halves[1]) : [];
  if ([...head, ...rest].some(Number.isNaN)) return null;
  let groups;
  if (halves.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return null;
    groups = [...head, ...new Array(fill).fill(0), ...rest];
  } else groups = head;
  if (groups.length !== 8) return null;
  if (tail4) { groups[6] = tail4[0]; groups[7] = tail4[1]; }
  return groups;
}

/** CIDR string -> matcher function(ipString) -> bool, or null if invalid. */
export function cidrMatcher(cidr) {
  const [addr, lenStr] = String(cidr).trim().split("/");
  const v4 = parseIPv4(addr);
  if (v4 !== null) {
    const len = lenStr === undefined ? 32 : Number(lenStr);
    if (!Number.isInteger(len) || len < 0 || len > 32) return null;
    const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
    const net = (v4 & mask) >>> 0;
    return (ip) => { const x = parseIPv4(ip); return x !== null && ((x & mask) >>> 0) === net; };
  }
  const v6 = parseIPv6(addr);
  if (v6) {
    const len = lenStr === undefined ? 128 : Number(lenStr);
    if (!Number.isInteger(len) || len < 0 || len > 128) return null;
    return (ip) => {
      const x = parseIPv6(ip);
      if (!x) return false;
      for (let bit = 0; bit < len; bit += 16) {
        const take = Math.min(16, len - bit);
        const m = take === 16 ? 0xffff : (0xffff << (16 - take)) & 0xffff;
        if ((x[bit / 16] & m) !== (v6[bit / 16] & m)) return false;
      }
      return true;
    };
  }
  return null;
}

const V4_CLASSES = [
  ["0.0.0.0/8", "unspecified"], ["127.0.0.0/8", "loopback"], ["169.254.0.0/16", "link-local"],
  ["10.0.0.0/8", "private"], ["172.16.0.0/12", "private"], ["192.168.0.0/16", "private"],
  ["100.64.0.0/10", "cgnat"],
  ["192.0.2.0/24", "documentation"], ["198.51.100.0/24", "documentation"], ["203.0.113.0/24", "documentation"],
  ["198.18.0.0/15", "benchmarking"], ["224.0.0.0/4", "multicast"], ["255.255.255.255/32", "broadcast"],
  ["240.0.0.0/4", "reserved"],
].map(([c, k]) => [cidrMatcher(c), k]);

const V6_CLASSES = [
  ["::/128", "unspecified"], ["::1/128", "loopback"], ["fe80::/10", "link-local"], ["fc00::/7", "private"],
  ["ff00::/8", "multicast"], ["2001:db8::/32", "documentation"], ["::ffff:0:0/96", "ipv4-mapped"],
].map(([c, k]) => [cidrMatcher(c), k]);

/** "private", "public", "multicast", ... (IANA special-purpose registries, simplified) */
export function addressClass(ip) {
  const table = ip.includes(":") ? V6_CLASSES : V4_CLASSES;
  for (const [match, kind] of table) if (match(ip)) return kind;
  return "public";
}

/** Address classes that are never "a host on the internet". */
export const LOCAL_CLASSES = new Set(["private", "loopback", "link-local", "unspecified", "multicast", "broadcast", "cgnat", "ipv4-mapped"]);
