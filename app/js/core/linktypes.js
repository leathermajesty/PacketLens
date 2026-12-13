// Link-layer header types (tcpdump.org/linktypes.html). `decoder` names the link-layer
// decoder in decode.js; types without one are reported as unsupported, never guessed at.

export const LINKTYPES = {
  0: { name: "BSD loopback (NULL)", decoder: "null" },
  1: { name: "Ethernet", decoder: "ether" },
  9: { name: "PPP", decoder: null },
  12: { name: "Raw IP (OpenBSD)", decoder: "raw" },
  14: { name: "Raw IP (BSD/OS)", decoder: "raw" },
  101: { name: "Raw IP", decoder: "raw" },
  104: { name: "Cisco HDLC", decoder: null },
  105: { name: "IEEE 802.11 (Wi-Fi)", decoder: null, note: "Wi-Fi monitor-mode frames: planned" },
  108: { name: "OpenBSD loopback", decoder: "loop" },
  113: { name: "Linux cooked capture (SLL)", decoder: "sll" },
  119: { name: "IEEE 802.11 + Prism header", decoder: null, note: "Wi-Fi monitor-mode frames: planned" },
  127: { name: "IEEE 802.11 + Radiotap", decoder: null, note: "Wi-Fi monitor-mode frames: planned" },
  143: { name: "DOCSIS", decoder: null },
  147: { name: "User-defined (147)", decoder: null },
  163: { name: "IEEE 802.11 + AVS header", decoder: null },
  192: { name: "IEEE 802.11 + PPI header", decoder: null },
  195: { name: "IEEE 802.15.4", decoder: null },
  201: { name: "Bluetooth HCI H4 with direction", decoder: null },
  220: { name: "USB (Linux mmapped)", decoder: null },
  228: { name: "Raw IPv4", decoder: "raw4" },
  229: { name: "Raw IPv6", decoder: "raw6" },
  249: { name: "USB (USBPcap)", decoder: null },
  276: { name: "Linux cooked capture v2 (SLL2)", decoder: "sll2" },
};

export function linkTypeName(t) {
  return LINKTYPES[t]?.name || `Link type ${t}`;
}

export function linkDecoder(t) {
  return LINKTYPES[t]?.decoder || null;
}
