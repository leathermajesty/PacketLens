// Device-kind hints (ported from the legacy packetlens/vendors.py). A hint is an inference
// from what a device *says* about itself; any device can send any name.

const VENDOR_CLASS_HINTS = [
  [/^android-dhcp-(\d+)/i, (m) => `Android ${m[1]}`],
  [/^android-dhcp/i, () => "Android"],
  [/^MSFT/i, () => "Windows"],
  [/^dhcpcd-[\d.]+:Linux/i, () => "Linux (dhcpcd)"],
  [/^dhcpcd/i, () => "Linux or Android (dhcpcd)"],
  [/^udhcp/i, () => "Embedded Linux (router, camera, IoT)"],
];

const NAME_HINTS = [
  [/iphone/i, "iPhone"], [/ipad/i, "iPad"], [/macbook|imac|mac-?mini|mac-?studio/i, "Mac"],
  [/^desktop-|^laptop-/i, "Windows PC"], [/galaxy|^sm-[a-z]\d/i, "Samsung Galaxy"], [/pixel/i, "Google Pixel"],
  [/^android/i, "Android"], [/watch/i, "Smartwatch"],
  [/\btv\b|-tv|tv-|roku|chromecast|firetv|bravia/i, "TV / streaming"],
  [/printer|^hp[a-f0-9]{6}|epson|canon|brother/i, "Printer"], [/echo|alexa|google-?home|nest/i, "Smart speaker"],
];

/** -> {value, reason} or null */
export function guessKind(vendorClass, hostname) {
  if (vendorClass) {
    for (const [re, label] of VENDOR_CLASS_HINTS) {
      const m = re.exec(vendorClass);
      if (m) return { value: label(m), reason: `DHCP vendor class "${vendorClass}"` };
    }
  }
  if (hostname) {
    for (const [re, label] of NAME_HINTS) if (re.test(hostname)) return { value: label, reason: `name "${hostname}"` };
  }
  return null;
}
