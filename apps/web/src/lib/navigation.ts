export interface NavItem {
  label: string;
  href: string;
}

/** Dashboard sections, in sidebar order. */
export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", href: "/" },
  { label: "Capture", href: "/capture" },
  { label: "Live Traffic", href: "/traffic" },
  { label: "Packet Explorer", href: "/packets" },
  { label: "Protocol Analytics", href: "/protocols" },
  { label: "Devices", href: "/devices" },
  { label: "Endpoints", href: "/endpoints" },
  { label: "Alerts", href: "/alerts" },
  { label: "Historical Reports", href: "/reports" },
  { label: "Settings", href: "/settings" },
];
