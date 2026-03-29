// src/api/types.ts

// Generic paginated search response from OPNsense
export interface SearchResponse<T> {
  rows: T[];
  rowCount: number;
  total: number;
  current: number;
}

// Firewall rule as returned by /firewall/filter/searchRule
export interface FirewallRule {
  uuid: string;
  enabled: string;
  sequence: string;
  action: string;
  quick: string;
  interface: string;
  direction: string;
  ipprotocol: string;
  protocol: string;
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  gateway: string;
  log: string;
  description: string;
}

// Firewall rule detail from /firewall/filter/getRule/{uuid}
export interface FirewallRuleDetail {
  rule: {
    enabled: string;
    action: string;
    quick: string;
    interface: string;
    direction: string;
    ipprotocol: string;
    protocol: string;
    source_net: string;
    source_not: string;
    source_port: string;
    destination_net: string;
    destination_not: string;
    destination_port: string;
    gateway: string;
    log: string;
    description: string;
    [key: string]: unknown;
  };
}

// DHCP lease from /dhcpv4/leases/searchLease
export interface DhcpLease {
  address: string;
  hwaddr: string;
  hostname: string;
  descr: string;
  starts: string;
  ends: string;
  status: string;
  if: string;
  if_descr: string;
}

// DHCP static map from /dhcpv4/settings/searchStaticMap
export interface DhcpStaticMap {
  uuid: string;
  mac: string;
  ipaddr: string;
  hostname: string;
  descr: string;
  interface: string;
}

// DNS host override from /unbound/settings/searchHostOverride
export interface DnsHostOverride {
  uuid: string;
  enabled: string;
  hostname: string;
  domain: string;
  server: string;
  description: string;
}

// Interface from /interfaces/overview/list
export interface NetworkInterface {
  identifier: string;
  description: string;
  device: string;
  enabled: boolean;
  link: string;
  status: string;
  ipv4: { ipaddr: string; subnetbits: string }[];
  ipv6: { ipaddr: string; subnetbits: string }[];
  macaddr: string;
}

// ARP entry from /diagnostics/interface/getArp
export interface ArpEntry {
  mac: string;
  ip: string;
  intf: string;
  intf_description: string;
  hostname: string;
  manufacturer: string;
}

// Route from /routes/routes/searchroute
export interface Route {
  uuid: string;
  network: string;
  gateway: string;
  interface: string;
  type: string;
  flags: string;
}

// Firmware info from /core/firmware/info
export interface FirmwareInfo {
  product_name: string;
  product_version: string;
  product_arch: string;
  os_version: string;
  needs_reboot: string;
  upgrade_needs_reboot: string;
  last_check: string;
  new_packages: Record<string, unknown>[];
  [key: string]: unknown;
}

// Service status from /core/service/search
export interface ServiceStatus {
  uuid: string;
  id: string;
  name: string;
  description: string;
  running: boolean;
}

// Backup list item from /core/backup/list
export interface BackupItem {
  time: string;
  description: string;
  filesize: string;
}

// Unbound settings from /unbound/settings/get
export interface UnboundSettings {
  unbound: {
    general: {
      enabled: string;
      port: string;
      dnssec: string;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
}
