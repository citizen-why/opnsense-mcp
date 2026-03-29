import type { OPNsenseClient } from "../api/client.js";
import type { FirewallRule, DhcpStaticMap, DnsHostOverride, NetworkInterface, UnboundSettings } from "../api/types.js";

export function makeExportState(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const [firewallRules, dhcpStaticMaps, dnsOverrides, interfaces, dnsSettings] = await Promise.all([
      client.fetchAll<FirewallRule>("/firewall/filter/searchRule"),
      client.fetchAll<DhcpStaticMap>("/dhcpv4/settings/searchStaticMap"),
      client.fetchAll<DnsHostOverride>("/unbound/settings/searchHostOverride"),
      client.get<Record<string, NetworkInterface>>("/interfaces/overview/list"),
      client.get<UnboundSettings>("/unbound/settings/get"),
    ]);
    return {
      exported_at: new Date().toISOString(),
      schema_version: 1,
      firewall_rules: firewallRules,
      dhcp_static_maps: dhcpStaticMaps,
      dns_overrides: dnsOverrides,
      interfaces: Object.values(interfaces),
      dns_settings: dnsSettings,
    };
  };
}
