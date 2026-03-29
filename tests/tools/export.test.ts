import { describe, it, expect, vi } from "vitest";
import { makeExportState } from "../../src/tools/export.js";
import type { OPNsenseClient } from "../../src/api/client.js";

const mockFirewallRules = [
  { uuid: "r1", enabled: "1", sequence: "10", action: "pass", interface: "LAN", direction: "in", protocol: "TCP", source_net: "any", destination_net: "any", destination_port: "443", description: "Allow HTTPS" },
];

const mockDhcpStaticMaps = [
  { uuid: "d1", mac: "aa:bb:cc:dd:ee:ff", ipaddr: "192.168.1.100", hostname: "server", descr: "App server", interface: "lan" },
];

const mockDnsOverrides = [
  { uuid: "dns1", enabled: "1", hostname: "server", domain: "example.com", server: "192.168.1.100", description: "App server" },
];

const mockInterfaceData = {
  lan: {
    identifier: "lan",
    description: "LAN",
    device: "em0",
    enabled: true,
    link: "up",
    status: "up",
    ipv4: [{ ipaddr: "192.168.1.1", subnetbits: "24" }],
    ipv6: [],
    macaddr: "aa:bb:cc:dd:ee:ff",
  },
};

const mockDnsSettings = {
  unbound: {
    general: {
      enabled: "1",
      port: "53",
      dnssec: "1",
    },
  },
};

function makeMockClient() {
  return {
    fetchAll: vi.fn().mockImplementation((path: string) => {
      if (path === "/firewall/filter/searchRule") return Promise.resolve(mockFirewallRules);
      if (path === "/dhcpv4/settings/searchStaticMap") return Promise.resolve(mockDhcpStaticMaps);
      if (path === "/unbound/settings/searchHostOverride") return Promise.resolve(mockDnsOverrides);
      return Promise.resolve([]);
    }),
    get: vi.fn().mockImplementation((path: string) => {
      if (path === "/interfaces/overview/list") return Promise.resolve(mockInterfaceData);
      if (path === "/unbound/settings/get") return Promise.resolve(mockDnsSettings);
      return Promise.resolve({});
    }),
  } as unknown as OPNsenseClient;
}

describe("makeExportState", () => {
  it("fetches all five data sources in parallel", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    await handler({});

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/firewall/filter/searchRule");
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/dhcpv4/settings/searchStaticMap");
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/unbound/settings/searchHostOverride");
    expect(mockClient.get).toHaveBeenCalledWith("/interfaces/overview/list");
    expect(mockClient.get).toHaveBeenCalledWith("/unbound/settings/get");
  });

  it("returns all expected top-level fields", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as Record<string, unknown>;

    expect(result).toHaveProperty("exported_at");
    expect(result).toHaveProperty("schema_version", 1);
    expect(result).toHaveProperty("firewall_rules");
    expect(result).toHaveProperty("dhcp_static_maps");
    expect(result).toHaveProperty("dns_overrides");
    expect(result).toHaveProperty("interfaces");
    expect(result).toHaveProperty("dns_settings");
  });

  it("exported_at is a valid ISO timestamp", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { exported_at: string };

    const parsed = new Date(result.exported_at);
    expect(parsed.toString()).not.toBe("Invalid Date");
    expect(result.exported_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("normalizes interfaces from object to array", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { interfaces: { identifier: string }[] };

    expect(Array.isArray(result.interfaces)).toBe(true);
    expect(result.interfaces).toHaveLength(1);
    expect(result.interfaces[0].identifier).toBe("lan");
  });

  it("passes through firewall rules unchanged", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { firewall_rules: typeof mockFirewallRules };

    expect(result.firewall_rules).toEqual(mockFirewallRules);
  });

  it("passes through DHCP static maps unchanged", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { dhcp_static_maps: typeof mockDhcpStaticMaps };

    expect(result.dhcp_static_maps).toEqual(mockDhcpStaticMaps);
  });

  it("passes through DNS overrides unchanged", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { dns_overrides: typeof mockDnsOverrides };

    expect(result.dns_overrides).toEqual(mockDnsOverrides);
  });

  it("passes through dns_settings unchanged", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { dns_settings: typeof mockDnsSettings };

    expect(result.dns_settings).toEqual(mockDnsSettings);
  });

  it("schema_version is always 1", async () => {
    const mockClient = makeMockClient();
    const handler = makeExportState(mockClient);
    const result = (await handler({})) as { schema_version: number };

    expect(result.schema_version).toBe(1);
  });
});
