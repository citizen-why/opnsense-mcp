import { describe, it, expect, vi } from "vitest";
import { makeFirewallMatchTraffic, makeFirewallAudit } from "../../src/tools/firewall.js";
import { makeInterfacesSubnetInfo } from "../../src/tools/interfaces.js";
import type { OPNsenseClient } from "../../src/api/client.js";

const baseRules = [
  { uuid: "r1", enabled: "1", sequence: "10", action: "pass", interface: "LAN", direction: "in", protocol: "TCP", source_net: "10.0.0.0/24", destination_net: "any", destination_port: "443", description: "Allow HTTPS from LAN" },
  { uuid: "r2", enabled: "1", sequence: "20", action: "block", interface: "WAN", direction: "in", protocol: "any", source_net: "any", destination_net: "192.168.1.0/24", destination_port: "22", description: "Block SSH from WAN" },
  { uuid: "r3", enabled: "0", sequence: "30", action: "pass", interface: "LAN", direction: "in", protocol: "UDP", source_net: "any", destination_net: "any", destination_port: "53", description: "Disabled DNS rule" },
  { uuid: "r4", enabled: "1", sequence: "5", action: "pass", interface: "LAN", direction: "in", protocol: "any", source_net: "any", destination_net: "any", destination_port: "", description: "Pass all LAN" },
];

describe("makeFirewallMatchTraffic", () => {
  it("returns matching rules sorted by evaluation order", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallMatchTraffic(mockClient);
    const result = (await handler({ source: "10.0.0.5", destination: "any", port: "443", protocol: "tcp" })) as {
      matching_rules: { uuid: string }[];
      total: number;
    };

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/firewall/filter/searchRule");
    // r1 (LAN/10) and r4 (LAN/5) should match; r2 doesn't match source; r3 is disabled but still returned (audit != filter)
    const uuids = result.matching_rules.map((r) => r.uuid);
    expect(uuids).toContain("r1");
    expect(uuids).toContain("r4");
    // r4 has sequence 5, r1 has sequence 10 — both on LAN, so r4 should come first
    expect(uuids.indexOf("r4")).toBeLessThan(uuids.indexOf("r1"));
    expect(result.total).toBe(result.matching_rules.length);
  });

  it("returns all rules when source and destination are 'any'", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallMatchTraffic(mockClient);
    const result = (await handler({ source: "any", destination: "any" })) as { matching_rules: unknown[]; total: number };
    expect(result.total).toBe(baseRules.length);
  });

  it("returns empty matching_rules when nothing matches", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallMatchTraffic(mockClient);
    // udp protocol won't match r1 (TCP) or r2 (any destination doesn't match 172.x) or r4 (any matches)
    // r4 is pass-any so it still matches; let's test a very specific non-matching case
    const strictRules = [
      { uuid: "x1", enabled: "1", sequence: "1", action: "block", interface: "LAN", direction: "in", protocol: "TCP", source_net: "192.168.99.0/24", destination_net: "10.1.1.0/24", destination_port: "8080", description: "" },
    ];
    const mockClient2 = { fetchAll: vi.fn().mockResolvedValue(strictRules) } as unknown as OPNsenseClient;
    const handler2 = makeFirewallMatchTraffic(mockClient2);
    const result = (await handler2({ source: "172.16.0.1", destination: "10.1.1.5", port: "443", protocol: "tcp" })) as { matching_rules: unknown[]; total: number };
    expect(result.total).toBe(0);
    expect(result.matching_rules).toHaveLength(0);
  });
});

describe("makeFirewallAudit", () => {
  it("finds disabled rules", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({})) as { findings: { type: string; uuid: string }[]; total_rules_analyzed: number };

    const disabled = result.findings.filter((f) => f.type === "disabled");
    expect(disabled).toHaveLength(1);
    expect(disabled[0].uuid).toBe("r3");
  });

  it("finds overly broad pass-any-any rules", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({})) as { findings: { type: string; uuid: string }[]; total_rules_analyzed: number };

    const broad = result.findings.filter((f) => f.type === "overly_broad");
    expect(broad).toHaveLength(1);
    expect(broad[0].uuid).toBe("r4");
  });

  it("reports total_rules_analyzed", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({})) as { findings: unknown[]; total_rules_analyzed: number };
    expect(result.total_rules_analyzed).toBe(baseRules.length);
  });

  it("filters by interface when provided", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue(baseRules),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({ interface: "WAN" })) as { findings: unknown[]; total_rules_analyzed: number };
    // Only WAN rules (r2) — no disabled, no overly broad
    expect(result.total_rules_analyzed).toBe(1);
    expect(result.findings).toHaveLength(0);
  });

  it("returns empty findings when all rules are clean", async () => {
    const cleanRules = [
      { uuid: "c1", enabled: "1", sequence: "1", action: "pass", interface: "LAN", direction: "in", protocol: "TCP", source_net: "10.0.0.0/24", destination_net: "192.168.1.0/24", destination_port: "443", description: "Clean rule" },
    ];
    const mockClient = { fetchAll: vi.fn().mockResolvedValue(cleanRules) } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({})) as { findings: unknown[]; total_rules_analyzed: number };
    expect(result.findings).toHaveLength(0);
    expect(result.total_rules_analyzed).toBe(1);
  });
});

describe("makeInterfacesSubnetInfo", () => {
  const interfaceData = {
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
    wan: {
      identifier: "wan",
      description: "WAN",
      device: "em1",
      enabled: true,
      link: "up",
      status: "up",
      ipv4: [{ ipaddr: "203.0.113.1", subnetbits: "30" }],
      ipv6: [],
      macaddr: "aa:bb:cc:dd:ee:01",
    },
    vlan10: {
      identifier: "vlan10",
      description: "IoT VLAN",
      device: "em0.10",
      enabled: true,
      link: "up",
      status: "up",
      ipv4: [{ ipaddr: "10.10.10.1", subnetbits: "24" }],
      ipv6: [],
      macaddr: "aa:bb:cc:dd:ee:02",
    },
  };

  it("returns interfaces whose subnet overlaps with the query subnet", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(interfaceData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesSubnetInfo(mockClient);
    const result = (await handler({ subnet: "192.168.1.0/24" })) as { matching_interfaces: { identifier: string }[]; total: number };

    expect(result.total).toBe(1);
    expect(result.matching_interfaces[0].identifier).toBe("lan");
  });

  it("returns all interfaces whose subnets overlap with a broader query", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(interfaceData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesSubnetInfo(mockClient);
    // Query for a single IP in the LAN subnet
    const result = (await handler({ subnet: "192.168.1.50" })) as { matching_interfaces: { identifier: string }[]; total: number };
    expect(result.total).toBe(1);
    expect(result.matching_interfaces[0].identifier).toBe("lan");
  });

  it("returns empty when no interfaces match", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(interfaceData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesSubnetInfo(mockClient);
    const result = (await handler({ subnet: "172.16.0.0/24" })) as { matching_interfaces: unknown[]; total: number };
    expect(result.total).toBe(0);
    expect(result.matching_interfaces).toHaveLength(0);
  });

  it("calls the correct API endpoint", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(interfaceData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesSubnetInfo(mockClient);
    await handler({ subnet: "10.10.10.0/24" });
    expect(mockClient.get).toHaveBeenCalledWith("/interfaces/overview/list");
  });
});
