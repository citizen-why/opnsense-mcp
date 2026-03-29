import { describe, it, expect, vi } from "vitest";
import { makeFirewallListRules } from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_list_rules handler", () => {
  it("calls searchRule and returns formatted rules", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "rule-1", enabled: "1", sequence: "1", action: "pass", interface: "LAN", direction: "in", protocol: "TCP", source_net: "any", destination_net: "any", destination_port: "443", description: "Allow HTTPS" },
        { uuid: "rule-2", enabled: "0", sequence: "2", action: "block", interface: "LAN", direction: "in", protocol: "any", source_net: "any", destination_net: "any", destination_port: "", description: "Block all" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = await handler({ interface: "LAN" });
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/firewall/filter/searchRule");
    expect(result).toEqual({ rules: expect.arrayContaining([expect.objectContaining({ uuid: "rule-1", action: "pass" })]), total: 2 });
  });

  it("filters by interface when provided", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "r1", interface: "LAN", action: "pass" },
        { uuid: "r2", interface: "DMZ", action: "block" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = (await handler({ interface: "DMZ" })) as { rules: { uuid: string }[]; total: number };
    expect(result.rules).toHaveLength(1);
    expect(result.rules[0].uuid).toBe("r2");
  });

  it("returns all rules when no interface specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "r1", interface: "LAN" },
        { uuid: "r2", interface: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = (await handler({})) as { rules: { uuid: string }[]; total: number };
    expect(result.rules).toHaveLength(2);
  });
});
