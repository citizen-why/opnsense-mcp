import { describe, it, expect, vi } from "vitest";
import { makeFirewallAddRule } from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_add_rule handler", () => {
  it("calls addRule with the correct payload and then calls apply", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "abc-123" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "LAN",
      direction: "in",
      protocol: "TCP",
      destination_port: "443",
      description: "Allow HTTPS",
    })) as { uuid: string; applied: boolean; rule: Record<string, unknown>; ansible_equivalent: Record<string, unknown> };

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/firewall/filter/addRule", {
      rule: expect.objectContaining({
        action: "pass",
        interface: "LAN",
        direction: "in",
        protocol: "TCP",
        destination_port: "443",
        description: "Allow HTTPS",
        ipprotocol: "inet",
        source_net: "any",
        destination_net: "any",
        log: "0",
        enabled: "1",
      }),
    });
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/firewall/filter/apply", {});
  });

  it("returns uuid and applied: true", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-456" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "block",
      interface: "WAN",
      direction: "out",
      protocol: "any",
    })) as { uuid: string; applied: boolean };

    expect(result.uuid).toBe("uuid-456");
    expect(result.applied).toBe(true);
  });

  it("includes ansible_equivalent with a task_snippet", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-789" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "LAN",
      direction: "in",
      protocol: "TCP",
      destination_net: "10.0.0.1",
      destination_port: "8080",
      description: "Internal service",
    })) as { ansible_equivalent: { description: string; role: string; variable_hint: string; task_snippet: string } };

    expect(result.ansible_equivalent.role).toBe("opnsense");
    expect(result.ansible_equivalent.variable_hint).toBe("opnsense_firewall_rules");
    expect(result.ansible_equivalent.task_snippet).toContain("action: pass");
    expect(result.ansible_equivalent.task_snippet).toContain("interface: LAN");
    expect(result.ansible_equivalent.task_snippet).toContain("destination: 10.0.0.1");
    expect(result.ansible_equivalent.task_snippet).toContain("port: 8080");
    expect(result.ansible_equivalent.task_snippet).toContain('description: "Internal service"');
  });

  it("uses default values for optional fields", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-000" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "LAN",
      direction: "in",
      protocol: "TCP",
    })) as { rule: Record<string, unknown> };

    expect(result.rule.ipprotocol).toBe("inet");
    expect(result.rule.source_net).toBe("any");
    expect(result.rule.destination_net).toBe("any");
    expect(result.rule.log).toBe("0");
    expect(result.rule.enabled).toBe("1");
  });

  it("sets enabled to 0 when enabled is false", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-disabled" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "block",
      interface: "WAN",
      direction: "in",
      protocol: "any",
      enabled: false,
    })) as { rule: Record<string, unknown> };

    expect(result.rule.enabled).toBe("0");
  });

  it("sets log to 1 when log is true", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-logged" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "LAN",
      direction: "in",
      protocol: "TCP",
      log: true,
    })) as { rule: Record<string, unknown> };

    expect(result.rule.log).toBe("1");
  });

  it("omits any-valued source/destination from task_snippet", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "uuid-any" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "LAN",
      direction: "in",
      protocol: "TCP",
    })) as { ansible_equivalent: { task_snippet: string } };

    expect(result.ansible_equivalent.task_snippet).not.toContain("source:");
    expect(result.ansible_equivalent.task_snippet).not.toContain("destination:");
  });
});
