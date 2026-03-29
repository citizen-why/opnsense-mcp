import { describe, it, expect, vi } from "vitest";
import {
  makeFirewallDeleteRule,
  makeFirewallDeleteRuleDryRun,
  makeFirewallUpdateRule,
  makeFirewallUpdateRuleDryRun,
} from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

const sampleRule = {
  action: "pass",
  protocol: "TCP",
  interface: "LAN",
  description: "Allow HTTPS",
  enabled: "1",
  direction: "in",
  source_net: "any",
  destination_net: "any",
  destination_port: "443",
};

function makeMockClientWithRule() {
  return {
    get: vi.fn().mockResolvedValue({ rule: sampleRule }),
    post: vi.fn().mockResolvedValue({}),
  } as unknown as OPNsenseClient;
}

describe("makeFirewallDeleteRuleDryRun", () => {
  it("fetches the rule and returns a preview without modifying anything", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallDeleteRuleDryRun(mockClient);
    const result = (await handler({ uuid: "rule-uuid-1" })) as {
      preview: string;
      currentState: Record<string, unknown>;
      message: string;
    };

    expect(mockClient.get).toHaveBeenCalledWith("/firewall/filter/getRule/rule-uuid-1");
    expect(mockClient.post).not.toHaveBeenCalled();
    expect(result.preview).toContain("Will DELETE rule");
    expect(result.preview).toContain("Allow HTTPS");
    expect(result.currentState).toEqual(sampleRule);
    expect(result.message).toContain("confirm: true");
  });

  it("includes action, protocol, and interface in preview", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallDeleteRuleDryRun(mockClient);
    const result = (await handler({ uuid: "rule-uuid-2" })) as { preview: string };

    expect(result.preview).toContain("pass");
    expect(result.preview).toContain("TCP");
    expect(result.preview).toContain("LAN");
  });

  it("URL-encodes the uuid when fetching", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallDeleteRuleDryRun(mockClient);
    await handler({ uuid: "uuid with spaces" });

    expect(mockClient.get).toHaveBeenCalledWith("/firewall/filter/getRule/uuid%20with%20spaces");
  });
});

describe("makeFirewallDeleteRule", () => {
  it("calls delRule then apply and returns deleted: true with the uuid", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallDeleteRule(mockClient);
    const result = (await handler({ uuid: "rule-uuid-del", confirm: true })) as {
      deleted: boolean;
      uuid: string;
      message: string;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/firewall/filter/delRule/rule-uuid-del", {});
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/firewall/filter/apply", {});
    expect(result.deleted).toBe(true);
    expect(result.uuid).toBe("rule-uuid-del");
    expect(result.message).toContain("rule-uuid-del");
    expect(result.ansible_equivalent.role).toBe("opnsense");
  });

  it("URL-encodes the uuid when posting", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallDeleteRule(mockClient);
    await handler({ uuid: "uuid/with/slashes", confirm: true });

    expect(mockClient.post).toHaveBeenNthCalledWith(
      1,
      "/firewall/filter/delRule/uuid%2Fwith%2Fslashes",
      {},
    );
  });
});

describe("makeFirewallUpdateRuleDryRun", () => {
  it("fetches the rule and reports detected changes without posting", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallUpdateRuleDryRun(mockClient);
    const result = (await handler({ uuid: "rule-uuid-upd", description: "New description" })) as {
      preview: string;
      currentState: Record<string, unknown>;
      proposedChanges: Record<string, { from: unknown; to: unknown }>;
      message: string;
    };

    expect(mockClient.get).toHaveBeenCalledWith("/firewall/filter/getRule/rule-uuid-upd");
    expect(mockClient.post).not.toHaveBeenCalled();
    expect(result.preview).toContain("Will UPDATE rule on LAN");
    expect(result.proposedChanges.description).toEqual({ from: "Allow HTTPS", to: "New description" });
    expect(result.currentState).toEqual(sampleRule);
    expect(result.message).toContain("confirm: true");
  });

  it("converts boolean values to '1'/'0' strings for comparison", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallUpdateRuleDryRun(mockClient);
    // sampleRule.enabled is "1"; passing enabled: false should detect a change
    const result = (await handler({ uuid: "rule-uuid-bool", enabled: false })) as {
      proposedChanges: Record<string, { from: unknown; to: unknown }>;
    };

    expect(result.proposedChanges.enabled).toEqual({ from: "1", to: "0" });
  });

  it("reports no changes when proposed values match current values", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallUpdateRuleDryRun(mockClient);
    const result = (await handler({ uuid: "rule-uuid-same", description: "Allow HTTPS" })) as {
      preview: string;
      proposedChanges: Record<string, unknown>;
    };

    expect(result.preview).toContain("no changes detected");
    expect(Object.keys(result.proposedChanges)).toHaveLength(0);
  });

  it("skips uuid and confirm keys from change detection", async () => {
    const mockClient = makeMockClientWithRule();
    const handler = makeFirewallUpdateRuleDryRun(mockClient);
    const result = (await handler({ uuid: "rule-uuid-skip", confirm: true, description: "Allow HTTPS" })) as {
      proposedChanges: Record<string, unknown>;
    };

    expect(result.proposedChanges).not.toHaveProperty("uuid");
    expect(result.proposedChanges).not.toHaveProperty("confirm");
  });
});

describe("makeFirewallUpdateRule", () => {
  it("posts the updated fields to setRule then calls apply", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRule(mockClient);
    const result = (await handler({
      uuid: "rule-uuid-set",
      description: "Updated rule",
      enabled: true,
      confirm: true,
    })) as {
      updated: boolean;
      uuid: string;
      message: string;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/firewall/filter/setRule/rule-uuid-set", {
      rule: { description: "Updated rule", enabled: "1" },
    });
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/firewall/filter/apply", {});
    expect(result.updated).toBe(true);
    expect(result.uuid).toBe("rule-uuid-set");
    expect(result.ansible_equivalent.role).toBe("opnsense");
  });

  it("converts boolean parameters to '1'/'0' strings in the payload", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRule(mockClient);
    await handler({ uuid: "rule-uuid-bool2", enabled: false, log: true, confirm: true });

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/firewall/filter/setRule/rule-uuid-bool2", {
      rule: { enabled: "0", log: "1" },
    });
  });

  it("excludes uuid and confirm from the rule payload", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRule(mockClient);
    await handler({ uuid: "rule-uuid-excl", confirm: true, protocol: "UDP" });

    const postedPayload = (mockClient.post as ReturnType<typeof vi.fn>).mock.calls[0][1] as {
      rule: Record<string, unknown>;
    };
    expect(postedPayload.rule).not.toHaveProperty("uuid");
    expect(postedPayload.rule).not.toHaveProperty("confirm");
    expect(postedPayload.rule.protocol).toBe("UDP");
  });

  it("returns the applied changes in ansible_equivalent", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRule(mockClient);
    const result = (await handler({ uuid: "rule-uuid-ans", description: "New desc", confirm: true })) as {
      ansible_equivalent: { changes: Record<string, unknown> };
    };

    expect(result.ansible_equivalent.changes).toEqual({ description: "New desc" });
  });
});
