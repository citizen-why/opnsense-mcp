import { describe, it, expect, vi } from "vitest";
import { makeDnsDeleteOverride, makeDnsDeleteOverrideDryRun } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

const sampleHostOverride = {
  hostname: "myhost",
  domain: "example.com",
  server: "192.168.1.10",
  description: "Test override",
  enabled: "1",
};

function makeMockClientWithOverride() {
  return {
    get: vi.fn().mockResolvedValue({ host: sampleHostOverride }),
    post: vi.fn().mockResolvedValue({}),
  } as unknown as OPNsenseClient;
}

describe("makeDnsDeleteOverrideDryRun", () => {
  it("fetches the override and returns a preview without posting", async () => {
    const mockClient = makeMockClientWithOverride();
    const handler = makeDnsDeleteOverrideDryRun(mockClient);
    const result = (await handler({ uuid: "dns-uuid-1" })) as {
      preview: string;
      currentState: Record<string, unknown>;
      message: string;
    };

    expect(mockClient.get).toHaveBeenCalledWith("/unbound/settings/getHostOverride/dns-uuid-1");
    expect(mockClient.post).not.toHaveBeenCalled();
    expect(result.preview).toContain("Will DELETE DNS override");
    expect(result.preview).toContain("myhost.example.com");
    expect(result.preview).toContain("192.168.1.10");
    expect(result.currentState).toEqual(sampleHostOverride);
    expect(result.message).toContain("confirm: true");
  });

  it("URL-encodes the uuid when fetching", async () => {
    const mockClient = makeMockClientWithOverride();
    const handler = makeDnsDeleteOverrideDryRun(mockClient);
    await handler({ uuid: "uuid with spaces" });

    expect(mockClient.get).toHaveBeenCalledWith("/unbound/settings/getHostOverride/uuid%20with%20spaces");
  });

  it("includes hostname.domain and server in the preview string", async () => {
    const mockClient = makeMockClientWithOverride();
    const handler = makeDnsDeleteOverrideDryRun(mockClient);
    const result = (await handler({ uuid: "dns-uuid-format" })) as { preview: string };

    expect(result.preview).toMatch(/myhost\.example\.com\s*→\s*192\.168\.1\.10/);
  });
});

describe("makeDnsDeleteOverride", () => {
  it("calls delHostOverride then reconfigure and returns deleted: true with uuid", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverride(mockClient);
    const result = (await handler({ uuid: "dns-uuid-del", confirm: true })) as {
      deleted: boolean;
      uuid: string;
      message: string;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/unbound/settings/delHostOverride/dns-uuid-del", {});
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/unbound/service/reconfigure", {});
    expect(result.deleted).toBe(true);
    expect(result.uuid).toBe("dns-uuid-del");
    expect(result.message).toContain("dns-uuid-del");
    expect(result.ansible_equivalent.role).toBe("opnsense");
  });

  it("URL-encodes the uuid when posting", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverride(mockClient);
    await handler({ uuid: "uuid/slashes", confirm: true });

    expect(mockClient.post).toHaveBeenNthCalledWith(
      1,
      "/unbound/settings/delHostOverride/uuid%2Fslashes",
      {},
    );
  });

  it("includes ansible action describing removal from opnsense_dns_overrides", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverride(mockClient);
    const result = (await handler({ uuid: "dns-uuid-ans", confirm: true })) as {
      ansible_equivalent: { description: string; action: string };
    };

    expect(result.ansible_equivalent.description).toContain("DNS");
    expect(result.ansible_equivalent.action).toContain("opnsense_dns_overrides");
  });

  it("message mentions Unbound being reconfigured", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverride(mockClient);
    const result = (await handler({ uuid: "dns-uuid-msg", confirm: true })) as { message: string };

    expect(result.message).toContain("Unbound");
  });
});
