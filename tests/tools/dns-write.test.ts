import { describe, it, expect, vi } from "vitest";
import { makeDnsAddOverride } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dns_add_override handler", () => {
  it("calls addHostOverride with correct payload then calls reconfigure", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-1" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    await handler({
      hostname: "myhost",
      domain: "example.com",
      server: "192.168.1.10",
      description: "My host override",
    });

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/unbound/settings/addHostOverride", {
      host: expect.objectContaining({
        hostname: "myhost",
        domain: "example.com",
        server: "192.168.1.10",
        description: "My host override",
        enabled: "1",
      }),
    });
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/unbound/service/reconfigure", {});
  });

  it("returns uuid, applied, host, and ansible_equivalent", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-2" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "router",
      domain: "home.arpa",
      server: "10.0.0.1",
    })) as {
      uuid: string;
      applied: boolean;
      host: Record<string, unknown>;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(result.uuid).toBe("dns-uuid-2");
    expect(result.applied).toBe(true);
    expect(result.host.hostname).toBe("router");
    expect(result.host.domain).toBe("home.arpa");
    expect(result.ansible_equivalent.role).toBe("opnsense");
    expect(result.ansible_equivalent.variable_hint).toBe("opnsense_dns_overrides");
  });

  it("ansible_equivalent description combines hostname and domain", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-3" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "nas",
      domain: "lan",
      server: "192.168.1.20",
    })) as { ansible_equivalent: { description: string } };

    expect(result.ansible_equivalent.description).toBe("DNS override: nas.lan");
  });

  it("task_snippet includes hostname, domain, server", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-4" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "api",
      domain: "internal.corp",
      server: "10.10.0.5",
      description: "Internal API",
    })) as { ansible_equivalent: { task_snippet: string } };

    const snippet = result.ansible_equivalent.task_snippet;
    expect(snippet).toContain('hostname: "api"');
    expect(snippet).toContain('domain: "internal.corp"');
    expect(snippet).toContain('server: "10.10.0.5"');
    expect(snippet).toContain('description: "Internal API"');
  });

  it("omits description from task_snippet when not provided", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-5" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "printer",
      domain: "local",
      server: "10.0.0.30",
    })) as { ansible_equivalent: { task_snippet: string } };

    expect(result.ansible_equivalent.task_snippet).not.toContain("description:");
  });

  it("sets enabled to 0 when enabled is false", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dns-uuid-6" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "disabled-host",
      domain: "example.com",
      server: "1.2.3.4",
      enabled: false,
    })) as { host: Record<string, unknown> };

    expect(result.host.enabled).toBe("0");
  });
});
