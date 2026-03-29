import { describe, it, expect, vi } from "vitest";
import { makeDnsListOverrides, makeDnsGetSettings } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dns_list_overrides handler", () => {
  it("calls the correct endpoint and returns all overrides", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "o1", hostname: "myserver", domain: "example.com", server: "10.0.0.1", description: "" },
        { uuid: "o2", hostname: "gateway", domain: "home.net", server: "10.0.0.254", description: "" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = await handler({});
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/unbound/settings/searchHostOverride");
    expect(result).toEqual({ overrides: expect.arrayContaining([expect.objectContaining({ uuid: "o1" })]), total: 2 });
  });

  it("filters by hostname search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "o1", hostname: "myserver", domain: "example.com", server: "10.0.0.1" },
        { uuid: "o2", hostname: "gateway", domain: "home.net", server: "10.0.0.254" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = (await handler({ search: "myserver" })) as { overrides: { uuid: string }[]; total: number };
    expect(result.overrides).toHaveLength(1);
    expect(result.overrides[0].uuid).toBe("o1");
  });

  it("filters by domain search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "o1", hostname: "host1", domain: "example.com", server: "10.0.0.1" },
        { uuid: "o2", hostname: "host2", domain: "home.net", server: "10.0.0.2" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = (await handler({ search: "home.net" })) as { overrides: { uuid: string }[]; total: number };
    expect(result.overrides).toHaveLength(1);
    expect(result.overrides[0].uuid).toBe("o2");
  });

  it("filters by server IP search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "o1", hostname: "host1", domain: "example.com", server: "10.0.0.1" },
        { uuid: "o2", hostname: "host2", domain: "home.net", server: "192.168.1.1" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = (await handler({ search: "192.168" })) as { overrides: { uuid: string }[]; total: number };
    expect(result.overrides).toHaveLength(1);
    expect(result.overrides[0].uuid).toBe("o2");
  });

  it("returns all overrides when no search specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "o1", hostname: "host1", domain: "example.com", server: "10.0.0.1" },
        { uuid: "o2", hostname: "host2", domain: "home.net", server: "10.0.0.2" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = (await handler({})) as { overrides: { uuid: string }[]; total: number };
    expect(result.overrides).toHaveLength(2);
    expect(result.total).toBe(2);
  });
});

describe("dns_get_settings handler", () => {
  it("calls the correct endpoint and returns settings", async () => {
    const mockSettings = { unbound: { enabled: "1", dnssec: "1", forwarding: "0" } };
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockSettings),
    } as unknown as OPNsenseClient;

    const handler = makeDnsGetSettings(mockClient);
    const result = await handler({});
    expect(mockClient.get).toHaveBeenCalledWith("/unbound/settings/get");
    expect(result).toEqual(mockSettings);
  });
});
