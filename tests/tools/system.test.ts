import { describe, it, expect, vi } from "vitest";
import { makeSystemFirmwareInfo, makeSystemServiceStatus } from "../../src/tools/system.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("system_firmware_info handler", () => {
  it("calls the correct endpoint and returns firmware info", async () => {
    const mockFirmware = {
      product_version: "25.1.0",
      product_arch: "amd64",
      product_name: "OPNsense",
      needs_reboot: "0",
    };
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockFirmware),
    } as unknown as OPNsenseClient;

    const handler = makeSystemFirmwareInfo(mockClient);
    const result = await handler({});
    expect(mockClient.get).toHaveBeenCalledWith("/core/firmware/info");
    expect(result).toEqual(mockFirmware);
  });
});

describe("system_service_status handler", () => {
  it("calls the correct endpoint and returns all services", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { name: "unbound", description: "DNS Resolver", running: true },
        { name: "haproxy", description: "HAProxy", running: false },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeSystemServiceStatus(mockClient);
    const result = await handler({});
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/core/service/search");
    expect(result).toEqual({ services: expect.arrayContaining([expect.objectContaining({ name: "unbound" })]), total: 2 });
  });

  it("filters by service name", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { name: "unbound", description: "DNS Resolver", running: true },
        { name: "haproxy", description: "HAProxy", running: false },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeSystemServiceStatus(mockClient);
    const result = (await handler({ search: "unbound" })) as { services: { name: string }[]; total: number };
    expect(result.services).toHaveLength(1);
    expect(result.services[0].name).toBe("unbound");
  });

  it("filters by description", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { name: "unbound", description: "DNS Resolver", running: true },
        { name: "haproxy", description: "HAProxy Load Balancer", running: false },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeSystemServiceStatus(mockClient);
    const result = (await handler({ search: "DNS" })) as { services: { name: string }[]; total: number };
    expect(result.services).toHaveLength(1);
    expect(result.services[0].name).toBe("unbound");
  });

  it("returns all services when no search specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { name: "unbound", description: "DNS Resolver", running: true },
        { name: "haproxy", description: "HAProxy", running: false },
        { name: "nginx", description: "Web Proxy", running: true },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeSystemServiceStatus(mockClient);
    const result = (await handler({})) as { services: { name: string }[]; total: number };
    expect(result.services).toHaveLength(3);
    expect(result.total).toBe(3);
  });
});
