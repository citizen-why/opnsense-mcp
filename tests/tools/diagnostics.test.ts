import { describe, it, expect, vi } from "vitest";
import { makeDiagnosticsRoutes } from "../../src/tools/diagnostics.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("diagnostics_routes handler", () => {
  it("calls the correct endpoint and returns all routes", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "1.2.3.1", interface: "em0", flags: "UGS", mtu: "1500" },
        { network: "10.0.0.0/24", gateway: "link#2", interface: "em1", flags: "U", mtu: "1500" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = await handler({});
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/routes/routes/searchroute");
    expect(result).toEqual({ routes: expect.arrayContaining([expect.objectContaining({ network: "0.0.0.0/0" })]), total: 2 });
  });

  it("filters by network search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "1.2.3.1", interface: "em0" },
        { network: "10.0.0.0/24", gateway: "link#2", interface: "em1" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = (await handler({ search: "10.0" })) as { routes: { network: string }[]; total: number };
    expect(result.routes).toHaveLength(1);
    expect(result.routes[0].network).toBe("10.0.0.0/24");
  });

  it("filters by gateway search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "1.2.3.1", interface: "em0" },
        { network: "10.0.0.0/24", gateway: "link#2", interface: "em1" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = (await handler({ search: "1.2.3.1" })) as { routes: { network: string }[]; total: number };
    expect(result.routes).toHaveLength(1);
    expect(result.routes[0].network).toBe("0.0.0.0/0");
  });

  it("filters by interface search", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "1.2.3.1", interface: "em0" },
        { network: "10.0.0.0/24", gateway: "link#2", interface: "em1" },
        { network: "192.168.1.0/24", gateway: "link#3", interface: "em0" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = (await handler({ search: "em0" })) as { routes: { network: string }[]; total: number };
    expect(result.routes).toHaveLength(2);
  });

  it("returns all routes when no search specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "1.2.3.1", interface: "em0" },
        { network: "10.0.0.0/24", gateway: "link#2", interface: "em1" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = (await handler({})) as { routes: { network: string }[]; total: number };
    expect(result.routes).toHaveLength(2);
    expect(result.total).toBe(2);
  });
});
