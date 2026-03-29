import { describe, it, expect, vi } from "vitest";
import { makeDhcpListLeases, makeDhcpListStaticMaps } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dhcp_list_leases handler", () => {
  it("calls the correct endpoint and returns all leases", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", mac: "aa:bb:cc:dd:ee:ff", if: "em0", if_descr: "LAN", hostname: "host1" },
        { ip: "10.0.0.2", mac: "11:22:33:44:55:66", if: "em1", if_descr: "DMZ", hostname: "host2" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = await handler({});
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/dhcpv4/leases/searchLease");
    expect(result).toEqual({ leases: expect.arrayContaining([expect.objectContaining({ ip: "10.0.0.1" })]), total: 2 });
  });

  it("filters by interface description", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", if: "em0", if_descr: "LAN" },
        { ip: "10.0.0.2", if: "em1", if_descr: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = (await handler({ interface: "LAN" })) as { leases: { ip: string }[]; total: number };
    expect(result.leases).toHaveLength(1);
    expect(result.leases[0].ip).toBe("10.0.0.1");
  });

  it("filters by interface name (if field)", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", if: "em0", if_descr: "LAN" },
        { ip: "10.0.0.2", if: "em1", if_descr: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = (await handler({ interface: "em1" })) as { leases: { ip: string }[]; total: number };
    expect(result.leases).toHaveLength(1);
    expect(result.leases[0].ip).toBe("10.0.0.2");
  });

  it("returns all leases when no interface specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", if: "em0", if_descr: "LAN" },
        { ip: "10.0.0.2", if: "em1", if_descr: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = (await handler({})) as { leases: { ip: string }[]; total: number };
    expect(result.leases).toHaveLength(2);
    expect(result.total).toBe(2);
  });
});

describe("dhcp_list_static_maps handler", () => {
  it("calls the correct endpoint and returns all static maps", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { mac: "aa:bb:cc:dd:ee:ff", ipaddr: "10.0.0.100", hostname: "server1", interface: "LAN" },
        { mac: "11:22:33:44:55:66", ipaddr: "10.0.0.101", hostname: "server2", interface: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListStaticMaps(mockClient);
    const result = await handler({});
    expect(mockClient.fetchAll).toHaveBeenCalledWith("/dhcpv4/settings/searchStaticMap");
    expect(result).toEqual({ static_maps: expect.arrayContaining([expect.objectContaining({ mac: "aa:bb:cc:dd:ee:ff" })]), total: 2 });
  });

  it("filters by interface", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { mac: "aa:bb:cc:dd:ee:ff", interface: "LAN" },
        { mac: "11:22:33:44:55:66", interface: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListStaticMaps(mockClient);
    const result = (await handler({ interface: "DMZ" })) as { static_maps: { mac: string }[]; total: number };
    expect(result.static_maps).toHaveLength(1);
    expect(result.static_maps[0].mac).toBe("11:22:33:44:55:66");
  });

  it("returns all maps when no interface specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { mac: "aa:bb:cc:dd:ee:ff", interface: "LAN" },
        { mac: "11:22:33:44:55:66", interface: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListStaticMaps(mockClient);
    const result = (await handler({})) as { static_maps: { mac: string }[]; total: number };
    expect(result.static_maps).toHaveLength(2);
    expect(result.total).toBe(2);
  });
});
