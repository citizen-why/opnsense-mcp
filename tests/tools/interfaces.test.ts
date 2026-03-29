import { describe, it, expect, vi } from "vitest";
import { makeInterfacesList, makeInterfacesGetArp } from "../../src/tools/interfaces.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("interfaces_list handler", () => {
  it("calls the correct endpoint and returns interfaces", async () => {
    const mockData = {
      em0: { name: "em0", description: "LAN", status: "up", ipaddr: "10.0.0.1", macaddr: "aa:bb:cc:dd:ee:ff" },
      em1: { name: "em1", description: "WAN", status: "up", ipaddr: "1.2.3.4", macaddr: "11:22:33:44:55:66" },
    };
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesList(mockClient);
    const result = (await handler({})) as { interfaces: { name: string }[]; total: number };
    expect(mockClient.get).toHaveBeenCalledWith("/interfaces/overview/list");
    expect(result.total).toBe(2);
    expect(result.interfaces).toHaveLength(2);
  });

  it("converts object values to array", async () => {
    const mockData = {
      em0: { name: "em0", description: "LAN" },
    };
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockData),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesList(mockClient);
    const result = (await handler({})) as { interfaces: { name: string }[]; total: number };
    expect(Array.isArray(result.interfaces)).toBe(true);
    expect(result.interfaces[0].name).toBe("em0");
  });
});

describe("interfaces_get_arp handler", () => {
  it("calls the correct endpoint and returns all ARP entries", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", mac: "aa:bb:cc:dd:ee:ff", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.2", mac: "11:22:33:44:55:66", intf: "em1", intf_description: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = await handler({});
    expect(mockClient.get).toHaveBeenCalledWith("/diagnostics/interface/getArp");
    expect(result).toEqual({ arp_entries: expect.arrayContaining([expect.objectContaining({ ip: "10.0.0.1" })]), total: 2 });
  });

  it("filters by interface description", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.2", intf: "em1", intf_description: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({ interface: "LAN" })) as { arp_entries: { ip: string }[]; total: number };
    expect(result.arp_entries).toHaveLength(1);
    expect(result.arp_entries[0].ip).toBe("10.0.0.1");
  });

  it("filters by interface name (intf field)", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.2", intf: "em1", intf_description: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({ interface: "em1" })) as { arp_entries: { ip: string }[]; total: number };
    expect(result.arp_entries).toHaveLength(1);
    expect(result.arp_entries[0].ip).toBe("10.0.0.2");
  });

  it("filters by IP address", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.2", intf: "em0", intf_description: "LAN" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({ ip: "10.0.0.1" })) as { arp_entries: { ip: string }[]; total: number };
    expect(result.arp_entries).toHaveLength(1);
    expect(result.arp_entries[0].ip).toBe("10.0.0.1");
  });

  it("combines interface and IP filters", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.1", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.2", intf: "em0", intf_description: "LAN" },
        { ip: "10.0.0.1", intf: "em1", intf_description: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({ interface: "LAN", ip: "10.0.0.1" })) as { arp_entries: { ip: string }[]; total: number };
    expect(result.arp_entries).toHaveLength(1);
    expect(result.arp_entries[0].ip).toBe("10.0.0.1");
    expect(result.total).toBe(1);
  });
});
