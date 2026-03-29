import { describe, it, expect, vi } from "vitest";
import { makeDhcpAddStaticMap } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dhcp_add_static_map handler", () => {
  it("calls addStaticMap with correct payload then calls reconfigure", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dhcp-uuid-1" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    await handler({
      interface: "LAN",
      mac: "aa:bb:cc:dd:ee:ff",
      ipaddr: "192.168.1.50",
      hostname: "my-device",
      description: "My device",
    });

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/dhcpv4/settings/addStaticMap", {
      staticmap: expect.objectContaining({
        interface: "LAN",
        mac: "aa:bb:cc:dd:ee:ff",
        ipaddr: "192.168.1.50",
        hostname: "my-device",
        descr: "My device",
      }),
    });
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/dhcpv4/service/reconfigure", {});
  });

  it("returns uuid, applied, staticmap, and ansible_equivalent", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dhcp-uuid-2" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    const result = (await handler({
      interface: "LAN",
      mac: "11:22:33:44:55:66",
      ipaddr: "10.0.0.100",
      hostname: "server",
    })) as {
      uuid: string;
      applied: boolean;
      staticmap: Record<string, unknown>;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(result.uuid).toBe("dhcp-uuid-2");
    expect(result.applied).toBe(true);
    expect(result.staticmap.mac).toBe("11:22:33:44:55:66");
    expect(result.staticmap.ipaddr).toBe("10.0.0.100");
    expect(result.ansible_equivalent.role).toBe("opnsense");
    expect(result.ansible_equivalent.variable_hint).toBe("opnsense_dhcp_static_maps");
  });

  it("includes hostname in task_snippet when provided", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dhcp-uuid-3" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    const result = (await handler({
      interface: "LAN",
      mac: "aa:bb:cc:00:11:22",
      ipaddr: "192.168.1.75",
      hostname: "printer",
    })) as { ansible_equivalent: { task_snippet: string } };

    expect(result.ansible_equivalent.task_snippet).toContain('hostname: "printer"');
    expect(result.ansible_equivalent.task_snippet).toContain('mac: "aa:bb:cc:00:11:22"');
    expect(result.ansible_equivalent.task_snippet).toContain('ipaddr: "192.168.1.75"');
  });

  it("omits hostname from task_snippet when not provided", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dhcp-uuid-4" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    const result = (await handler({
      interface: "LAN",
      mac: "ff:ee:dd:cc:bb:aa",
      ipaddr: "10.0.0.5",
    })) as { ansible_equivalent: { task_snippet: string } };

    expect(result.ansible_equivalent.task_snippet).not.toContain("hostname:");
  });

  it("uses mac as ansible description fallback when hostname is absent", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "dhcp-uuid-5" })
        .mockResolvedValueOnce({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    const result = (await handler({
      interface: "LAN",
      mac: "de:ad:be:ef:00:01",
      ipaddr: "10.0.0.10",
    })) as { ansible_equivalent: { description: string } };

    expect(result.ansible_equivalent.description).toContain("de:ad:be:ef:00:01");
  });
});
