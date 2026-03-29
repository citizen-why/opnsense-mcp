import { describe, it, expect, vi } from "vitest";
import { makeDhcpDeleteStaticMap, makeDhcpDeleteStaticMapDryRun } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

const sampleStaticMap = {
  mac: "aa:bb:cc:dd:ee:ff",
  ipaddr: "192.168.1.50",
  hostname: "my-device",
  interface: "LAN",
  descr: "My device",
};

function makeMockClientWithStaticMap() {
  return {
    get: vi.fn().mockResolvedValue({ staticmap: sampleStaticMap }),
    post: vi.fn().mockResolvedValue({}),
  } as unknown as OPNsenseClient;
}

describe("makeDhcpDeleteStaticMapDryRun", () => {
  it("fetches the static map and returns a preview without posting", async () => {
    const mockClient = makeMockClientWithStaticMap();
    const handler = makeDhcpDeleteStaticMapDryRun(mockClient);
    const result = (await handler({ uuid: "dhcp-uuid-1" })) as {
      preview: string;
      currentState: Record<string, unknown>;
      message: string;
    };

    expect(mockClient.get).toHaveBeenCalledWith("/dhcpv4/settings/getStaticMap/dhcp-uuid-1");
    expect(mockClient.post).not.toHaveBeenCalled();
    expect(result.preview).toContain("Will DELETE DHCP static map");
    expect(result.preview).toContain("my-device");
    expect(result.preview).toContain("192.168.1.50");
    expect(result.currentState).toEqual(sampleStaticMap);
    expect(result.message).toContain("confirm: true");
  });

  it("falls back to mac address in preview when hostname is absent", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        staticmap: { mac: "11:22:33:44:55:66", ipaddr: "10.0.0.5", hostname: "", interface: "LAN", descr: "" },
      }),
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMapDryRun(mockClient);
    const result = (await handler({ uuid: "dhcp-uuid-nohostname" })) as { preview: string };

    expect(result.preview).toContain("11:22:33:44:55:66");
  });

  it("URL-encodes the uuid when fetching", async () => {
    const mockClient = makeMockClientWithStaticMap();
    const handler = makeDhcpDeleteStaticMapDryRun(mockClient);
    await handler({ uuid: "uuid with spaces" });

    expect(mockClient.get).toHaveBeenCalledWith("/dhcpv4/settings/getStaticMap/uuid%20with%20spaces");
  });
});

describe("makeDhcpDeleteStaticMap", () => {
  it("calls delStaticMap then reconfigure and returns deleted: true with uuid", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMap(mockClient);
    const result = (await handler({ uuid: "dhcp-uuid-del", confirm: true })) as {
      deleted: boolean;
      uuid: string;
      message: string;
      ansible_equivalent: Record<string, unknown>;
    };

    expect(mockClient.post).toHaveBeenNthCalledWith(1, "/dhcpv4/settings/delStaticMap/dhcp-uuid-del", {});
    expect(mockClient.post).toHaveBeenNthCalledWith(2, "/dhcpv4/service/reconfigure", {});
    expect(result.deleted).toBe(true);
    expect(result.uuid).toBe("dhcp-uuid-del");
    expect(result.message).toContain("dhcp-uuid-del");
    expect(result.ansible_equivalent.role).toBe("opnsense");
  });

  it("URL-encodes the uuid when posting", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMap(mockClient);
    await handler({ uuid: "uuid/slashes", confirm: true });

    expect(mockClient.post).toHaveBeenNthCalledWith(
      1,
      "/dhcpv4/settings/delStaticMap/uuid%2Fslashes",
      {},
    );
  });

  it("includes ansible action describing the removal", async () => {
    const mockClient = {
      post: vi.fn().mockResolvedValue({}),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMap(mockClient);
    const result = (await handler({ uuid: "dhcp-uuid-ans", confirm: true })) as {
      ansible_equivalent: { description: string; action: string };
    };

    expect(result.ansible_equivalent.description).toContain("DHCP");
    expect(result.ansible_equivalent.action).toContain("opnsense_dhcp_static_maps");
  });
});
