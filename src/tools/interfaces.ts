import type { OPNsenseClient } from "../api/client.js";
import type { NetworkInterface, ArpEntry } from "../api/types.js";
import { matchSubnet } from "../advisor/filters.js";

export function makeInterfacesList(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const data = await client.get<Record<string, NetworkInterface>>("/interfaces/overview/list");
    const interfaces = Object.values(data);
    return { interfaces, total: interfaces.length };
  };
}

export function makeInterfacesGetArp(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const entries = await client.get<ArpEntry[]>("/diagnostics/interface/getArp");
    const iface = params.interface as string | undefined;
    const ip = params.ip as string | undefined;
    let filtered = entries;
    if (iface) filtered = filtered.filter((e) => e.intf_description === iface || e.intf === iface);
    if (ip) filtered = filtered.filter((e) => e.ip === ip);
    return { arp_entries: filtered, total: filtered.length };
  };
}

export function makeInterfacesSubnetInfo(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const data = await client.get<Record<string, NetworkInterface>>("/interfaces/overview/list");
    const querySubnet = params.subnet as string;
    const matching = Object.values(data).filter((iface) =>
      iface.ipv4?.some((addr) => {
        const ifaceSubnet = `${addr.ipaddr}/${addr.subnetbits}`;
        return matchSubnet(ifaceSubnet, querySubnet);
      }),
    );
    return { matching_interfaces: matching, total: matching.length };
  };
}
