import type { OPNsenseClient } from "../api/client.js";
import type { DhcpLease, DhcpStaticMap } from "../api/types.js";

export function makeDhcpListLeases(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const leases = await client.fetchAll<DhcpLease>("/dhcpv4/leases/searchLease");
    const iface = params.interface as string | undefined;
    const filtered = iface ? leases.filter((l) => l.if_descr === iface || l.if === iface) : leases;
    return { leases: filtered, total: filtered.length };
  };
}

export function makeDhcpListStaticMaps(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const maps = await client.fetchAll<DhcpStaticMap>("/dhcpv4/settings/searchStaticMap");
    const iface = params.interface as string | undefined;
    const filtered = iface ? maps.filter((m) => m.interface === iface) : maps;
    return { static_maps: filtered, total: filtered.length };
  };
}
