import type { OPNsenseClient } from "../api/client.js";
import type { DnsHostOverride, UnboundSettings } from "../api/types.js";

export function makeDnsListOverrides(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const overrides = await client.fetchAll<DnsHostOverride>("/unbound/settings/searchHostOverride");
    const search = params.search as string | undefined;
    const filtered = search
      ? overrides.filter((o) => o.hostname.includes(search) || o.domain.includes(search) || o.server.includes(search))
      : overrides;
    return { overrides: filtered, total: filtered.length };
  };
}

export function makeDnsGetSettings(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    return client.get<UnboundSettings>("/unbound/settings/get");
  };
}
