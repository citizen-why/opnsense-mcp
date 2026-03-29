import type { OPNsenseClient } from "../api/client.js";
import type { FirewallRule, FirewallRuleDetail } from "../api/types.js";

export function makeFirewallListRules(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>("/firewall/filter/searchRule");
    const iface = params.interface as string | undefined;
    const filtered = iface ? rules.filter((r) => r.interface === iface) : rules;
    return { rules: filtered, total: filtered.length };
  };
}

export function makeFirewallGetRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    return client.get<FirewallRuleDetail>(`/firewall/filter/getRule/${encodeURIComponent(uuid)}`);
  };
}
