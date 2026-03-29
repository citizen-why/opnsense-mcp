import type { OPNsenseClient } from "../api/client.js";
import type { FirewallRule, FirewallRuleDetail } from "../api/types.js";
import { filterRulesByTrafficPath, sortByEvaluationOrder } from "../advisor/filters.js";

export function makeFirewallListRules(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>("/firewall/filter/searchRule");
    const iface = params.interface as string | undefined;
    let filtered = iface ? rules.filter((r) => r.interface === iface) : rules;
    const search = params.search as string | undefined;
    if (search) {
      filtered = filtered.filter(
        (r) =>
          r.description?.includes(search) ||
          r.source_net?.includes(search) ||
          r.destination_net?.includes(search) ||
          r.protocol?.includes(search),
      );
    }
    return { rules: filtered, total: filtered.length };
  };
}

export function makeFirewallGetRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    return client.get<FirewallRuleDetail>(`/firewall/filter/getRule/${encodeURIComponent(uuid)}`);
  };
}

export function makeFirewallMatchTraffic(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>("/firewall/filter/searchRule");
    const matching = filterRulesByTrafficPath(
      rules,
      params.source as string,
      params.destination as string,
      params.port as string | undefined,
      params.protocol as string | undefined,
    );
    const sorted = sortByEvaluationOrder(matching);
    return { matching_rules: sorted, total: sorted.length };
  };
}

export function makeFirewallAudit(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>("/firewall/filter/searchRule");
    const iface = params.interface as string | undefined;
    const filtered = iface ? rules.filter((r) => r.interface === iface) : rules;
    const findings: Array<{ type: string; uuid: string; description: string; detail: string }> = [];

    for (const rule of filtered) {
      if (rule.enabled === "0") {
        findings.push({
          type: "disabled",
          uuid: rule.uuid,
          description: rule.description,
          detail: `Disabled rule on ${rule.interface}: ${rule.action} ${rule.protocol} ${rule.source_net} → ${rule.destination_net}`,
        });
      }
    }
    for (const rule of filtered) {
      if (rule.enabled === "1" && rule.source_net === "any" && rule.destination_net === "any" && rule.action === "pass") {
        findings.push({
          type: "overly_broad",
          uuid: rule.uuid,
          description: rule.description,
          detail: `Pass-any-any rule on ${rule.interface} — allows all traffic`,
        });
      }
    }
    return { findings, total_rules_analyzed: filtered.length };
  };
}
