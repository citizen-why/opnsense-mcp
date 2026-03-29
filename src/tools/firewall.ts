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

export function makeFirewallAddRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rule = {
      action: params.action,
      interface: params.interface,
      direction: params.direction,
      ipprotocol: params.ipprotocol ?? "inet",
      protocol: params.protocol,
      source_net: params.source_net ?? "any",
      source_port: params.source_port ?? "",
      destination_net: params.destination_net ?? "any",
      destination_port: params.destination_port ?? "",
      gateway: params.gateway ?? "",
      log: params.log ? "1" : "0",
      description: params.description ?? "",
      enabled: params.enabled !== false ? "1" : "0",
    };

    const addResult = await client.post<{ uuid: string }>("/firewall/filter/addRule", { rule });
    await client.post("/firewall/filter/apply", {});

    return {
      uuid: addResult.uuid,
      applied: true,
      rule,
      ansible_equivalent: {
        description: params.description ?? "Firewall rule",
        role: "opnsense",
        variable_hint: "opnsense_firewall_rules",
        task_snippet: [
          `- action: ${rule.action}`,
          `  interface: ${rule.interface}`,
          `  direction: ${rule.direction}`,
          `  protocol: ${rule.protocol}`,
          rule.source_net !== "any" ? `  source: ${rule.source_net}` : null,
          rule.destination_net !== "any" ? `  destination: ${rule.destination_net}` : null,
          rule.destination_port ? `  port: ${rule.destination_port}` : null,
          rule.description ? `  description: "${rule.description}"` : null,
        ].filter(Boolean).join("\n"),
      },
    };
  };
}

export function makeFirewallDeleteRuleDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<FirewallRuleDetail>(`/firewall/filter/getRule/${encodeURIComponent(uuid)}`);
    const rule = current.rule;
    return {
      preview: `Will DELETE rule: ${rule.action} ${rule.protocol} on ${rule.interface} — "${rule.description}"`,
      currentState: rule,
      message: "Pass confirm: true to execute this deletion.",
    };
  };
}

export function makeFirewallDeleteRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    await client.post(`/firewall/filter/delRule/${encodeURIComponent(uuid)}`, {});
    await client.post("/firewall/filter/apply", {});
    return {
      deleted: true, uuid,
      message: `Rule ${uuid} deleted and changes applied.`,
      ansible_equivalent: { description: "Remove firewall rule", role: "opnsense", action: "Remove the corresponding entry from opnsense_firewall_rules" },
    };
  };
}

export function makeFirewallUpdateRuleDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<FirewallRuleDetail>(`/firewall/filter/getRule/${encodeURIComponent(uuid)}`);
    const rule = current.rule;
    const changes: Record<string, { from: unknown; to: unknown }> = {};
    for (const [key, value] of Object.entries(params)) {
      if (key === "uuid" || key === "confirm") continue;
      if (value !== undefined && rule[key] !== undefined) {
        const currentVal = rule[key];
        const newVal = typeof currentVal === "string" && typeof value === "boolean" ? (value ? "1" : "0") : value;
        if (String(currentVal) !== String(newVal)) {
          changes[key] = { from: currentVal, to: newVal };
        }
      }
    }
    const changeDesc = Object.entries(changes).map(([k, v]) => `${k}: "${v.from}" → "${v.to}"`).join(", ");
    return {
      preview: `Will UPDATE rule on ${rule.interface}: ${changeDesc || "no changes detected"}`,
      currentState: rule, proposedChanges: changes,
      message: "Pass confirm: true to execute this update.",
    };
  };
}

export function makeFirewallUpdateRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const rule: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(params)) {
      if (key === "uuid" || key === "confirm") continue;
      if (value !== undefined) rule[key] = typeof value === "boolean" ? (value ? "1" : "0") : value;
    }
    await client.post(`/firewall/filter/setRule/${encodeURIComponent(uuid)}`, { rule });
    await client.post("/firewall/filter/apply", {});
    return {
      updated: true, uuid,
      message: `Rule ${uuid} updated and changes applied.`,
      ansible_equivalent: { description: "Update firewall rule", role: "opnsense", action: "Update the corresponding entry in opnsense_firewall_rules", changes: rule },
    };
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
