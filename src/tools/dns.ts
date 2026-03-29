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

export function makeDnsDeleteOverrideDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<{ host: DnsHostOverride }>(`/unbound/settings/getHostOverride/${encodeURIComponent(uuid)}`);
    const host = current.host;
    return {
      preview: `Will DELETE DNS override: ${host.hostname}.${host.domain} → ${host.server}`,
      currentState: host,
      message: "Pass confirm: true to execute this deletion.",
    };
  };
}

export function makeDnsDeleteOverride(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    await client.post(`/unbound/settings/delHostOverride/${encodeURIComponent(uuid)}`, {});
    await client.post("/unbound/service/reconfigure", {});
    return {
      deleted: true, uuid,
      message: `DNS override ${uuid} deleted and Unbound reconfigured.`,
      ansible_equivalent: { description: "Remove DNS host override", role: "opnsense", action: "Remove the corresponding entry from opnsense_dns_overrides" },
    };
  };
}

export function makeDnsAddOverride(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const host = {
      enabled: params.enabled !== false ? "1" : "0",
      hostname: params.hostname,
      domain: params.domain,
      server: params.server,
      description: params.description ?? "",
    };
    const result = await client.post<{ uuid: string }>("/unbound/settings/addHostOverride", { host });
    await client.post("/unbound/service/reconfigure", {});
    return {
      uuid: result.uuid,
      applied: true,
      host,
      ansible_equivalent: {
        description: `DNS override: ${params.hostname}.${params.domain}`,
        role: "opnsense",
        variable_hint: "opnsense_dns_overrides",
        task_snippet: [
          `- hostname: "${host.hostname}"`,
          `  domain: "${host.domain}"`,
          `  server: "${host.server}"`,
          host.description ? `  description: "${host.description}"` : null,
        ].filter(Boolean).join("\n"),
      },
    };
  };
}
