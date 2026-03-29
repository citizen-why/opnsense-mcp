import { readFileSync } from "node:fs";
import type { AppConfig } from "../config.js";

export interface DenyListRule {
  id: string;
  description: string;
  match: { tools: string[]; params: Record<string, string[]> };
  condition: string;
}

export interface DenyListConfig {
  version: number;
  rules: DenyListRule[];
}

export interface DenyCheckResult {
  denied: boolean;
  ruleId?: string;
  description?: string;
}

export type RuleFetcher = (uuid: string) => Promise<{
  interface: string;
  destination_net: string;
  destination_port: string;
  source_net: string;
}>;

interface DeleteRecord {
  timestamp: number;
  interface: string;
}

export class DenyList {
  private rules: DenyListRule[];
  private managementInterface: string;
  private opnsenseIp: string;
  private apiPort: number;
  private recentDeletes: DeleteRecord[] = [];
  private readonly BULK_THRESHOLD = 3;
  private readonly BULK_WINDOW_MS = 60_000;

  constructor(
    config: DenyListConfig,
    appConfig: Pick<AppConfig, "management_interface" | "management_subnet" | "opnsense_ip" | "api_port" | "workstation_subnet">,
  ) {
    this.rules = config.rules;
    this.managementInterface = appConfig.management_interface;
    this.opnsenseIp = appConfig.opnsense_ip;
    this.apiPort = appConfig.api_port;
  }

  static fromFile(
    path: string,
    appConfig: Pick<AppConfig, "management_interface" | "management_subnet" | "opnsense_ip" | "api_port" | "workstation_subnet">,
  ): DenyList {
    const raw = JSON.parse(readFileSync(path, "utf-8"));
    return new DenyList(raw as DenyListConfig, appConfig);
  }

  async check(tool: string, params: Record<string, unknown>, ruleFetcher?: RuleFetcher): Promise<DenyCheckResult> {
    for (const rule of this.rules) {
      if (!rule.match.tools.includes(tool)) continue;
      if (await this.evaluateCondition(rule, tool, params, ruleFetcher)) {
        return { denied: true, ruleId: rule.id, description: rule.description };
      }
    }
    return { denied: false };
  }

  private async evaluateCondition(
    rule: DenyListRule,
    tool: string,
    params: Record<string, unknown>,
    ruleFetcher?: RuleFetcher,
  ): Promise<boolean> {
    switch (rule.condition) {
      case "interface_is_wan":
        return this.checkInterfaceIsWan(tool, params, ruleFetcher);
      case "interface_is_management":
        return this.checkInterfaceIsManagement(tool, params, ruleFetcher);
      case "rule_permits_api_access":
        return this.checkRulePermitsApiAccess(tool, params, ruleFetcher);
      case "bulk_operation":
        return this.checkBulkOperation(tool, params);
      default:
        return this.matchParamValues(rule, params);
    }
  }

  // Returns true if the rule's interface is WAN. When no interface param is
  // present on an update/delete operation, fetches the current rule to check.
  private async checkInterfaceIsWan(
    tool: string,
    params: Record<string, unknown>,
    ruleFetcher?: RuleFetcher,
  ): Promise<boolean> {
    const iface = params.interface as string | undefined;
    if (iface !== undefined) {
      return iface === "wan" || iface === "WAN";
    }
    // No interface param — fetch current rule state for update/delete operations.
    if ((tool === "firewall_update_rule" || tool === "firewall_delete_rule") && params.uuid && ruleFetcher) {
      const fetched = await ruleFetcher(params.uuid as string);
      return fetched.interface === "wan" || fetched.interface === "WAN";
    }
    return false;
  }

  // Returns true if the rule's interface matches the configured management
  // interface. Fetches the current rule when no interface param is present.
  private async checkInterfaceIsManagement(
    tool: string,
    params: Record<string, unknown>,
    ruleFetcher?: RuleFetcher,
  ): Promise<boolean> {
    const iface = params.interface as string | undefined;
    if (iface !== undefined) {
      return iface === this.managementInterface;
    }
    // No interface param — fetch current rule state for update/delete operations.
    if ((tool === "firewall_update_rule" || tool === "firewall_delete_rule") && params.uuid && ruleFetcher) {
      const fetched = await ruleFetcher(params.uuid as string);
      return fetched.interface === this.managementInterface;
    }
    return false;
  }

  // Returns true if the rule being deleted would permit API access: destination
  // matches the OPNsense management IP and port matches the configured API port.
  private async checkRulePermitsApiAccess(
    tool: string,
    params: Record<string, unknown>,
    ruleFetcher?: RuleFetcher,
  ): Promise<boolean> {
    if (tool !== "firewall_delete_rule") return false;
    const uuid = params.uuid as string | undefined;
    if (!uuid || !ruleFetcher) return false;

    const rule = await ruleFetcher(uuid);
    const destMatchesIp =
      rule.destination_net === this.opnsenseIp ||
      rule.destination_net === "any";
    const portStr = String(this.apiPort);
    const portMatchesApi =
      rule.destination_port === portStr ||
      rule.destination_port === "any";
    return destMatchesIp && portMatchesApi;
  }

  private matchParamValues(rule: DenyListRule, params: Record<string, unknown>): boolean {
    for (const [key, allowedValues] of Object.entries(rule.match.params)) {
      const paramValue = params[key];
      if (typeof paramValue === "string" && allowedValues.includes(paramValue)) return true;
    }
    return false;
  }

  private checkBulkOperation(_tool: string, params: Record<string, unknown>): boolean {
    const now = Date.now();
    const iface = (params.interface as string) ?? "unknown";
    this.recentDeletes = this.recentDeletes.filter((r) => now - r.timestamp < this.BULK_WINDOW_MS);
    const recentCount = this.recentDeletes.filter((r) => r.interface === iface).length;
    this.recentDeletes.push({ timestamp: now, interface: iface });
    return recentCount >= this.BULK_THRESHOLD;
  }
}
