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

interface DeleteRecord {
  timestamp: number;
  interface: string;
}

export class DenyList {
  private rules: DenyListRule[];
  private managementInterface: string;
  private recentDeletes: DeleteRecord[] = [];
  private readonly BULK_THRESHOLD = 3;
  private readonly BULK_WINDOW_MS = 60_000;

  constructor(
    config: DenyListConfig,
    appConfig: Pick<AppConfig, "management_interface" | "management_subnet" | "opnsense_ip" | "api_port" | "workstation_subnet">,
  ) {
    this.rules = config.rules;
    this.managementInterface = appConfig.management_interface;
  }

  static fromFile(
    path: string,
    appConfig: Pick<AppConfig, "management_interface" | "management_subnet" | "opnsense_ip" | "api_port" | "workstation_subnet">,
  ): DenyList {
    const raw = JSON.parse(readFileSync(path, "utf-8"));
    return new DenyList(raw as DenyListConfig, appConfig);
  }

  check(tool: string, params: Record<string, unknown>): DenyCheckResult {
    for (const rule of this.rules) {
      if (!rule.match.tools.includes(tool)) continue;
      if (this.evaluateCondition(rule, tool, params)) {
        return { denied: true, ruleId: rule.id, description: rule.description };
      }
    }
    return { denied: false };
  }

  private evaluateCondition(rule: DenyListRule, tool: string, params: Record<string, unknown>): boolean {
    switch (rule.condition) {
      case "interface_is_wan":
        return this.matchParamValues(rule, params);
      case "interface_is_management": {
        const iface = params.interface as string | undefined;
        return iface === this.managementInterface;
      }
      case "rule_permits_api_access":
        return false; // Handled by classification gate with API client access
      case "bulk_operation":
        return this.checkBulkOperation(tool, params);
      default:
        return this.matchParamValues(rule, params);
    }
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
