import type { OPNsenseClient } from "../api/client.js";
import type { ToolDefinition, Classification } from "../security/classify.js";
import { schemas, type ToolName } from "../security/validate.js";
import { makeFirewallListRules, makeFirewallGetRule, makeFirewallMatchTraffic, makeFirewallAudit, makeFirewallAddRule, makeFirewallDeleteRule, makeFirewallDeleteRuleDryRun, makeFirewallUpdateRule, makeFirewallUpdateRuleDryRun } from "./firewall.js";
import { makeDhcpListLeases, makeDhcpListStaticMaps, makeDhcpAddStaticMap, makeDhcpDeleteStaticMap, makeDhcpDeleteStaticMapDryRun } from "./dhcp.js";
import { makeDnsListOverrides, makeDnsGetSettings, makeDnsAddOverride, makeDnsDeleteOverride, makeDnsDeleteOverrideDryRun } from "./dns.js";
import { makeInterfacesList, makeInterfacesGetArp, makeInterfacesSubnetInfo } from "./interfaces.js";
import { makeDiagnosticsRoutes } from "./diagnostics.js";
import { makeSystemFirmwareInfo, makeSystemServiceStatus } from "./system.js";
import { makeBackupList, makeBackupCreate } from "./backup.js";
import { makeExportState } from "./export.js";

interface ToolRegistryEntry {
  classification: Classification;
  description: string;
  factory: (client: OPNsenseClient) => (params: Record<string, unknown>) => Promise<unknown>;
  dryRunFactory?: (client: OPNsenseClient) => (params: Record<string, unknown>) => Promise<unknown>;
}

const registry: Record<string, ToolRegistryEntry> = {
  firewall_list_rules: {
    classification: "read",
    description: "List firewall rules, optionally filtered by interface",
    factory: (client) => makeFirewallListRules(client),
  },
  firewall_get_rule: {
    classification: "read",
    description: "Get a single firewall rule by UUID",
    factory: (client) => makeFirewallGetRule(client),
  },
  dhcp_list_leases: {
    classification: "read",
    description: "List active DHCP leases, optionally filtered by interface",
    factory: (client) => makeDhcpListLeases(client),
  },
  dhcp_list_static_maps: {
    classification: "read",
    description: "List static DHCP mappings, optionally filtered by interface",
    factory: (client) => makeDhcpListStaticMaps(client),
  },
  dns_list_overrides: {
    classification: "read",
    description: "List DNS host overrides in Unbound, with optional text search",
    factory: (client) => makeDnsListOverrides(client),
  },
  dns_get_settings: {
    classification: "read",
    description: "Get Unbound DNS settings (forwarding, DNSSEC status)",
    factory: (client) => makeDnsGetSettings(client),
  },
  interfaces_list: {
    classification: "read",
    description: "List all network interfaces with status, IPs, and link state",
    factory: (client) => makeInterfacesList(client),
  },
  interfaces_get_arp: {
    classification: "read",
    description: "Get ARP table entries, optionally filtered by interface or IP",
    factory: (client) => makeInterfacesGetArp(client),
  },
  diagnostics_routes: {
    classification: "read",
    description: "Show the routing table, with optional text search",
    factory: (client) => makeDiagnosticsRoutes(client),
  },
  system_firmware_info: {
    classification: "read",
    description: "Get OPNsense firmware version, architecture, and pending updates",
    factory: (client) => makeSystemFirmwareInfo(client),
  },
  system_service_status: {
    classification: "read",
    description: "List running services and their status, with optional search",
    factory: (client) => makeSystemServiceStatus(client),
  },
  backup_list: {
    classification: "read",
    description: "List existing configuration backups",
    factory: (client) => makeBackupList(client),
  },
  backup_create: {
    classification: "write-safe",
    description: "Create a configuration backup",
    factory: (client) => makeBackupCreate(client),
  },
  dhcp_add_static_map: {
    classification: "write-safe",
    description: "Add a static DHCP mapping (creates backup before applying)",
    factory: (client) => makeDhcpAddStaticMap(client),
  },
  dns_add_override: {
    classification: "write-safe",
    description: "Add a DNS host override in Unbound (creates backup before applying)",
    factory: (client) => makeDnsAddOverride(client),
  },
  firewall_add_rule: {
    classification: "write-safe",
    description: "Add a new firewall rule (creates backup before applying)",
    factory: (client) => makeFirewallAddRule(client),
  },
  dhcp_delete_static_map: {
    classification: "write-destructive",
    description: "Delete a DHCP static mapping (dry-run preview without confirm, backup + execute with confirm: true)",
    factory: (client) => makeDhcpDeleteStaticMap(client),
    dryRunFactory: (client) => makeDhcpDeleteStaticMapDryRun(client),
  },
  dns_delete_override: {
    classification: "write-destructive",
    description: "Delete a DNS host override (dry-run preview without confirm, backup + execute with confirm: true)",
    factory: (client) => makeDnsDeleteOverride(client),
    dryRunFactory: (client) => makeDnsDeleteOverrideDryRun(client),
  },
  firewall_update_rule: {
    classification: "write-destructive",
    description: "Update an existing firewall rule (dry-run preview without confirm, backup + execute with confirm: true)",
    factory: (client) => makeFirewallUpdateRule(client),
    dryRunFactory: (client) => makeFirewallUpdateRuleDryRun(client),
  },
  firewall_delete_rule: {
    classification: "write-destructive",
    description: "Delete a firewall rule (dry-run preview without confirm, backup + execute with confirm: true)",
    factory: (client) => makeFirewallDeleteRule(client),
    dryRunFactory: (client) => makeFirewallDeleteRuleDryRun(client),
  },
  firewall_match_traffic: {
    classification: "analyze",
    description: "Find firewall rules that would affect traffic between a source and destination (with optional port/protocol)",
    factory: (client) => makeFirewallMatchTraffic(client),
  },
  firewall_audit: {
    classification: "analyze",
    description: "Audit firewall rules for disabled rules, overly broad rules, and potential issues",
    factory: (client) => makeFirewallAudit(client),
  },
  interfaces_subnet_info: {
    classification: "analyze",
    description: "Find which interfaces/VLANs serve a given IP range",
    factory: (client) => makeInterfacesSubnetInfo(client),
  },
  opnsense_export_state: {
    classification: "read",
    description: "Export all managed OPNsense state as normalized JSON (for drift detection)",
    factory: (client) => makeExportState(client),
  },
};

export function buildTools(client: OPNsenseClient): Map<string, ToolDefinition> {
  const tools = new Map<string, ToolDefinition>();
  for (const [name, entry] of Object.entries(registry)) {
    tools.set(name, {
      name,
      classification: entry.classification,
      handler: entry.factory(client),
      dryRunHandler: entry.dryRunFactory?.(client),
    });
  }
  return tools;
}

export function getToolSchemas(): Array<{ name: string; description: string; inputSchema: Record<string, unknown> }> {
  return Object.entries(registry).map(([name, entry]) => ({
    name,
    description: entry.description,
    inputSchema: zodToJsonSchema(schemas[name as ToolName]),
  }));
}

// Minimal Zod-to-JSON-Schema converter for MCP tool registration
function zodToJsonSchema(schema: unknown): Record<string, unknown> {
  const def = (schema as { _def: { typeName: string; shape?: () => Record<string, unknown>; [key: string]: unknown } })._def;

  if (def.typeName === "ZodObject") {
    const shape = def.shape!() as Record<string, unknown>;
    const properties: Record<string, unknown> = {};
    const required: string[] = [];
    for (const [key, value] of Object.entries(shape)) {
      properties[key] = zodToJsonSchema(value);
      const valDef = (value as { _def: { typeName: string } })._def;
      if (valDef.typeName !== "ZodOptional" && valDef.typeName !== "ZodDefault") {
        required.push(key);
      }
    }
    return { type: "object", properties, ...(required.length > 0 ? { required } : {}) };
  }
  if (def.typeName === "ZodString") return { type: "string" };
  if (def.typeName === "ZodNumber") return { type: "number" };
  if (def.typeName === "ZodBoolean") return { type: "boolean" };
  if (def.typeName === "ZodEnum") return { type: "string", enum: (def as unknown as { values: string[] }).values };
  if (def.typeName === "ZodOptional") return zodToJsonSchema((def as unknown as { innerType: unknown }).innerType);
  if (def.typeName === "ZodDefault") {
    const inner = zodToJsonSchema((def as unknown as { innerType: unknown }).innerType);
    return { ...inner, default: (def as unknown as { defaultValue: () => unknown }).defaultValue() };
  }
  return { type: "string" };
}
