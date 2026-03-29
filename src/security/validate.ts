// src/security/validate.ts
import { z } from "zod";

const uuid = z.string().min(1);
const optionalString = z.string().optional();
const confirm = z.boolean().optional();

export const schemas = {
  // Read tools
  firewall_list_rules: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  firewall_get_rule: z.object({ uuid }),

  dhcp_list_leases: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  dhcp_list_static_maps: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  dns_list_overrides: z.object({ search: z.string().optional() }),

  dns_get_settings: z.object({}),

  interfaces_list: z.object({}),

  interfaces_get_arp: z.object({
    interface: z.string().optional(),
    ip: z.string().optional(),
  }),

  diagnostics_routes: z.object({ search: z.string().optional() }),

  system_firmware_info: z.object({}),

  system_service_status: z.object({ search: z.string().optional() }),

  backup_list: z.object({}),

  // Analyze tools
  firewall_match_traffic: z.object({
    source: z.string(),
    destination: z.string(),
    port: z.string().optional(),
    protocol: z.enum(["tcp", "udp", "icmp", "any"]).optional(),
  }),

  firewall_audit: z.object({ interface: z.string().optional() }),

  interfaces_subnet_info: z.object({ subnet: z.string() }),

  // Export
  opnsense_export_state: z.object({}),

  // Write-safe tools
  firewall_add_rule: z.object({
    action: z.enum(["pass", "block", "reject"]),
    interface: z.string(),
    direction: z.enum(["in", "out"]),
    ipprotocol: z.enum(["inet", "inet6", "inet46"]).default("inet"),
    protocol: z.string(),
    source_net: optionalString,
    source_port: optionalString,
    destination_net: optionalString,
    destination_port: optionalString,
    gateway: optionalString,
    log: z.boolean().default(false),
    description: optionalString,
    enabled: z.boolean().default(true),
  }),

  dhcp_add_static_map: z.object({
    interface: z.string(),
    mac: z.string(),
    ipaddr: z.string(),
    hostname: optionalString,
    description: optionalString,
  }),

  dns_add_override: z.object({
    hostname: z.string(),
    domain: z.string(),
    server: z.string(),
    description: optionalString,
    enabled: z.boolean().default(true),
  }),

  backup_create: z.object({}),

  // Write-destructive tools
  firewall_update_rule: z.object({
    uuid,
    action: z.enum(["pass", "block", "reject"]).optional(),
    interface: z.string().optional(),
    direction: z.enum(["in", "out"]).optional(),
    protocol: z.string().optional(),
    source_net: optionalString,
    source_port: optionalString,
    destination_net: optionalString,
    destination_port: optionalString,
    gateway: optionalString,
    log: z.boolean().optional(),
    description: optionalString,
    enabled: z.boolean().optional(),
    confirm,
  }),

  firewall_delete_rule: z.object({ uuid, confirm }),

  dhcp_delete_static_map: z.object({ uuid, confirm }),

  dns_delete_override: z.object({ uuid, confirm }),
} as const;

export type ToolName = keyof typeof schemas;
