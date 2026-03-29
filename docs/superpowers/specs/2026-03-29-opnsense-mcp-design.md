# OPNsense MCP Server — Design Specification

## Overview

A Model Context Protocol server that gives Claude read-heavy, write-cautious access to an OPNsense 25.1 firewall via its REST API. The server acts as a firewall advisor and diagnostic tool, with carefully gated write operations protected by backup requirements, dry-run previews, and a permanent deny-list for lockout-critical operations.

**Repository**: `citizen-why/opnsense-mcp`
**License**: MIT (with attribution to vespo92/OPNSenseMCP as reference implementation)
**Reference**: vespo92/OPNSenseMCP v0.11.0 — used for API endpoint knowledge and patterns, not as a fork

## Problem

OPNsense is the central control point for a homelab (inter-VLAN routing, firewall rules, DHCP, DNS, VPN). Configuring it requires the web UI — there's no programmatic integration with a Claude-assisted workflow. The existing open-source MCP server (vespo92/OPNSenseMCP) covers the API surface but has critical security gaps: unrestricted SSH root shell, disabled TLS verification, shell injection vulnerabilities, no confirmation flow for destructive operations, no audit trail, and 16+ runtime dependencies.

## Architecture

### Transport & Process Model

Single-process stdio MCP server. No HTTP listener, no SSE, no database, no SSH.

```
Claude Code → stdio → MCP SDK → Tool Router → Classification Gate → Tool Handler → API Client → OPNsense
                                                      ↓
                                              Audit Logger (JSONL)
```

### Request Flow

1. Claude Code sends a tool call over stdin
2. MCP SDK deserializes and routes to the tool handler
3. The classification gate intercepts:
   a. Validates input via Zod schema
   b. Checks deny-list for lockout-protected operations
   c. For `write-safe`: creates config backup; backup failure = hard stop
   d. For `write-destructive`: if `confirm: true` not set, runs dry-run and returns preview; if set, creates backup then executes
   e. Logs the operation to audit JSONL
4. Tool handler calls the OPNsense API via Axios
5. Response returned to Claude over stdout

### Security Model

#### Credentials

API key and secret retrieved from macOS Keychain at startup via `security find-generic-password`. If retrieval fails, the server exits with a clear error pointing to setup docs.

```
Service name: opnsense-mcp
Account "api-key": the OPNsense API key
Account "api-secret": the OPNsense API secret
```

Setup command:
```bash
security add-generic-password -s opnsense-mcp -a api-key -w "YOUR_API_KEY"
security add-generic-password -s opnsense-mcp -a api-secret -w "YOUR_API_SECRET"
```

Credentials exist only in process memory after startup. No environment variables, no `.env` files.

#### TLS

Axios client configured with an `httpsAgent` that loads a CA certificate from a configurable path (default `~/.local/share/opnsense-mcp/ca.pem`). `rejectUnauthorized` is always `true` — there is no flag to disable it. Setup docs explain how to export the CA cert from OPNsense and where to place it.

#### Operation Classification

Every MCP tool is assigned one of four classifications:

| Classification | Side Effects | Pre-flight Requirements |
|---------------|-------------|------------------------|
| `read` | None | None |
| `analyze` | None (reads + filters/correlates) | None |
| `write-safe` | Additive, non-breaking | Config backup before execute |
| `write-destructive` | Can break connectivity | Dry-run preview + config backup + deny-list check |

The classification gate is a single middleware function in `src/security/classify.ts`. All tool calls pass through it — individual tool handlers never bypass it.

#### Deny-List (Lockout Protection)

A JSON config at `config/deny-list.json` defines permanently blocked operations. Evaluated before any write executes. First matching rule wins; the operation is rejected with a clear error referencing the rule ID and description.

**Permanently blocked operations:**
- Disable or delete the WAN interface
- Disable or delete the management interface / management subnet rules
- Delete rules that permit API access to OPNsense itself
- Modify the API user's own permissions or credentials
- Bulk-delete operations (>3 deletes to the same interface within 60 seconds)
- Any operation that would sever the API connection path from the workstation to OPNsense

**Condition types:**
- Static param matching (interface name = WAN)
- Runtime evaluation (`rule_permits_api_access` — fetches the rule and checks if it permits traffic from workstation subnet to OPNsense management IP on the API port)
- Rate-based (`bulk_operation` — tracks recent deletes per interface)

**Configuration dependency** — `config/default.json` must define:
```json
{
  "opnsense_host": "https://10.0.0.1",
  "management_interface": "LAN",
  "management_subnet": "10.0.0.0/24",
  "opnsense_ip": "10.0.0.1",
  "api_port": 443,
  "workstation_subnet": "10.0.0.0/24",
  "ca_cert_path": "~/.local/share/opnsense-mcp/ca.pem",
  "audit_log_path": "~/.local/share/opnsense-mcp/audit.jsonl",
  "backup_path": "~/.local/share/opnsense-mcp/backups",
  "api_timeout_ms": 30000,
  "max_pagination_rows": 1000
}
```

No override mechanism for the deny-list at runtime. To perform a blocked operation, edit `config/deny-list.json` and restart the server.

#### Input Validation

All tool parameters validated via Zod schemas in `src/security/validate.ts`. No raw string interpolation into API calls. Zod schemas serve as the MCP tool `inputSchema` definitions.

#### Audit Log

Append-only JSONL at the configured `audit_log_path`. Every tool call produces one entry:

```json
{
  "ts": "2026-03-29T14:32:01.123Z",
  "tool": "firewall_add_rule",
  "classification": "write-safe",
  "params": { "interface": "DMZ", "source": "10.0.6.0/24", "destination": "10.0.0.14", "protocol": "tcp", "port": "2049" },
  "denyListCheck": "pass",
  "backupId": "config-20260329-143201",
  "result": "success",
  "duration_ms": 342
}
```

Write-destructive dry-runs and confirms produce separate entries. Deny-list rejections log with `result: "denied"` and the blocking rule ID. No log rotation built in.

### API Client

`src/api/client.ts` — Axios instance:

- Base URL: `https://{host}/api`
- Auth: HTTP Basic (`apiKey:apiSecret`)
- TLS: `httpsAgent` with loaded CA cert, `rejectUnauthorized: true`
- Timeout: 30 seconds (configurable)
- Retry: single retry on 5xx or network error, 2-second delay. No retry on 4xx.
- Pagination: OPNsense `search*` endpoints accept `rowCount` and `current`. A `fetchAll()` helper pages through results with a configurable max (default 1000 rows).
- All responses typed via `src/api/types.ts`

## Tool Inventory

### Read Tools (12)

| Tool | Description | OPNsense Endpoint |
|------|-------------|-------------------|
| `firewall_list_rules` | List rules on an interface (or all), with filtering | `POST /firewall/filter/searchRule` |
| `firewall_get_rule` | Get a single rule by UUID | `GET /firewall/filter/getRule/{uuid}` |
| `dhcp_list_leases` | Active DHCP leases, filterable by subnet | `GET /dhcpv4/leases/searchLease` |
| `dhcp_list_static_maps` | Static DHCP mappings | `GET /dhcpv4/settings/searchStaticMap` |
| `dns_list_overrides` | Unbound host overrides | `GET /unbound/settings/searchHostOverride` |
| `dns_get_settings` | Unbound config (forwarding, DNSSEC) | `GET /unbound/settings/get` |
| `interfaces_list` | All interfaces with status, IPs, link state | `GET /interfaces/overview/list` |
| `interfaces_get_arp` | ARP table, filterable by interface/subnet | `GET /diagnostics/interface/getArp` |
| `diagnostics_routes` | Routing table | `GET /routes/routes/searchroute` |
| `system_firmware_info` | OPNsense version, pending updates | `GET /core/firmware/info` |
| `system_service_status` | Running services and their state | `GET /core/service/search` |
| `backup_list` | List existing config backups | `GET /core/backup/list` |

### Analyze Tools (3)

| Tool | Description | Approach |
|------|-------------|----------|
| `firewall_match_traffic` | "What rules affect traffic from X to Y on port Z?" | Fetches rules on relevant interfaces, filters by source/dest/port overlap, returns in evaluation order. Claude does the reasoning. |
| `firewall_audit` | "Show disabled rules, shadowed rules, potential issues" | Fetches all rules, flags disabled, duplicate, or overly-broad entries. Returns structured findings. |
| `interfaces_subnet_info` | "What interfaces/VLANs serve this IP range?" | Correlates interface IPs with a given subnet. |

The analyze tools are read-only.

### Export Tool (1)

| Tool | Classification | Description | Approach |
|------|---------------|-------------|----------|
| `opnsense_export_state` | read | Export all managed state as normalized JSON | Calls multiple read endpoints, normalizes into a documented schema. Used by homelab drift detection (citizen-why/homelab#8). | They call the same API endpoints as read tools but add filtering/correlation helpers from `src/advisor/filters.ts`. Claude's reasoning provides the actual analysis.

### Write-Safe Tools (4)

| Tool | Description | Endpoint | Pre-flight |
|------|-------------|----------|------------|
| `firewall_add_rule` | Add a new firewall rule | `POST /firewall/filter/addRule` + `POST /firewall/filter/apply` | Backup |
| `dhcp_add_static_map` | Add a static DHCP mapping | `POST /dhcpv4/settings/addStaticMap` + reconfigure | Backup |
| `dns_add_override` | Add a DNS host override | `POST /unbound/settings/addHostOverride` + reconfigure | Backup |
| `backup_create` | Create a config backup | `GET /core/backup/download/this` | None |

All write-safe tools (except `backup_create`) create a config backup before executing. Backup failure is a hard stop.

Write-safe tool responses include an `ansible_equivalent` field with a structured hint for codifying the change in the homelab Ansible repo.

### Write-Destructive Tools (4)

| Tool | Description | Endpoint | Pre-flight |
|------|-------------|----------|------------|
| `firewall_update_rule` | Modify an existing rule | `POST /firewall/filter/setRule/{uuid}` + apply | Dry-run + backup + deny-list |
| `firewall_delete_rule` | Delete a firewall rule | `POST /firewall/filter/delRule/{uuid}` + apply | Dry-run + backup + deny-list |
| `dhcp_delete_static_map` | Remove a static DHCP mapping | `POST /dhcpv4/settings/delStaticMap/{uuid}` | Dry-run + backup |
| `dns_delete_override` | Remove a DNS host override | `POST /unbound/settings/delHostOverride/{uuid}` | Dry-run + backup |

**Dry-run mechanics**: First call (without `confirm: true`) fetches the current state of the target object, returns it as a preview showing what will change/be deleted, and takes no action. Second call with `confirm: true` creates a backup and executes. Both calls are logged separately.

Write-destructive tool responses also include `ansible_equivalent` advisory output.

## Advisor Helpers

`src/advisor/filters.ts` provides lightweight helper functions:

- `matchSubnet(ruleSource, ruleDestination, querySubnet)` — checks if a rule's source/dest overlaps with a given subnet
- `matchPort(rulePort, queryPort, queryProtocol)` — checks if a rule covers a given port/protocol
- `filterRulesByTrafficPath(rules, source, destination, port, protocol)` — combines the above to narrow a rule list to those relevant to a specific traffic path
- `sortByEvaluationOrder(rules)` — sorts rules by interface evaluation order and sequence number

These helpers do pre-filtering so Claude receives relevant data rather than the full rule set. Claude performs the actual analysis and reasoning.

## Integration

### Claude Code Configuration

After build, add to `~/.claude/settings.json`:
```json
{
  "mcpServers": {
    "opnsense": {
      "command": "node",
      "args": ["/Users/citizeny/claude_home/opnsense-mcp/dist/index.js"]
    }
  }
}
```

### Homelab Drift Detection

The `opnsense_export_state` tool exports normalized JSON of all managed OPNsense state. A companion script in the homelab repo (citizen-why/homelab#8) will read Ansible vars, normalize to the same format, and diff. Claude orchestrates by calling both and presenting the drift report. The export format is documented in `docs/export-format.md`.

### Dependencies

Runtime:
- `@modelcontextprotocol/sdk` — MCP protocol
- `axios` — HTTP client
- `zod` — input validation

Dev:
- `typescript`
- `vitest`
- `tsx`
- `@types/node`

No Express, SSH2, Postgres, Redis, Drizzle, or cors.

## Build Phases

| Phase | Scope | Tools |
|-------|-------|-------|
| 1 | Scaffold + API client + TLS + Keychain auth + audit logger + classification gate + deny-list | `firewall_list_rules` |
| 2 | All remaining read tools | 11 read tools |
| 3 | Analyze tools + export tool + advisor helpers | `firewall_match_traffic`, `firewall_audit`, `interfaces_subnet_info`, `opnsense_export_state` |
| 4 | Write-safe tools with backup gates + ansible advisory output | `firewall_add_rule`, `dhcp_add_static_map`, `dns_add_override`, `backup_create` |
| 5 | Write-destructive tools with dry-run + deny-list enforcement | `firewall_update_rule`, `firewall_delete_rule`, `dhcp_delete_static_map`, `dns_delete_override` |

## Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| OPNsense 25.1 API endpoints differ from reference project | Handle missing endpoints with clear error messages; document verified endpoints |
| API key permissions insufficient for some tools | Document minimum required permission set per tool in `docs/api-permissions.md` |
| Large rule sets cause timeouts | Pagination with configurable max rows; 30-second timeout with single retry |
| Backup-before-write fails | Hard stop — never proceed without successful backup |
| Self-signed TLS certs | Document CA cert export from OPNsense; trust specific CA, never disable verification |
| Accidental lockout | Deny-list with runtime evaluation; no override mechanism |

## Out of Scope (v1)

- VPN management (WireGuard, OpenVPN, IPsec)
- NAT / port forwarding rules
- ACME / certificate management
- Service start/stop/restart
- Config restore (list only, no restore without future design work)
- Monit / monitoring integration
- Multi-firewall support
- Log rotation
