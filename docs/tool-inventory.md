# Tool Inventory

## Read Tools

| Tool | Description | Parameters |
|---|---|---|
| `firewall_list_rules` | List firewall rules | `interface?`, `search?` |
| `firewall_get_rule` | Get rule by UUID | `uuid` |
| `dhcp_list_leases` | List DHCP leases | `interface?`, `search?` |
| `dhcp_list_static_maps` | List static DHCP maps | `interface?`, `search?` |
| `dns_list_overrides` | List DNS host overrides | `search?` |
| `dns_get_settings` | Get Unbound settings | — |
| `interfaces_list` | List all interfaces | — |
| `interfaces_get_arp` | Get ARP table | `interface?`, `ip?` |
| `diagnostics_routes` | Show routing table | `search?` |
| `system_firmware_info` | Get firmware version | — |
| `system_service_status` | List services | `search?` |
| `backup_list` | List config backups | — |

## Analyze Tools

| Tool | Description | Parameters |
|---|---|---|
| `firewall_match_traffic` | Find rules affecting a traffic path | `source`, `destination`, `port?`, `protocol?` |
| `firewall_audit` | Audit rules for issues | `interface?` |
| `interfaces_subnet_info` | Find interfaces for a subnet | `subnet` |

## Export Tool

| Tool | Description | Parameters |
|---|---|---|
| `opnsense_export_state` | Export all state as JSON | — |

## Write-Safe Tools

All write-safe tools create a config backup before executing. Backup failure aborts the operation.

| Tool | Description | Parameters |
|---|---|---|
| `firewall_add_rule` | Add a firewall rule | `action`, `interface`, `direction`, `protocol`, `source_net?`, `destination_net?`, `destination_port?`, `description?`, ... |
| `dhcp_add_static_map` | Add DHCP static mapping | `interface`, `mac`, `ipaddr`, `hostname?`, `description?` |
| `dns_add_override` | Add DNS host override | `hostname`, `domain`, `server`, `description?` |
| `backup_create` | Create config backup | — |

## Write-Destructive Tools

Write-destructive tools require two calls: first without `confirm` (returns dry-run preview), then with `confirm: true` (executes after backup).

| Tool | Description | Parameters |
|---|---|---|
| `firewall_update_rule` | Modify existing rule | `uuid`, `confirm?`, plus any rule fields to change |
| `firewall_delete_rule` | Delete a rule | `uuid`, `confirm?` |
| `dhcp_delete_static_map` | Delete static mapping | `uuid`, `confirm?` |
| `dns_delete_override` | Delete DNS override | `uuid`, `confirm?` |

## Operation Classification

| Classification | Side Effects | Pre-flight |
|---|---|---|
| `read` | None | None |
| `analyze` | None | None |
| `write-safe` | Additive | Backup |
| `write-destructive` | Can break connectivity | Deny-list + dry-run + backup |

## Examples

### List firewall rules on DMZ
```json
{ "name": "firewall_list_rules", "arguments": { "interface": "DMZ" } }
```

### Check what rules affect NFS traffic
```json
{ "name": "firewall_match_traffic", "arguments": { "source": "10.0.6.0/24", "destination": "10.0.0.14", "port": "2049", "protocol": "tcp" } }
```

### Add a firewall rule (with backup)
```json
{ "name": "firewall_add_rule", "arguments": { "action": "pass", "interface": "DMZ", "direction": "in", "protocol": "tcp", "source_net": "10.0.6.0/24", "destination_net": "10.0.0.14", "destination_port": "2049", "description": "Allow NFS from DMZ to TrueNAS" } }
```

### Delete a rule (dry-run first)
```json
{ "name": "firewall_delete_rule", "arguments": { "uuid": "abc-123" } }
```
Response: preview of what will be deleted.

```json
{ "name": "firewall_delete_rule", "arguments": { "uuid": "abc-123", "confirm": true } }
```
Response: rule deleted, backup created.
