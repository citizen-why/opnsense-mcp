# Export Format Schema

The `opnsense_export_state` tool returns a normalized snapshot of all managed OPNsense state. This schema is used by the homelab drift detection companion (citizen-why/homelab#8).

## Schema Version: 1

```json
{
  "exported_at": "ISO 8601 timestamp",
  "schema_version": 1,
  "firewall_rules": [
    {
      "uuid": "string",
      "enabled": "0|1",
      "sequence": "string",
      "action": "pass|block|reject",
      "interface": "string",
      "direction": "in|out",
      "protocol": "string",
      "source_net": "string (CIDR or 'any')",
      "destination_net": "string (CIDR or 'any')",
      "destination_port": "string (port, range, or empty)",
      "description": "string"
    }
  ],
  "dhcp_static_maps": [
    {
      "uuid": "string",
      "mac": "string",
      "ipaddr": "string",
      "hostname": "string",
      "interface": "string"
    }
  ],
  "dns_overrides": [
    {
      "uuid": "string",
      "enabled": "0|1",
      "hostname": "string",
      "domain": "string",
      "server": "string (IP address)"
    }
  ],
  "interfaces": [
    {
      "identifier": "string",
      "description": "string",
      "device": "string",
      "enabled": "boolean",
      "status": "string",
      "ipv4": [{ "ipaddr": "string", "subnetbits": "string" }],
      "ipv6": [{ "ipaddr": "string", "subnetbits": "string" }]
    }
  ],
  "dns_settings": {
    "unbound": {
      "general": {
        "enabled": "0|1",
        "dnssec": "0|1",
        "port": "string"
      }
    }
  }
}
```

## Versioning

The `schema_version` field tracks breaking changes to the export format. The homelab drift detection companion should check this field and report an error if it encounters an unrecognized version.

## Usage

Call from Claude Code:
```
Use the opnsense_export_state tool to get a full snapshot of the firewall state.
```

The output can be piped to the homelab drift detection script (once built — see citizen-why/homelab#8).
