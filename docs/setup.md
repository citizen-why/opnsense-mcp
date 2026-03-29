# OPNsense MCP Server Setup

## Prerequisites

- Node.js 22+
- macOS (for Keychain credential storage)
- OPNsense 25.1 with API access enabled

## 1. Create an OPNsense API User

1. Log into OPNsense web UI
2. Navigate to **System > Access > Users**
3. Create a new user (e.g., `mcp-api`)
4. Under **API keys**, click **+** to generate a key/secret pair
5. Save the key and secret — you'll need them in step 3

### API Permissions

The API user needs these permission groups at minimum:

| Tool Category | Required Permission Group |
|---|---|
| Firewall rules | `Firewall: Filter: read, edit` |
| DHCP leases/maps | `Services: DHCPv4: read, edit` |
| DNS overrides | `Services: Unbound DNS: read, edit` |
| Interfaces/ARP | `Interfaces: read` + `Diagnostics: Interface` |
| Routes | `System: Routes: read` |
| Firmware info | `Firmware: read` |
| Services | `System: Service: read` |
| Backups | `System: Configuration: read, backup` |

For read-only usage, grant only the `read` permissions. Add `edit` permissions only if you plan to use write tools.

## 2. Export the CA Certificate

OPNsense uses a self-signed certificate by default. Export the CA cert so the MCP server can verify TLS:

1. In OPNsense, go to **System > Trust > Authorities**
2. Click the export icon next to the internal CA
3. Save as `ca.pem`
4. Place it at `~/.local/share/opnsense-mcp/ca.pem`:

```bash
mkdir -p ~/.local/share/opnsense-mcp
cp /path/to/downloaded/ca.pem ~/.local/share/opnsense-mcp/ca.pem
```

## 3. Store Credentials in macOS Keychain

```bash
security add-generic-password -s opnsense-mcp -a api-key -w "YOUR_API_KEY_HERE"
security add-generic-password -s opnsense-mcp -a api-secret -w "YOUR_API_SECRET_HERE"
```

To verify they were stored:
```bash
security find-generic-password -s opnsense-mcp -a api-key -w
security find-generic-password -s opnsense-mcp -a api-secret -w
```

## 4. Configure the Server

Edit `config/default.json` to match your network:

```json
{
  "opnsense_host": "https://YOUR_OPNSENSE_IP",
  "management_interface": "LAN",
  "management_subnet": "YOUR_MANAGEMENT_SUBNET/CIDR",
  "opnsense_ip": "YOUR_OPNSENSE_IP",
  "api_port": 443,
  "workstation_subnet": "YOUR_WORKSTATION_SUBNET/CIDR"
}
```

## 5. Build and Test

```bash
cd ~/claude_home/opnsense-mcp
npm install
npm run build
npm test
```

## 6. Add to Claude Code

Add to `~/.claude/settings.json` under `mcpServers`:

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "node",
      "args": ["/Users/YOUR_USERNAME/claude_home/opnsense-mcp/dist/index.js"]
    }
  }
}
```

## Troubleshooting

- **"Keychain credential not found"** — Run the `security add-generic-password` commands from step 3
- **"CA certificate not found"** — Ensure `~/.local/share/opnsense-mcp/ca.pem` exists
- **TLS errors** — Verify you exported the correct CA from OPNsense, not a server cert
- **401 Unauthorized** — Check API key/secret are correct and the user has required permissions
- **Connection timeout** — Verify `opnsense_host` in config matches your firewall's management IP
