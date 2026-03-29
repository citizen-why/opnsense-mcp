# opnsense-mcp

MCP server for OPNsense firewall management. Provides Claude with read-heavy, write-cautious access to OPNsense 25.1 via its REST API.

Built as a hardened alternative to [vespo92/OPNSenseMCP](https://github.com/vespo92/OPNSenseMCP), with:
- API-only (no SSH, no config.xml manipulation)
- TLS verification always enabled
- macOS Keychain credentials (no .env files)
- Operation classification with backup gates and dry-run previews
- Deny-list lockout protection
- Audit logging

## Setup

See [docs/setup.md](docs/setup.md) for full instructions.

## License

MIT — see [LICENSE](LICENSE).
