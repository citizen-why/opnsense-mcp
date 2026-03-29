# OPNsense MCP Server

## What This Is

MCP server providing Claude with read-heavy, write-cautious access to an OPNsense 25.1 firewall via its REST API. Stdio transport only.

## Quick Reference

- **Build:** `npm run build`
- **Dev:** `npm run dev` (requires Keychain creds and CA cert)
- **Test:** `npm test`
- **Lint:** `npx tsc --noEmit`

## Architecture

Single-process stdio server. Every tool call passes through a classification gate (`src/security/classify.ts`) that enforces:
- Input validation (Zod schemas in `src/security/validate.ts`)
- Deny-list lockout protection (`src/security/deny-list.ts`, config in `config/deny-list.json`)
- Backup-before-write (write-safe and write-destructive)
- Dry-run preview (write-destructive without `confirm: true`)
- Audit logging (`src/security/audit.ts`)

## Key Files

- `src/index.ts` — entry point, wires everything together
- `src/api/client.ts` — Axios client with TLS verification
- `src/tools/` — one file per tool category (firewall, dhcp, dns, etc.)
- `src/security/` — classification gate, deny-list, audit, validation, keychain
- `config/default.json` — host, subnets, timeouts, paths
- `config/deny-list.json` — lockout protection rules (never bypass these)

## Testing

Tests use Vitest. API tests mock the OPNsense client — no live firewall needed for unit tests.

```bash
npm test                          # all tests
npx vitest run tests/security/   # security tests only
```

## Adding a New Tool

1. Add handler factory to the appropriate file in `src/tools/`
2. Add Zod schema to `src/security/validate.ts`
3. Add registry entry to `src/tools/index.ts` with classification
4. Write tests
5. If write-destructive: add `dryRunFactory` to registry entry
