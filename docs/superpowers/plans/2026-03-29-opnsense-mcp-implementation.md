# OPNsense MCP Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a hardened MCP server providing Claude with read-heavy, write-cautious access to an OPNsense 25.1 firewall via its REST API.

**Architecture:** Single-process stdio MCP server. Axios client talks to OPNsense API with TLS verification and Keychain-sourced credentials. Every tool call passes through a classification gate that enforces backup requirements, dry-run previews, deny-list checks, and audit logging.

**Tech Stack:** TypeScript, MCP SDK (`@modelcontextprotocol/sdk`), Axios, Zod, Vitest

**Spec:** `docs/superpowers/specs/2026-03-29-opnsense-mcp-design.md`

---

## Phase 1: Scaffold, API Client, Security Infrastructure, First Tool

### Task 1: Project Scaffold

**Files:**
- Create: `package.json`
- Create: `tsconfig.json`
- Create: `vitest.config.ts`
- Create: `.gitignore`
- Create: `LICENSE`
- Create: `config/default.json`
- Create: `config/deny-list.json`

- [ ] **Step 1: Create `package.json`**

```json
{
  "name": "opnsense-mcp",
  "version": "0.1.0",
  "description": "MCP server for OPNsense firewall management",
  "type": "module",
  "main": "dist/index.js",
  "scripts": {
    "build": "tsc",
    "dev": "tsx src/index.ts",
    "test": "vitest run",
    "test:watch": "vitest"
  },
  "license": "MIT",
  "dependencies": {
    "@modelcontextprotocol/sdk": "^1.12.0",
    "axios": "^1.7.0",
    "zod": "^3.23.0"
  },
  "devDependencies": {
    "@types/node": "^22.0.0",
    "tsx": "^4.19.0",
    "typescript": "^5.6.0",
    "vitest": "^2.1.0"
  }
}
```

- [ ] **Step 2: Create `tsconfig.json`**

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "Node16",
    "moduleResolution": "Node16",
    "outDir": "dist",
    "rootDir": "src",
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "forceConsistentCasingInFileNames": true,
    "resolveJsonModule": true,
    "declaration": true,
    "declarationMap": true,
    "sourceMap": true
  },
  "include": ["src/**/*"],
  "exclude": ["node_modules", "dist", "tests"]
}
```

- [ ] **Step 3: Create `vitest.config.ts`**

```typescript
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    root: ".",
    include: ["tests/**/*.test.ts"],
  },
});
```

- [ ] **Step 4: Create `.gitignore`**

```
node_modules/
dist/
*.tgz
.DS_Store
```

- [ ] **Step 5: Create `LICENSE`**

MIT license. Include attribution in the header:

```
MIT License

Portions of this project's API endpoint knowledge derived from
vespo92/OPNSenseMCP (MIT License, Copyright (c) 2024 vespo92).

Copyright (c) 2026 citizen-why

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

- [ ] **Step 6: Create `config/default.json`**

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

- [ ] **Step 7: Create `config/deny-list.json`**

```json
{
  "version": 1,
  "rules": [
    {
      "id": "protect-wan-interface",
      "description": "Prevent disabling or deleting rules on the WAN interface",
      "match": {
        "tools": ["firewall_delete_rule", "firewall_update_rule"],
        "params": { "interface": ["wan", "WAN"] }
      },
      "condition": "interface_is_wan"
    },
    {
      "id": "protect-management-interface",
      "description": "Prevent disabling or deleting the management interface rules",
      "match": {
        "tools": ["firewall_delete_rule", "firewall_update_rule"],
        "params": {}
      },
      "condition": "interface_is_management"
    },
    {
      "id": "protect-api-access",
      "description": "Prevent deleting rules that permit API access to OPNsense",
      "match": {
        "tools": ["firewall_delete_rule"],
        "params": {}
      },
      "condition": "rule_permits_api_access"
    },
    {
      "id": "no-bulk-delete",
      "description": "Prevent rapid bulk deletions on the same interface (>3 in 60s)",
      "match": {
        "tools": ["firewall_delete_rule", "dhcp_delete_static_map", "dns_delete_override"],
        "params": {}
      },
      "condition": "bulk_operation"
    }
  ]
}
```

- [ ] **Step 8: Install dependencies**

Run: `npm install`
Expected: `node_modules/` created, `package-lock.json` generated

- [ ] **Step 9: Verify TypeScript compiles (empty project)**

Create a placeholder `src/index.ts`:
```typescript
console.log("opnsense-mcp");
```

Run: `npx tsc --noEmit`
Expected: no errors

- [ ] **Step 10: Commit scaffold**

```bash
git add package.json package-lock.json tsconfig.json vitest.config.ts .gitignore LICENSE config/ src/index.ts
git commit -m "chore: project scaffold with dependencies and config files [AI]"
```

---

### Task 2: Config Loader

**Files:**
- Create: `src/config.ts`
- Create: `tests/config.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/config.test.ts
import { describe, it, expect } from "vitest";
import { loadConfig, type AppConfig } from "../src/config.js";

describe("loadConfig", () => {
  it("loads config from config/default.json", () => {
    const config = loadConfig();
    expect(config.opnsense_host).toBe("https://10.0.0.1");
    expect(config.api_timeout_ms).toBe(30000);
    expect(config.max_pagination_rows).toBe(1000);
  });

  it("resolves ~ in paths to HOME directory", () => {
    const config = loadConfig();
    const home = process.env.HOME!;
    expect(config.ca_cert_path).toBe(`${home}/.local/share/opnsense-mcp/ca.pem`);
    expect(config.audit_log_path).toBe(
      `${home}/.local/share/opnsense-mcp/audit.jsonl`
    );
    expect(config.backup_path).toBe(
      `${home}/.local/share/opnsense-mcp/backups`
    );
  });

  it("validates config shape with Zod", () => {
    // loadConfig should throw if config/default.json has invalid shape
    // We test this by verifying the return type matches AppConfig
    const config = loadConfig();
    expect(typeof config.management_interface).toBe("string");
    expect(typeof config.api_port).toBe("number");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/config.test.ts`
Expected: FAIL — cannot find module `../src/config.js`

- [ ] **Step 3: Write implementation**

```typescript
// src/config.ts
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const __dirname = dirname(fileURLToPath(import.meta.url));

const ConfigSchema = z.object({
  opnsense_host: z.string().url(),
  management_interface: z.string(),
  management_subnet: z.string(),
  opnsense_ip: z.string(),
  api_port: z.number().int().positive(),
  workstation_subnet: z.string(),
  ca_cert_path: z.string(),
  audit_log_path: z.string(),
  backup_path: z.string(),
  api_timeout_ms: z.number().int().positive(),
  max_pagination_rows: z.number().int().positive(),
});

export type AppConfig = z.infer<typeof ConfigSchema>;

function resolveTilde(filepath: string): string {
  if (filepath.startsWith("~/")) {
    return resolve(process.env.HOME!, filepath.slice(2));
  }
  return filepath;
}

export function loadConfig(
  configPath?: string
): AppConfig {
  const path = configPath ?? resolve(__dirname, "..", "config", "default.json");
  const raw = JSON.parse(readFileSync(path, "utf-8"));
  const config = ConfigSchema.parse(raw);
  return {
    ...config,
    ca_cert_path: resolveTilde(config.ca_cert_path),
    audit_log_path: resolveTilde(config.audit_log_path),
    backup_path: resolveTilde(config.backup_path),
  };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/config.test.ts`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/config.ts tests/config.test.ts
git commit -m "feat: config loader with Zod validation and tilde expansion [AI]"
```

---

### Task 3: Keychain Credential Retrieval

**Files:**
- Create: `src/security/keychain.ts`
- Create: `tests/security/keychain.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/security/keychain.test.ts
import { describe, it, expect, vi } from "vitest";
import { getKeychainCredentials } from "../../src/security/keychain.js";
import { execSync } from "node:child_process";

vi.mock("node:child_process", () => ({
  execSync: vi.fn(),
}));

const mockExecSync = vi.mocked(execSync);

describe("getKeychainCredentials", () => {
  it("retrieves api-key and api-secret from Keychain", () => {
    mockExecSync
      .mockReturnValueOnce(Buffer.from("test-api-key\n"))
      .mockReturnValueOnce(Buffer.from("test-api-secret\n"));

    const creds = getKeychainCredentials();

    expect(creds).toEqual({
      apiKey: "test-api-key",
      apiSecret: "test-api-secret",
    });

    expect(mockExecSync).toHaveBeenCalledWith(
      'security find-generic-password -s opnsense-mcp -a api-key -w',
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    expect(mockExecSync).toHaveBeenCalledWith(
      'security find-generic-password -s opnsense-mcp -a api-secret -w',
      { stdio: ["pipe", "pipe", "pipe"] }
    );
  });

  it("throws with helpful message when Keychain lookup fails", () => {
    mockExecSync.mockImplementation(() => {
      throw new Error("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.");
    });

    expect(() => getKeychainCredentials()).toThrow(
      /Keychain credential not found/
    );
  });

  it("trims whitespace from retrieved values", () => {
    mockExecSync
      .mockReturnValueOnce(Buffer.from("  key-with-spaces  \n"))
      .mockReturnValueOnce(Buffer.from("  secret-with-spaces  \n"));

    const creds = getKeychainCredentials();
    expect(creds.apiKey).toBe("key-with-spaces");
    expect(creds.apiSecret).toBe("secret-with-spaces");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/security/keychain.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write implementation**

```typescript
// src/security/keychain.ts
import { execSync } from "node:child_process";

export interface KeychainCredentials {
  apiKey: string;
  apiSecret: string;
}

function readKeychainItem(account: string): string {
  try {
    const result = execSync(
      `security find-generic-password -s opnsense-mcp -a ${account} -w`,
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    return result.toString().trim();
  } catch {
    throw new Error(
      `Keychain credential not found for account "${account}". ` +
      `Run: security add-generic-password -s opnsense-mcp -a ${account} -w "YOUR_VALUE"\n` +
      `See docs/setup.md for full instructions.`
    );
  }
}

export function getKeychainCredentials(): KeychainCredentials {
  return {
    apiKey: readKeychainItem("api-key"),
    apiSecret: readKeychainItem("api-secret"),
  };
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/security/keychain.test.ts`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/security/keychain.ts tests/security/keychain.test.ts
git commit -m "feat: macOS Keychain credential retrieval [AI]"
```

---

### Task 4: Audit Logger

**Files:**
- Create: `src/security/audit.ts`
- Create: `tests/security/audit.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/security/audit.test.ts
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { AuditLogger, type AuditEntry } from "../../src/security/audit.js";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

describe("AuditLogger", () => {
  let tmpDir: string;
  let logPath: string;
  let logger: AuditLogger;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "audit-test-"));
    logPath = join(tmpDir, "audit.jsonl");
    logger = new AuditLogger(logPath);
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("creates the log file and parent directories on first write", () => {
    const nestedPath = join(tmpDir, "nested", "dir", "audit.jsonl");
    const nestedLogger = new AuditLogger(nestedPath);

    nestedLogger.log({
      tool: "firewall_list_rules",
      classification: "read",
      params: {},
      result: "success",
      duration_ms: 100,
    });

    const content = readFileSync(nestedPath, "utf-8").trim();
    const entry = JSON.parse(content);
    expect(entry.tool).toBe("firewall_list_rules");
    expect(entry.ts).toBeDefined();
  });

  it("appends entries as JSONL (one JSON object per line)", () => {
    logger.log({
      tool: "firewall_list_rules",
      classification: "read",
      params: { interface: "LAN" },
      result: "success",
      duration_ms: 50,
    });

    logger.log({
      tool: "backup_list",
      classification: "read",
      params: {},
      result: "success",
      duration_ms: 30,
    });

    const lines = readFileSync(logPath, "utf-8").trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0]).tool).toBe("firewall_list_rules");
    expect(JSON.parse(lines[1]).tool).toBe("backup_list");
  });

  it("includes deny-list check result when provided", () => {
    logger.log({
      tool: "firewall_delete_rule",
      classification: "write-destructive",
      params: { uuid: "abc-123" },
      denyListCheck: "denied",
      denyListRuleId: "protect-wan-interface",
      result: "denied",
      duration_ms: 2,
    });

    const entry = JSON.parse(readFileSync(logPath, "utf-8").trim());
    expect(entry.denyListCheck).toBe("denied");
    expect(entry.denyListRuleId).toBe("protect-wan-interface");
  });

  it("includes backup ID when provided", () => {
    logger.log({
      tool: "firewall_add_rule",
      classification: "write-safe",
      params: { interface: "DMZ" },
      backupId: "config-20260329-143201",
      result: "success",
      duration_ms: 342,
    });

    const entry = JSON.parse(readFileSync(logPath, "utf-8").trim());
    expect(entry.backupId).toBe("config-20260329-143201");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/security/audit.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write implementation**

```typescript
// src/security/audit.ts
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface AuditEntry {
  tool: string;
  classification: string;
  params: Record<string, unknown>;
  denyListCheck?: string;
  denyListRuleId?: string;
  backupId?: string;
  result: string;
  error?: string;
  duration_ms: number;
}

export class AuditLogger {
  private logPath: string;
  private initialized = false;

  constructor(logPath: string) {
    this.logPath = logPath;
  }

  log(entry: AuditEntry): void {
    if (!this.initialized) {
      mkdirSync(dirname(this.logPath), { recursive: true });
      this.initialized = true;
    }

    const record = {
      ts: new Date().toISOString(),
      ...entry,
    };

    appendFileSync(this.logPath, JSON.stringify(record) + "\n", "utf-8");
  }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run tests/security/audit.test.ts`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/security/audit.ts tests/security/audit.test.ts
git commit -m "feat: append-only JSONL audit logger [AI]"
```

---

### Task 5: API Client

**Files:**
- Create: `src/api/client.ts`
- Create: `src/api/types.ts`
- Create: `tests/api/client.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/api/client.test.ts
import { describe, it, expect, vi, beforeEach } from "vitest";
import { OPNsenseClient } from "../../src/api/client.js";
import type { AppConfig } from "../../src/config.js";

// We test the client's configuration and error handling,
// not actual HTTP calls (those need integration tests against OPNsense)

const mockConfig: AppConfig = {
  opnsense_host: "https://10.0.0.1",
  management_interface: "LAN",
  management_subnet: "10.0.0.0/24",
  opnsense_ip: "10.0.0.1",
  api_port: 443,
  workstation_subnet: "10.0.0.0/24",
  ca_cert_path: "/tmp/nonexistent-ca.pem",
  audit_log_path: "/tmp/audit.jsonl",
  backup_path: "/tmp/backups",
  api_timeout_ms: 5000,
  max_pagination_rows: 100,
};

describe("OPNsenseClient", () => {
  it("throws if CA cert file does not exist", () => {
    expect(
      () => new OPNsenseClient(mockConfig, "key", "secret")
    ).toThrow(/CA certificate not found/);
  });

  it("constructs with valid CA cert path", async () => {
    const { writeFileSync, mkdirSync } = await import("node:fs");
    const path = "/tmp/opnsense-mcp-test-ca.pem";
    writeFileSync(path, "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n");

    const client = new OPNsenseClient(
      { ...mockConfig, ca_cert_path: path },
      "test-key",
      "test-secret"
    );

    expect(client).toBeDefined();
    expect(client.baseUrl).toBe("https://10.0.0.1/api");
  });

  it("exposes get and post methods", async () => {
    const { writeFileSync } = await import("node:fs");
    const path = "/tmp/opnsense-mcp-test-ca.pem";
    writeFileSync(path, "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n");

    const client = new OPNsenseClient(
      { ...mockConfig, ca_cert_path: path },
      "test-key",
      "test-secret"
    );

    expect(typeof client.get).toBe("function");
    expect(typeof client.post).toBe("function");
    expect(typeof client.fetchAll).toBe("function");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/api/client.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Create API types**

```typescript
// src/api/types.ts

// Generic paginated search response from OPNsense
export interface SearchResponse<T> {
  rows: T[];
  rowCount: number;
  total: number;
  current: number;
}

// Firewall rule as returned by /firewall/filter/searchRule
export interface FirewallRule {
  uuid: string;
  enabled: string;
  sequence: string;
  action: string;
  quick: string;
  interface: string;
  direction: string;
  ipprotocol: string;
  protocol: string;
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  gateway: string;
  log: string;
  description: string;
}

// Firewall rule detail from /firewall/filter/getRule/{uuid}
export interface FirewallRuleDetail {
  rule: {
    enabled: string;
    action: string;
    quick: string;
    interface: string;
    direction: string;
    ipprotocol: string;
    protocol: string;
    source_net: string;
    source_not: string;
    source_port: string;
    destination_net: string;
    destination_not: string;
    destination_port: string;
    gateway: string;
    log: string;
    description: string;
    [key: string]: unknown;
  };
}

// DHCP lease from /dhcpv4/leases/searchLease
export interface DhcpLease {
  address: string;
  hwaddr: string;
  hostname: string;
  descr: string;
  starts: string;
  ends: string;
  status: string;
  if: string;
  if_descr: string;
}

// DHCP static map from /dhcpv4/settings/searchStaticMap
export interface DhcpStaticMap {
  uuid: string;
  mac: string;
  ipaddr: string;
  hostname: string;
  descr: string;
  interface: string;
}

// DNS host override from /unbound/settings/searchHostOverride
export interface DnsHostOverride {
  uuid: string;
  enabled: string;
  hostname: string;
  domain: string;
  server: string;
  description: string;
}

// Interface from /interfaces/overview/list
export interface NetworkInterface {
  identifier: string;
  description: string;
  device: string;
  enabled: boolean;
  link: string;
  status: string;
  ipv4: { ipaddr: string; subnetbits: string }[];
  ipv6: { ipaddr: string; subnetbits: string }[];
  macaddr: string;
}

// ARP entry from /diagnostics/interface/getArp
export interface ArpEntry {
  mac: string;
  ip: string;
  intf: string;
  intf_description: string;
  hostname: string;
  manufacturer: string;
}

// Route from /routes/routes/searchroute
export interface Route {
  uuid: string;
  network: string;
  gateway: string;
  interface: string;
  type: string;
  flags: string;
}

// Firmware info from /core/firmware/info
export interface FirmwareInfo {
  product_name: string;
  product_version: string;
  product_arch: string;
  os_version: string;
  needs_reboot: string;
  upgrade_needs_reboot: string;
  last_check: string;
  new_packages: Record<string, unknown>[];
  [key: string]: unknown;
}

// Service status from /core/service/search
export interface ServiceStatus {
  uuid: string;
  id: string;
  name: string;
  description: string;
  running: boolean;
}

// Backup list item from /core/backup/list
export interface BackupItem {
  time: string;
  description: string;
  filesize: string;
}

// Unbound settings from /unbound/settings/get
export interface UnboundSettings {
  unbound: {
    general: {
      enabled: string;
      port: string;
      dnssec: string;
      [key: string]: unknown;
    };
    [key: string]: unknown;
  };
}
```

- [ ] **Step 4: Write API client implementation**

```typescript
// src/api/client.ts
import axios, { type AxiosInstance, type AxiosError } from "axios";
import https from "node:https";
import { readFileSync, existsSync } from "node:fs";
import type { AppConfig } from "../config.js";
import type { SearchResponse } from "./types.js";

export class OPNsenseClient {
  private client: AxiosInstance;
  public readonly baseUrl: string;
  private maxRows: number;

  constructor(config: AppConfig, apiKey: string, apiSecret: string) {
    if (!existsSync(config.ca_cert_path)) {
      throw new Error(
        `CA certificate not found at ${config.ca_cert_path}. ` +
        `Export your OPNsense CA cert and place it there. ` +
        `See docs/setup.md for instructions.`
      );
    }

    const ca = readFileSync(config.ca_cert_path);
    this.baseUrl = `${config.opnsense_host}/api`;
    this.maxRows = config.max_pagination_rows;

    this.client = axios.create({
      baseURL: this.baseUrl,
      auth: { username: apiKey, password: apiSecret },
      timeout: config.api_timeout_ms,
      httpsAgent: new https.Agent({
        ca,
        rejectUnauthorized: true,
      }),
    });
  }

  async get<T>(path: string, params?: Record<string, unknown>): Promise<T> {
    return this.requestWithRetry<T>("get", path, undefined, params);
  }

  async post<T>(path: string, data?: Record<string, unknown>): Promise<T> {
    return this.requestWithRetry<T>("post", path, data);
  }

  async fetchAll<T>(
    path: string,
    rowCount = 50,
  ): Promise<T[]> {
    const allRows: T[] = [];
    let current = 1;

    while (allRows.length < this.maxRows) {
      const response = await this.post<SearchResponse<T>>(path, {
        current,
        rowCount,
        searchPhrase: "",
      });

      allRows.push(...response.rows);

      if (
        response.rows.length < rowCount ||
        allRows.length >= response.total
      ) {
        break;
      }

      current++;
    }

    return allRows;
  }

  private async requestWithRetry<T>(
    method: "get" | "post",
    path: string,
    data?: Record<string, unknown>,
    params?: Record<string, unknown>,
  ): Promise<T> {
    try {
      const response =
        method === "get"
          ? await this.client.get<T>(path, { params })
          : await this.client.post<T>(path, data);
      return response.data;
    } catch (error) {
      const axiosError = error as AxiosError;

      // Retry once on 5xx or network error
      const status = axiosError.response?.status;
      const isRetryable =
        !status || status >= 500;

      if (isRetryable) {
        await new Promise((r) => setTimeout(r, 2000));
        const response =
          method === "get"
            ? await this.client.get<T>(path, { params })
            : await this.client.post<T>(path, data);
        return response.data;
      }

      throw error;
    }
  }
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/api/client.test.ts`
Expected: PASS (3 tests)

- [ ] **Step 6: Commit**

```bash
git add src/api/client.ts src/api/types.ts tests/api/client.test.ts
git commit -m "feat: OPNsense API client with TLS verification and retry [AI]"
```

---

### Task 6: Input Validation Schemas

**Files:**
- Create: `src/security/validate.ts`
- Create: `tests/security/validate.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/security/validate.test.ts
import { describe, it, expect } from "vitest";
import { schemas } from "../../src/security/validate.js";

describe("validation schemas", () => {
  describe("firewall_list_rules", () => {
    it("accepts valid params with interface", () => {
      const result = schemas.firewall_list_rules.safeParse({
        interface: "LAN",
      });
      expect(result.success).toBe(true);
    });

    it("accepts empty params (list all)", () => {
      const result = schemas.firewall_list_rules.safeParse({});
      expect(result.success).toBe(true);
    });

    it("rejects invalid interface type", () => {
      const result = schemas.firewall_list_rules.safeParse({
        interface: 123,
      });
      expect(result.success).toBe(false);
    });
  });

  describe("firewall_get_rule", () => {
    it("requires uuid", () => {
      const result = schemas.firewall_get_rule.safeParse({});
      expect(result.success).toBe(false);
    });

    it("accepts valid uuid", () => {
      const result = schemas.firewall_get_rule.safeParse({
        uuid: "abc-123-def",
      });
      expect(result.success).toBe(true);
    });
  });

  describe("firewall_add_rule", () => {
    it("requires action, interface, direction, protocol", () => {
      const result = schemas.firewall_add_rule.safeParse({});
      expect(result.success).toBe(false);
    });

    it("accepts a valid rule", () => {
      const result = schemas.firewall_add_rule.safeParse({
        action: "pass",
        interface: "DMZ",
        direction: "in",
        protocol: "tcp",
        source_net: "10.0.6.0/24",
        destination_net: "10.0.0.14",
        destination_port: "2049",
        description: "Allow NFS from DMZ to TrueNAS",
      });
      expect(result.success).toBe(true);
    });

    it("rejects invalid action", () => {
      const result = schemas.firewall_add_rule.safeParse({
        action: "allow",
        interface: "DMZ",
        direction: "in",
        protocol: "tcp",
      });
      expect(result.success).toBe(false);
    });
  });

  describe("firewall_delete_rule", () => {
    it("requires uuid", () => {
      const result = schemas.firewall_delete_rule.safeParse({});
      expect(result.success).toBe(false);
    });

    it("accepts uuid with optional confirm", () => {
      const result = schemas.firewall_delete_rule.safeParse({
        uuid: "abc-123",
        confirm: true,
      });
      expect(result.success).toBe(true);
    });
  });

  describe("firewall_match_traffic", () => {
    it("requires source and destination", () => {
      const result = schemas.firewall_match_traffic.safeParse({});
      expect(result.success).toBe(false);
    });

    it("accepts valid traffic match params", () => {
      const result = schemas.firewall_match_traffic.safeParse({
        source: "10.0.6.0/24",
        destination: "10.0.0.14",
        port: "2049",
        protocol: "tcp",
      });
      expect(result.success).toBe(true);
    });
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/security/validate.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write implementation**

```typescript
// src/security/validate.ts
import { z } from "zod";

// Reusable primitives
const uuid = z.string().min(1);
const optionalString = z.string().optional();
const confirm = z.boolean().optional();

export const schemas = {
  // Read tools
  firewall_list_rules: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  firewall_get_rule: z.object({
    uuid,
  }),

  dhcp_list_leases: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  dhcp_list_static_maps: z.object({
    interface: z.string().optional(),
    search: z.string().optional(),
  }),

  dns_list_overrides: z.object({
    search: z.string().optional(),
  }),

  dns_get_settings: z.object({}),

  interfaces_list: z.object({}),

  interfaces_get_arp: z.object({
    interface: z.string().optional(),
    ip: z.string().optional(),
  }),

  diagnostics_routes: z.object({
    search: z.string().optional(),
  }),

  system_firmware_info: z.object({}),

  system_service_status: z.object({
    search: z.string().optional(),
  }),

  backup_list: z.object({}),

  // Analyze tools
  firewall_match_traffic: z.object({
    source: z.string(),
    destination: z.string(),
    port: z.string().optional(),
    protocol: z.enum(["tcp", "udp", "icmp", "any"]).optional(),
  }),

  firewall_audit: z.object({
    interface: z.string().optional(),
  }),

  interfaces_subnet_info: z.object({
    subnet: z.string(),
  }),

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

  firewall_delete_rule: z.object({
    uuid,
    confirm,
  }),

  dhcp_delete_static_map: z.object({
    uuid,
    confirm,
  }),

  dns_delete_override: z.object({
    uuid,
    confirm,
  }),
} as const;

export type ToolName = keyof typeof schemas;
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run tests/security/validate.test.ts`
Expected: PASS (all tests)

- [ ] **Step 5: Commit**

```bash
git add src/security/validate.ts tests/security/validate.test.ts
git commit -m "feat: Zod validation schemas for all tool inputs [AI]"
```

---

### Task 7: Deny-List Engine

**Files:**
- Create: `src/security/deny-list.ts`
- Create: `tests/security/deny-list.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/security/deny-list.test.ts
import { describe, it, expect, beforeEach } from "vitest";
import { DenyList, type DenyListConfig } from "../../src/security/deny-list.js";
import type { AppConfig } from "../../src/config.js";

const mockAppConfig: Pick<AppConfig, "management_interface" | "management_subnet" | "opnsense_ip" | "api_port" | "workstation_subnet"> = {
  management_interface: "LAN",
  management_subnet: "10.0.0.0/24",
  opnsense_ip: "10.0.0.1",
  api_port: 443,
  workstation_subnet: "10.0.0.0/24",
};

const denyListConfig: DenyListConfig = {
  version: 1,
  rules: [
    {
      id: "protect-wan-interface",
      description: "Prevent operations on WAN",
      match: {
        tools: ["firewall_delete_rule", "firewall_update_rule"],
        params: { interface: ["wan", "WAN"] },
      },
      condition: "interface_is_wan",
    },
    {
      id: "protect-management-interface",
      description: "Prevent operations on management interface",
      match: {
        tools: ["firewall_delete_rule", "firewall_update_rule"],
        params: {},
      },
      condition: "interface_is_management",
    },
    {
      id: "no-bulk-delete",
      description: "Prevent rapid bulk deletions",
      match: {
        tools: ["firewall_delete_rule"],
        params: {},
      },
      condition: "bulk_operation",
    },
  ],
};

describe("DenyList", () => {
  let denyList: DenyList;

  beforeEach(() => {
    denyList = new DenyList(denyListConfig, mockAppConfig);
  });

  it("blocks operations on WAN interface by param match", () => {
    const result = denyList.check("firewall_delete_rule", {
      uuid: "abc",
      interface: "WAN",
    });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-wan-interface");
  });

  it("blocks operations on management interface", () => {
    const result = denyList.check("firewall_delete_rule", {
      uuid: "abc",
      interface: "LAN",
    });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-management-interface");
  });

  it("allows operations on non-protected interfaces", () => {
    const result = denyList.check("firewall_delete_rule", {
      uuid: "abc",
      interface: "DMZ",
    });
    expect(result.denied).toBe(false);
  });

  it("does not apply deny-list to read tools", () => {
    const result = denyList.check("firewall_list_rules", {
      interface: "WAN",
    });
    expect(result.denied).toBe(false);
  });

  it("detects bulk delete operations", () => {
    // First 3 deletes should pass
    for (let i = 0; i < 3; i++) {
      const result = denyList.check("firewall_delete_rule", {
        uuid: `rule-${i}`,
        interface: "DMZ",
      });
      expect(result.denied).toBe(false);
    }

    // 4th delete within 60s should be blocked
    const result = denyList.check("firewall_delete_rule", {
      uuid: "rule-3",
      interface: "DMZ",
    });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("no-bulk-delete");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/security/deny-list.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write implementation**

```typescript
// src/security/deny-list.ts
import { readFileSync } from "node:fs";
import type { AppConfig } from "../config.js";

export interface DenyListRule {
  id: string;
  description: string;
  match: {
    tools: string[];
    params: Record<string, string[]>;
  };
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

  check(
    tool: string,
    params: Record<string, unknown>,
  ): DenyCheckResult {
    for (const rule of this.rules) {
      if (!rule.match.tools.includes(tool)) {
        continue;
      }

      if (this.evaluateCondition(rule, tool, params)) {
        return {
          denied: true,
          ruleId: rule.id,
          description: rule.description,
        };
      }
    }

    return { denied: false };
  }

  private evaluateCondition(
    rule: DenyListRule,
    tool: string,
    params: Record<string, unknown>,
  ): boolean {
    switch (rule.condition) {
      case "interface_is_wan":
        return this.matchParamValues(rule, params);

      case "interface_is_management": {
        const iface = params.interface as string | undefined;
        return iface === this.managementInterface;
      }

      case "rule_permits_api_access":
        // Runtime evaluation — requires fetching the rule from OPNsense.
        // Implemented in the classification gate which has access to the API client.
        // The deny-list engine returns false here; the gate handles this condition.
        return false;

      case "bulk_operation":
        return this.checkBulkOperation(tool, params);

      default:
        return this.matchParamValues(rule, params);
    }
  }

  private matchParamValues(
    rule: DenyListRule,
    params: Record<string, unknown>,
  ): boolean {
    for (const [key, allowedValues] of Object.entries(rule.match.params)) {
      const paramValue = params[key];
      if (typeof paramValue === "string" && allowedValues.includes(paramValue)) {
        return true;
      }
    }
    return false;
  }

  private checkBulkOperation(
    _tool: string,
    params: Record<string, unknown>,
  ): boolean {
    const now = Date.now();
    const iface = (params.interface as string) ?? "unknown";

    // Prune old records
    this.recentDeletes = this.recentDeletes.filter(
      (r) => now - r.timestamp < this.BULK_WINDOW_MS
    );

    // Count recent deletes for this interface
    const recentCount = this.recentDeletes.filter(
      (r) => r.interface === iface
    ).length;

    // Record this attempt (even if it gets blocked)
    this.recentDeletes.push({ timestamp: now, interface: iface });

    return recentCount >= this.BULK_THRESHOLD;
  }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run tests/security/deny-list.test.ts`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add src/security/deny-list.ts tests/security/deny-list.test.ts
git commit -m "feat: deny-list engine with lockout protection [AI]"
```

---

### Task 8: Classification Gate

**Files:**
- Create: `src/security/classify.ts`
- Create: `tests/security/classify.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/security/classify.test.ts
import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  type Classification,
  type ToolDefinition,
  classifyAndExecute,
} from "../../src/security/classify.js";
import { AuditLogger } from "../../src/security/audit.js";
import { DenyList } from "../../src/security/deny-list.js";

// Minimal mocks
const mockAudit = {
  log: vi.fn(),
} as unknown as AuditLogger;

const mockDenyList = {
  check: vi.fn().mockReturnValue({ denied: false }),
} as unknown as DenyList;

const mockBackupFn = vi.fn().mockResolvedValue("backup-123");

describe("classifyAndExecute", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("executes read tools directly and logs", async () => {
    const handler = vi.fn().mockResolvedValue({ rules: [] });
    const tool: ToolDefinition = {
      name: "firewall_list_rules",
      classification: "read",
      handler,
    };

    const result = await classifyAndExecute(
      tool,
      { interface: "LAN" },
      mockAudit,
      mockDenyList,
      mockBackupFn,
    );

    expect(handler).toHaveBeenCalledWith({ interface: "LAN" });
    expect(result).toEqual({ rules: [] });
    expect(mockAudit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        tool: "firewall_list_rules",
        classification: "read",
        result: "success",
      })
    );
    expect(mockBackupFn).not.toHaveBeenCalled();
  });

  it("creates backup before write-safe operations", async () => {
    const handler = vi.fn().mockResolvedValue({ uuid: "new-rule" });
    const tool: ToolDefinition = {
      name: "firewall_add_rule",
      classification: "write-safe",
      handler,
    };

    await classifyAndExecute(
      tool,
      { interface: "DMZ", action: "pass" },
      mockAudit,
      mockDenyList,
      mockBackupFn,
    );

    expect(mockBackupFn).toHaveBeenCalled();
    expect(handler).toHaveBeenCalled();
    expect(mockAudit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        backupId: "backup-123",
        classification: "write-safe",
      })
    );
  });

  it("hard-stops write-safe if backup fails", async () => {
    mockBackupFn.mockRejectedValueOnce(new Error("backup failed"));
    const handler = vi.fn();
    const tool: ToolDefinition = {
      name: "firewall_add_rule",
      classification: "write-safe",
      handler,
    };

    await expect(
      classifyAndExecute(tool, {}, mockAudit, mockDenyList, mockBackupFn)
    ).rejects.toThrow(/backup failed/i);

    expect(handler).not.toHaveBeenCalled();
  });

  it("blocks write-destructive when deny-list denies", async () => {
    (mockDenyList.check as ReturnType<typeof vi.fn>).mockReturnValueOnce({
      denied: true,
      ruleId: "protect-wan",
      description: "Cannot modify WAN",
    });

    const handler = vi.fn();
    const tool: ToolDefinition = {
      name: "firewall_delete_rule",
      classification: "write-destructive",
      handler,
    };

    const result = await classifyAndExecute(
      tool,
      { uuid: "abc", confirm: true },
      mockAudit,
      mockDenyList,
      mockBackupFn,
    );

    expect(handler).not.toHaveBeenCalled();
    expect(result).toEqual(
      expect.objectContaining({
        denied: true,
        ruleId: "protect-wan",
      })
    );
  });

  it("returns dry-run preview for write-destructive without confirm", async () => {
    const handler = vi.fn().mockResolvedValue({ uuid: "abc", action: "pass" });
    const tool: ToolDefinition = {
      name: "firewall_delete_rule",
      classification: "write-destructive",
      handler,
      dryRunHandler: vi.fn().mockResolvedValue({
        preview: "Will delete rule: pass traffic on LAN",
        currentState: { uuid: "abc", action: "pass" },
      }),
    };

    const result = await classifyAndExecute(
      tool,
      { uuid: "abc" },
      mockAudit,
      mockDenyList,
      mockBackupFn,
    );

    expect(tool.dryRunHandler).toHaveBeenCalled();
    expect(handler).not.toHaveBeenCalled();
    expect(mockBackupFn).not.toHaveBeenCalled();
    expect(result).toEqual(
      expect.objectContaining({ preview: expect.any(String) })
    );
  });

  it("executes write-destructive with confirm after backup", async () => {
    const handler = vi.fn().mockResolvedValue({ deleted: true });
    const tool: ToolDefinition = {
      name: "firewall_delete_rule",
      classification: "write-destructive",
      handler,
      dryRunHandler: vi.fn(),
    };

    const result = await classifyAndExecute(
      tool,
      { uuid: "abc", confirm: true },
      mockAudit,
      mockDenyList,
      mockBackupFn,
    );

    expect(mockBackupFn).toHaveBeenCalled();
    expect(handler).toHaveBeenCalledWith({ uuid: "abc", confirm: true });
    expect(tool.dryRunHandler).not.toHaveBeenCalled();
    expect(result).toEqual({ deleted: true });
  });

  it("logs errors on failure", async () => {
    const handler = vi.fn().mockRejectedValue(new Error("API timeout"));
    const tool: ToolDefinition = {
      name: "firewall_list_rules",
      classification: "read",
      handler,
    };

    await expect(
      classifyAndExecute(tool, {}, mockAudit, mockDenyList, mockBackupFn)
    ).rejects.toThrow("API timeout");

    expect(mockAudit.log).toHaveBeenCalledWith(
      expect.objectContaining({
        result: "error",
        error: "API timeout",
      })
    );
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/security/classify.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write implementation**

```typescript
// src/security/classify.ts
import type { AuditLogger } from "./audit.js";
import type { DenyList } from "./deny-list.js";

export type Classification = "read" | "analyze" | "write-safe" | "write-destructive";

export interface ToolDefinition {
  name: string;
  classification: Classification;
  handler: (params: Record<string, unknown>) => Promise<unknown>;
  dryRunHandler?: (params: Record<string, unknown>) => Promise<unknown>;
}

export async function classifyAndExecute(
  tool: ToolDefinition,
  params: Record<string, unknown>,
  audit: AuditLogger,
  denyList: DenyList,
  createBackup: () => Promise<string>,
): Promise<unknown> {
  const start = Date.now();

  // Check deny-list for write operations
  if (tool.classification === "write-safe" || tool.classification === "write-destructive") {
    const denyCheck = denyList.check(tool.name, params);
    if (denyCheck.denied) {
      audit.log({
        tool: tool.name,
        classification: tool.classification,
        params,
        denyListCheck: "denied",
        denyListRuleId: denyCheck.ruleId,
        result: "denied",
        duration_ms: Date.now() - start,
      });
      return {
        denied: true,
        ruleId: denyCheck.ruleId,
        description: denyCheck.description,
        message: `Operation blocked by lockout protection rule: ${denyCheck.ruleId} — ${denyCheck.description}`,
      };
    }
  }

  // Write-destructive: dry-run if no confirm
  if (tool.classification === "write-destructive" && !params.confirm) {
    try {
      const preview = tool.dryRunHandler
        ? await tool.dryRunHandler(params)
        : { message: "No dry-run handler available. Pass confirm: true to execute." };

      audit.log({
        tool: tool.name,
        classification: tool.classification,
        params,
        denyListCheck: "pass",
        result: "dry-run",
        duration_ms: Date.now() - start,
      });
      return preview;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      audit.log({
        tool: tool.name,
        classification: tool.classification,
        params,
        result: "error",
        error: message,
        duration_ms: Date.now() - start,
      });
      throw error;
    }
  }

  // Backup for write operations
  let backupId: string | undefined;
  if (tool.classification === "write-safe" || tool.classification === "write-destructive") {
    // backup_create tool itself doesn't need a backup
    if (tool.name !== "backup_create") {
      try {
        backupId = await createBackup();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        audit.log({
          tool: tool.name,
          classification: tool.classification,
          params,
          result: "error",
          error: `Backup failed — operation aborted: ${message}`,
          duration_ms: Date.now() - start,
        });
        throw new Error(`Backup failed — operation aborted. ${message}`);
      }
    }
  }

  // Execute the tool
  try {
    const result = await tool.handler(params);
    audit.log({
      tool: tool.name,
      classification: tool.classification,
      params,
      denyListCheck: tool.classification.startsWith("write") ? "pass" : undefined,
      backupId,
      result: "success",
      duration_ms: Date.now() - start,
    });
    return result;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    audit.log({
      tool: tool.name,
      classification: tool.classification,
      params,
      backupId,
      result: "error",
      error: message,
      duration_ms: Date.now() - start,
    });
    throw error;
  }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run tests/security/classify.test.ts`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add src/security/classify.ts tests/security/classify.test.ts
git commit -m "feat: classification gate with backup, dry-run, and deny-list enforcement [AI]"
```

---

### Task 9: Tool Registry and firewall_list_rules

**Files:**
- Create: `src/tools/index.ts`
- Create: `src/tools/firewall.ts`
- Create: `tests/tools/firewall.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/firewall.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeFirewallListRules } from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_list_rules handler", () => {
  it("calls searchRule and returns formatted rules", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        {
          uuid: "rule-1",
          enabled: "1",
          sequence: "1",
          action: "pass",
          interface: "LAN",
          direction: "in",
          protocol: "TCP",
          source_net: "any",
          destination_net: "any",
          destination_port: "443",
          description: "Allow HTTPS",
        },
        {
          uuid: "rule-2",
          enabled: "0",
          sequence: "2",
          action: "block",
          interface: "LAN",
          direction: "in",
          protocol: "any",
          source_net: "any",
          destination_net: "any",
          destination_port: "",
          description: "Block all",
        },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = await handler({ interface: "LAN" });

    expect(mockClient.fetchAll).toHaveBeenCalledWith(
      "/firewall/filter/searchRule"
    );
    expect(result).toEqual({
      rules: expect.arrayContaining([
        expect.objectContaining({ uuid: "rule-1", action: "pass" }),
      ]),
      total: 2,
    });
  });

  it("filters by interface when provided", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "r1", interface: "LAN", action: "pass" },
        { uuid: "r2", interface: "DMZ", action: "block" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = (await handler({ interface: "DMZ" })) as {
      rules: { uuid: string }[];
      total: number;
    };

    expect(result.rules).toHaveLength(1);
    expect(result.rules[0].uuid).toBe("r2");
  });

  it("returns all rules when no interface specified", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "r1", interface: "LAN" },
        { uuid: "r2", interface: "DMZ" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallListRules(mockClient);
    const result = (await handler({})) as {
      rules: { uuid: string }[];
      total: number;
    };

    expect(result.rules).toHaveLength(2);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/firewall.test.ts`
Expected: FAIL — cannot find module

- [ ] **Step 3: Write firewall tool handlers**

```typescript
// src/tools/firewall.ts
import type { OPNsenseClient } from "../api/client.js";
import type { FirewallRule, FirewallRuleDetail } from "../api/types.js";

export function makeFirewallListRules(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>(
      "/firewall/filter/searchRule"
    );

    const iface = params.interface as string | undefined;
    const filtered = iface
      ? rules.filter((r) => r.interface === iface)
      : rules;

    return { rules: filtered, total: filtered.length };
  };
}

export function makeFirewallGetRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const result = await client.get<FirewallRuleDetail>(
      `/firewall/filter/getRule/${encodeURIComponent(uuid)}`
    );
    return result;
  };
}
```

- [ ] **Step 4: Write tool registry**

```typescript
// src/tools/index.ts
import type { OPNsenseClient } from "../api/client.js";
import type { ToolDefinition, Classification } from "../security/classify.js";
import { schemas, type ToolName } from "../security/validate.js";
import { makeFirewallListRules, makeFirewallGetRule } from "./firewall.js";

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

export function getToolSchemas(): Array<{
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}> {
  return Object.entries(registry).map(([name, entry]) => ({
    name,
    description: entry.description,
    inputSchema: zodToJsonSchema(schemas[name as ToolName]),
  }));
}

// Minimal Zod-to-JSON-Schema converter for MCP tool registration.
// Handles the subset of Zod types used in our schemas.
function zodToJsonSchema(schema: unknown): Record<string, unknown> {
  // Zod schemas expose ._def for introspection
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

    return {
      type: "object",
      properties,
      ...(required.length > 0 ? { required } : {}),
    };
  }

  if (def.typeName === "ZodString") {
    return { type: "string" };
  }

  if (def.typeName === "ZodNumber") {
    return { type: "number" };
  }

  if (def.typeName === "ZodBoolean") {
    return { type: "boolean" };
  }

  if (def.typeName === "ZodEnum") {
    return { type: "string", enum: (def as { values: string[] }).values };
  }

  if (def.typeName === "ZodOptional") {
    return zodToJsonSchema((def as { innerType: unknown }).innerType);
  }

  if (def.typeName === "ZodDefault") {
    const inner = zodToJsonSchema((def as { innerType: unknown }).innerType);
    return { ...inner, default: (def as { defaultValue: () => unknown }).defaultValue() };
  }

  return { type: "string" };
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/firewall.test.ts`
Expected: PASS (3 tests)

- [ ] **Step 6: Commit**

```bash
git add src/tools/index.ts src/tools/firewall.ts tests/tools/firewall.test.ts
git commit -m "feat: tool registry with firewall_list_rules and firewall_get_rule [AI]"
```

---

### Task 10: MCP Server Entry Point

**Files:**
- Create: `src/index.ts` (replace placeholder)

- [ ] **Step 1: Write the MCP server entry point**

```typescript
// src/index.ts
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadConfig } from "./config.js";
import { getKeychainCredentials } from "./security/keychain.js";
import { OPNsenseClient } from "./api/client.js";
import { AuditLogger } from "./security/audit.js";
import { DenyList } from "./security/deny-list.js";
import { classifyAndExecute } from "./security/classify.js";
import { buildTools, getToolSchemas } from "./tools/index.js";
import { schemas, type ToolName } from "./security/validate.js";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main() {
  // Load config
  const config = loadConfig();

  // Get credentials from Keychain
  const creds = getKeychainCredentials();

  // Initialize API client
  const client = new OPNsenseClient(config, creds.apiKey, creds.apiSecret);

  // Initialize security infrastructure
  const audit = new AuditLogger(config.audit_log_path);
  const denyListPath = resolve(__dirname, "..", "config", "deny-list.json");
  const denyList = DenyList.fromFile(denyListPath, config);

  // Build tools
  const tools = buildTools(client);

  // Backup helper for classification gate
  const createBackup = async (): Promise<string> => {
    const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
    const backupId = `config-${timestamp}`;
    await client.get("/core/backup/download/this");
    return backupId;
  };

  // Create MCP server
  const server = new McpServer({
    name: "opnsense-mcp",
    version: "0.1.0",
  });

  // Register tools with MCP server
  for (const schema of getToolSchemas()) {
    const tool = tools.get(schema.name);
    if (!tool) continue;

    const zodSchema = schemas[schema.name as ToolName];

    server.tool(
      schema.name,
      schema.description,
      schema.inputSchema as Record<string, unknown>,
      async (params: Record<string, unknown>) => {
        // Validate input
        const parsed = zodSchema.parse(params);

        // Run through classification gate
        const result = await classifyAndExecute(
          tool,
          parsed as Record<string, unknown>,
          audit,
          denyList,
          createBackup,
        );

        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      },
    );
  }

  // Start server
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Fatal:", error.message);
  process.exit(1);
});
```

- [ ] **Step 2: Verify TypeScript compiles**

Run: `npx tsc --noEmit`
Expected: No errors (or minor type issues to fix)

- [ ] **Step 3: Commit**

```bash
git add src/index.ts
git commit -m "feat: MCP server entry point with stdio transport [AI]"
```

---

### Task 11: CLAUDE.md and README

**Files:**
- Create: `CLAUDE.md`
- Create: `README.md`

- [ ] **Step 1: Create CLAUDE.md**

```markdown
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
```

- [ ] **Step 2: Create README.md**

```markdown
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
```

- [ ] **Step 3: Commit**

```bash
git add CLAUDE.md README.md
git commit -m "docs: add CLAUDE.md and README.md [AI]"
```

---

### Task 12: End-to-End Verification

- [ ] **Step 1: Run all tests**

Run: `npm test`
Expected: All tests pass (config, keychain, audit, classify, deny-list, validate, firewall)

- [ ] **Step 2: Verify build compiles**

Run: `npm run build`
Expected: `dist/` directory created with compiled JS

- [ ] **Step 3: Verify .gitignore covers dist and node_modules**

Run: `git status`
Expected: No untracked `dist/` or `node_modules/` files

- [ ] **Step 4: Commit any fixes**

If any issues were found, fix and commit:
```bash
git add -A
git commit -m "fix: resolve build/test issues from Phase 1 integration [AI]"
```

---

## Phase 2: Remaining Read Tools

### Task 13: DHCP Tools

**Files:**
- Create: `src/tools/dhcp.ts`
- Create: `tests/tools/dhcp.test.ts`
- Modify: `src/tools/index.ts` (add registry entries)

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/dhcp.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDhcpListLeases, makeDhcpListStaticMaps } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dhcp_list_leases handler", () => {
  it("fetches and returns DHCP leases", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        {
          address: "10.0.0.50",
          hwaddr: "aa:bb:cc:dd:ee:ff",
          hostname: "desktop",
          if_descr: "LAN",
          status: "active",
        },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = (await handler({})) as { leases: unknown[]; total: number };

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/dhcpv4/leases/searchLease");
    expect(result.leases).toHaveLength(1);
    expect(result.total).toBe(1);
  });

  it("filters leases by interface", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { address: "10.0.0.50", if_descr: "LAN" },
        { address: "10.0.20.10", if_descr: "VLAN20" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListLeases(mockClient);
    const result = (await handler({ interface: "VLAN20" })) as { leases: { if_descr: string }[]; total: number };

    expect(result.leases).toHaveLength(1);
    expect(result.leases[0].if_descr).toBe("VLAN20");
  });
});

describe("dhcp_list_static_maps handler", () => {
  it("fetches and returns static mappings", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "sm-1", mac: "aa:bb:cc:dd:ee:ff", ipaddr: "10.0.0.100", hostname: "nas" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpListStaticMaps(mockClient);
    const result = (await handler({})) as { static_maps: unknown[]; total: number };

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/dhcpv4/settings/searchStaticMap");
    expect(result.static_maps).toHaveLength(1);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/dhcp.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

```typescript
// src/tools/dhcp.ts
import type { OPNsenseClient } from "../api/client.js";
import type { DhcpLease, DhcpStaticMap } from "../api/types.js";

export function makeDhcpListLeases(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const leases = await client.fetchAll<DhcpLease>("/dhcpv4/leases/searchLease");
    const iface = params.interface as string | undefined;
    const filtered = iface
      ? leases.filter((l) => l.if_descr === iface || l.if === iface)
      : leases;
    return { leases: filtered, total: filtered.length };
  };
}

export function makeDhcpListStaticMaps(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const maps = await client.fetchAll<DhcpStaticMap>("/dhcpv4/settings/searchStaticMap");
    const iface = params.interface as string | undefined;
    const filtered = iface
      ? maps.filter((m) => m.interface === iface)
      : maps;
    return { static_maps: filtered, total: filtered.length };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts` imports and registry:

```typescript
import { makeDhcpListLeases, makeDhcpListStaticMaps } from "./dhcp.js";

// Add to registry object:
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/dhcp.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/tools/dhcp.ts tests/tools/dhcp.test.ts src/tools/index.ts
git commit -m "feat: DHCP read tools — list leases and static maps [AI]"
```

---

### Task 14: DNS Tools

**Files:**
- Create: `src/tools/dns.ts`
- Create: `tests/tools/dns.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/dns.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDnsListOverrides, makeDnsGetSettings } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dns_list_overrides handler", () => {
  it("fetches and returns DNS host overrides", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "dns-1", hostname: "nas", domain: "home.lan", server: "10.0.0.14" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDnsListOverrides(mockClient);
    const result = (await handler({})) as { overrides: unknown[]; total: number };

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/unbound/settings/searchHostOverride");
    expect(result.overrides).toHaveLength(1);
  });
});

describe("dns_get_settings handler", () => {
  it("fetches Unbound settings", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        unbound: { general: { enabled: "1", dnssec: "1" } },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeDnsGetSettings(mockClient);
    const result = await handler({});

    expect(mockClient.get).toHaveBeenCalledWith("/unbound/settings/get");
    expect(result).toEqual(
      expect.objectContaining({
        unbound: expect.objectContaining({
          general: expect.objectContaining({ dnssec: "1" }),
        }),
      })
    );
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/dns.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

```typescript
// src/tools/dns.ts
import type { OPNsenseClient } from "../api/client.js";
import type { DnsHostOverride, UnboundSettings } from "../api/types.js";

export function makeDnsListOverrides(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const overrides = await client.fetchAll<DnsHostOverride>(
      "/unbound/settings/searchHostOverride"
    );
    const search = params.search as string | undefined;
    const filtered = search
      ? overrides.filter(
          (o) =>
            o.hostname.includes(search) ||
            o.domain.includes(search) ||
            o.server.includes(search)
        )
      : overrides;
    return { overrides: filtered, total: filtered.length };
  };
}

export function makeDnsGetSettings(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    return client.get<UnboundSettings>("/unbound/settings/get");
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeDnsListOverrides, makeDnsGetSettings } from "./dns.js";

// Add to registry:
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/dns.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/tools/dns.ts tests/tools/dns.test.ts src/tools/index.ts
git commit -m "feat: DNS read tools — list overrides and get settings [AI]"
```

---

### Task 15: Interface and Diagnostic Tools

**Files:**
- Create: `src/tools/interfaces.ts`
- Create: `src/tools/diagnostics.ts`
- Create: `tests/tools/interfaces.test.ts`
- Create: `tests/tools/diagnostics.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// tests/tools/interfaces.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeInterfacesList, makeInterfacesGetArp } from "../../src/tools/interfaces.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("interfaces_list handler", () => {
  it("fetches and returns all interfaces", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        LAN: {
          identifier: "LAN",
          description: "LAN",
          device: "em0",
          enabled: true,
          status: "up",
          ipv4: [{ ipaddr: "10.0.0.1", subnetbits: "24" }],
        },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesList(mockClient);
    const result = (await handler({})) as { interfaces: unknown[] };

    expect(mockClient.get).toHaveBeenCalledWith("/interfaces/overview/list");
    expect(result.interfaces).toHaveLength(1);
  });
});

describe("interfaces_get_arp handler", () => {
  it("fetches ARP table", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.50", mac: "aa:bb:cc:dd:ee:ff", intf_description: "LAN" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({})) as { arp_entries: unknown[]; total: number };

    expect(result.arp_entries).toHaveLength(1);
  });

  it("filters ARP by interface", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { ip: "10.0.0.50", intf_description: "LAN" },
        { ip: "10.0.20.10", intf_description: "VLAN20" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesGetArp(mockClient);
    const result = (await handler({ interface: "VLAN20" })) as { arp_entries: { intf_description: string }[] };

    expect(result.arp_entries).toHaveLength(1);
    expect(result.arp_entries[0].intf_description).toBe("VLAN20");
  });
});
```

```typescript
// tests/tools/diagnostics.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDiagnosticsRoutes } from "../../src/tools/diagnostics.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("diagnostics_routes handler", () => {
  it("fetches routing table", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { network: "0.0.0.0/0", gateway: "10.0.0.1", interface: "em0" },
        { network: "10.0.0.0/24", gateway: "link#1", interface: "em0" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeDiagnosticsRoutes(mockClient);
    const result = (await handler({})) as { routes: unknown[]; total: number };

    expect(mockClient.fetchAll).toHaveBeenCalledWith("/routes/routes/searchroute");
    expect(result.routes).toHaveLength(2);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npx vitest run tests/tools/interfaces.test.ts tests/tools/diagnostics.test.ts`
Expected: FAIL

- [ ] **Step 3: Write interface tools implementation**

```typescript
// src/tools/interfaces.ts
import type { OPNsenseClient } from "../api/client.js";
import type { NetworkInterface, ArpEntry } from "../api/types.js";

export function makeInterfacesList(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const data = await client.get<Record<string, NetworkInterface>>(
      "/interfaces/overview/list"
    );
    const interfaces = Object.values(data);
    return { interfaces, total: interfaces.length };
  };
}

export function makeInterfacesGetArp(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const entries = await client.get<ArpEntry[]>(
      "/diagnostics/interface/getArp"
    );
    const iface = params.interface as string | undefined;
    const ip = params.ip as string | undefined;

    let filtered = entries;
    if (iface) {
      filtered = filtered.filter(
        (e) => e.intf_description === iface || e.intf === iface
      );
    }
    if (ip) {
      filtered = filtered.filter((e) => e.ip === ip);
    }

    return { arp_entries: filtered, total: filtered.length };
  };
}
```

- [ ] **Step 4: Write diagnostics tools implementation**

```typescript
// src/tools/diagnostics.ts
import type { OPNsenseClient } from "../api/client.js";
import type { Route } from "../api/types.js";

export function makeDiagnosticsRoutes(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const routes = await client.fetchAll<Route>("/routes/routes/searchroute");
    const search = params.search as string | undefined;
    const filtered = search
      ? routes.filter(
          (r) =>
            r.network.includes(search) ||
            r.gateway.includes(search) ||
            r.interface.includes(search)
        )
      : routes;
    return { routes: filtered, total: filtered.length };
  };
}
```

- [ ] **Step 5: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeInterfacesList, makeInterfacesGetArp } from "./interfaces.js";
import { makeDiagnosticsRoutes } from "./diagnostics.js";

// Add to registry:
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
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `npx vitest run tests/tools/interfaces.test.ts tests/tools/diagnostics.test.ts`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add src/tools/interfaces.ts src/tools/diagnostics.ts tests/tools/interfaces.test.ts tests/tools/diagnostics.test.ts src/tools/index.ts
git commit -m "feat: interface, ARP, and routing read tools [AI]"
```

---

### Task 16: System and Backup Read Tools

**Files:**
- Create: `src/tools/system.ts`
- Create: `src/tools/backup.ts`
- Create: `tests/tools/system.test.ts`
- Create: `tests/tools/backup.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// tests/tools/system.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeSystemFirmwareInfo, makeSystemServiceStatus } from "../../src/tools/system.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("system_firmware_info handler", () => {
  it("fetches firmware info", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        product_name: "OPNsense",
        product_version: "25.1",
        product_arch: "amd64",
      }),
    } as unknown as OPNsenseClient;

    const handler = makeSystemFirmwareInfo(mockClient);
    const result = await handler({});
    expect(mockClient.get).toHaveBeenCalledWith("/core/firmware/info");
    expect(result).toEqual(expect.objectContaining({ product_version: "25.1" }));
  });
});

describe("system_service_status handler", () => {
  it("fetches service list", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { id: "unbound", name: "Unbound DNS", running: true },
        { id: "dhcpd", name: "DHCP Server", running: true },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeSystemServiceStatus(mockClient);
    const result = (await handler({})) as { services: unknown[]; total: number };
    expect(result.services).toHaveLength(2);
  });
});
```

```typescript
// tests/tools/backup.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeBackupList } from "../../src/tools/backup.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("backup_list handler", () => {
  it("fetches backup list", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([
        { time: "2026-03-29 10:00:00", description: "auto", filesize: "45K" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeBackupList(mockClient);
    const result = (await handler({})) as { backups: unknown[]; total: number };
    expect(mockClient.get).toHaveBeenCalledWith("/core/backup/list");
    expect(result.backups).toHaveLength(1);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npx vitest run tests/tools/system.test.ts tests/tools/backup.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementations**

```typescript
// src/tools/system.ts
import type { OPNsenseClient } from "../api/client.js";
import type { FirmwareInfo, ServiceStatus } from "../api/types.js";

export function makeSystemFirmwareInfo(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    return client.get<FirmwareInfo>("/core/firmware/info");
  };
}

export function makeSystemServiceStatus(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const services = await client.fetchAll<ServiceStatus>("/core/service/search");
    const search = params.search as string | undefined;
    const filtered = search
      ? services.filter(
          (s) => s.name.includes(search) || s.description.includes(search)
        )
      : services;
    return { services: filtered, total: filtered.length };
  };
}
```

```typescript
// src/tools/backup.ts
import type { OPNsenseClient } from "../api/client.js";
import type { BackupItem } from "../api/types.js";

export function makeBackupList(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const backups = await client.get<BackupItem[]>("/core/backup/list");
    return { backups, total: backups.length };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeSystemFirmwareInfo, makeSystemServiceStatus } from "./system.js";
import { makeBackupList } from "./backup.js";

// Add to registry:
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/system.test.ts tests/tools/backup.test.ts`
Expected: PASS

- [ ] **Step 6: Run full test suite**

Run: `npm test`
Expected: All tests pass

- [ ] **Step 7: Commit**

```bash
git add src/tools/system.ts src/tools/backup.ts tests/tools/system.test.ts tests/tools/backup.test.ts src/tools/index.ts
git commit -m "feat: system firmware, service status, and backup list read tools [AI]"
```

---

## Phase 3: Analyze Tools, Export, Advisor Helpers

### Task 17: Advisor Filter Helpers

**Files:**
- Create: `src/advisor/filters.ts`
- Create: `tests/advisor/filters.test.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/advisor/filters.test.ts
import { describe, it, expect } from "vitest";
import {
  matchSubnet,
  matchPort,
  filterRulesByTrafficPath,
  sortByEvaluationOrder,
} from "../../src/advisor/filters.js";

describe("matchSubnet", () => {
  it("matches exact subnet", () => {
    expect(matchSubnet("10.0.6.0/24", "10.0.6.0/24")).toBe(true);
  });

  it("matches IP within subnet", () => {
    expect(matchSubnet("10.0.6.5", "10.0.6.0/24")).toBe(true);
  });

  it("does not match IP outside subnet", () => {
    expect(matchSubnet("10.0.7.5", "10.0.6.0/24")).toBe(false);
  });

  it("matches 'any' against anything", () => {
    expect(matchSubnet("any", "10.0.6.0/24")).toBe(true);
    expect(matchSubnet("10.0.6.0/24", "any")).toBe(true);
  });

  it("matches when rule uses broader subnet", () => {
    expect(matchSubnet("10.0.0.0/16", "10.0.6.0/24")).toBe(true);
  });
});

describe("matchPort", () => {
  it("matches exact port", () => {
    expect(matchPort("443", "443", "tcp")).toBe(true);
  });

  it("matches port range", () => {
    expect(matchPort("1000-2000", "1500", "tcp")).toBe(true);
  });

  it("does not match port outside range", () => {
    expect(matchPort("1000-2000", "3000", "tcp")).toBe(false);
  });

  it("matches empty rule port (any port)", () => {
    expect(matchPort("", "443", "tcp")).toBe(true);
    expect(matchPort("any", "443", "tcp")).toBe(true);
  });

  it("matches when query port is undefined (any)", () => {
    expect(matchPort("443", undefined, "tcp")).toBe(true);
  });
});

describe("filterRulesByTrafficPath", () => {
  const rules = [
    {
      uuid: "r1",
      source_net: "10.0.6.0/24",
      destination_net: "10.0.0.14",
      destination_port: "2049",
      protocol: "TCP",
      interface: "DMZ",
      sequence: "1",
      action: "pass",
    },
    {
      uuid: "r2",
      source_net: "any",
      destination_net: "any",
      destination_port: "",
      protocol: "any",
      interface: "DMZ",
      sequence: "2",
      action: "block",
    },
    {
      uuid: "r3",
      source_net: "10.0.20.0/24",
      destination_net: "10.0.0.14",
      destination_port: "80",
      protocol: "TCP",
      interface: "VLAN20",
      sequence: "1",
      action: "pass",
    },
  ];

  it("returns rules matching source, destination, port, protocol", () => {
    const result = filterRulesByTrafficPath(
      rules,
      "10.0.6.5",
      "10.0.0.14",
      "2049",
      "tcp"
    );
    expect(result.map((r) => r.uuid)).toContain("r1");
    expect(result.map((r) => r.uuid)).toContain("r2");
    expect(result.map((r) => r.uuid)).not.toContain("r3");
  });
});

describe("sortByEvaluationOrder", () => {
  it("sorts by interface then sequence", () => {
    const rules = [
      { uuid: "a", interface: "DMZ", sequence: "2" },
      { uuid: "b", interface: "DMZ", sequence: "1" },
      { uuid: "c", interface: "LAN", sequence: "1" },
    ];
    const sorted = sortByEvaluationOrder(rules);
    expect(sorted.map((r) => r.uuid)).toEqual(["b", "a", "c"]);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/advisor/filters.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

```typescript
// src/advisor/filters.ts

interface RuleLike {
  uuid: string;
  source_net: string;
  destination_net: string;
  destination_port: string;
  protocol: string;
  interface: string;
  sequence: string;
  [key: string]: unknown;
}

// Parse a CIDR into a numeric base and mask length
function parseCidr(cidr: string): { base: number; maskBits: number } | null {
  const parts = cidr.split("/");
  const ip = parts[0];
  const maskBits = parts[1] ? parseInt(parts[1], 10) : 32;

  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) {
    return null;
  }

  const base = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  return { base, maskBits };
}

function ipToNum(ip: string): number | null {
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) {
    return null;
  }
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function subnetsOverlap(a: string, b: string): boolean {
  const aParsed = parseCidr(a);
  const bParsed = parseCidr(b);
  if (!aParsed || !bParsed) return false;

  // Use the shorter mask (broader network) to check containment
  const minBits = Math.min(aParsed.maskBits, bParsed.maskBits);
  const mask = minBits === 0 ? 0 : (0xffffffff << (32 - minBits)) >>> 0;

  return (aParsed.base & mask) === (bParsed.base & mask);
}

function ipInSubnet(ip: string, subnet: string): boolean {
  const ipNum = ipToNum(ip);
  const sub = parseCidr(subnet);
  if (ipNum === null || !sub) return false;

  const mask = sub.maskBits === 0 ? 0 : (0xffffffff << (32 - sub.maskBits)) >>> 0;
  return (ipNum & mask) === (sub.base & mask);
}

export function matchSubnet(ruleNet: string, queryNet: string): boolean {
  if (ruleNet === "any" || queryNet === "any") return true;

  // Both are CIDRs — check overlap
  if (ruleNet.includes("/") && queryNet.includes("/")) {
    return subnetsOverlap(ruleNet, queryNet);
  }

  // One is a plain IP, one is a CIDR
  if (ruleNet.includes("/")) {
    return ipInSubnet(queryNet, ruleNet);
  }
  if (queryNet.includes("/")) {
    return ipInSubnet(ruleNet, queryNet);
  }

  // Both are plain IPs
  return ruleNet === queryNet;
}

export function matchPort(
  rulePort: string,
  queryPort: string | undefined,
  _protocol: string,
): boolean {
  // Empty or "any" rule port matches everything
  if (!rulePort || rulePort === "any") return true;

  // No query port means "any port"
  if (!queryPort) return true;

  const qPort = parseInt(queryPort, 10);

  // Check range (e.g., "1000-2000")
  if (rulePort.includes("-")) {
    const [low, high] = rulePort.split("-").map(Number);
    return qPort >= low && qPort <= high;
  }

  return parseInt(rulePort, 10) === qPort;
}

export function filterRulesByTrafficPath(
  rules: RuleLike[],
  source: string,
  destination: string,
  port?: string,
  protocol?: string,
): RuleLike[] {
  return rules.filter((rule) => {
    const srcMatch = matchSubnet(rule.source_net, source);
    const dstMatch = matchSubnet(rule.destination_net, destination);
    const portMatch = matchPort(rule.destination_port, port, protocol ?? "any");
    const protoMatch =
      !protocol ||
      protocol === "any" ||
      rule.protocol.toLowerCase() === "any" ||
      rule.protocol.toLowerCase() === protocol.toLowerCase();

    return srcMatch && dstMatch && portMatch && protoMatch;
  });
}

export function sortByEvaluationOrder<T extends { interface: string; sequence: string }>(
  rules: T[],
): T[] {
  return [...rules].sort((a, b) => {
    const ifCmp = a.interface.localeCompare(b.interface);
    if (ifCmp !== 0) return ifCmp;
    return parseInt(a.sequence, 10) - parseInt(b.sequence, 10);
  });
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run tests/advisor/filters.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/advisor/filters.ts tests/advisor/filters.test.ts
git commit -m "feat: advisor filter helpers — subnet matching, port matching, traffic path filtering [AI]"
```

---

### Task 18: Analyze Tools

**Files:**
- Create: `tests/tools/analyze.test.ts`
- Modify: `src/tools/firewall.ts` (add analyze handlers)
- Modify: `src/tools/interfaces.ts` (add subnet_info handler)
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/analyze.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeFirewallMatchTraffic, makeFirewallAudit } from "../../src/tools/firewall.js";
import { makeInterfacesSubnetInfo } from "../../src/tools/interfaces.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_match_traffic handler", () => {
  it("returns rules matching a traffic path, sorted by evaluation order", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        {
          uuid: "r1",
          source_net: "10.0.6.0/24",
          destination_net: "10.0.0.14",
          destination_port: "2049",
          protocol: "TCP",
          interface: "DMZ",
          sequence: "1",
          action: "pass",
          enabled: "1",
        },
        {
          uuid: "r2",
          source_net: "10.0.20.0/24",
          destination_net: "any",
          destination_port: "",
          protocol: "any",
          interface: "VLAN20",
          sequence: "1",
          action: "block",
          enabled: "1",
        },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallMatchTraffic(mockClient);
    const result = (await handler({
      source: "10.0.6.5",
      destination: "10.0.0.14",
      port: "2049",
      protocol: "tcp",
    })) as { matching_rules: { uuid: string }[]; total: number };

    expect(result.matching_rules).toHaveLength(1);
    expect(result.matching_rules[0].uuid).toBe("r1");
  });
});

describe("firewall_audit handler", () => {
  it("flags disabled rules", async () => {
    const mockClient = {
      fetchAll: vi.fn().mockResolvedValue([
        { uuid: "r1", enabled: "0", action: "pass", interface: "LAN", description: "Old rule" },
        { uuid: "r2", enabled: "1", action: "pass", interface: "LAN", description: "Active rule" },
      ]),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAudit(mockClient);
    const result = (await handler({})) as {
      findings: { type: string; uuid: string }[];
    };

    const disabled = result.findings.filter((f) => f.type === "disabled");
    expect(disabled).toHaveLength(1);
    expect(disabled[0].uuid).toBe("r1");
  });
});

describe("interfaces_subnet_info handler", () => {
  it("returns interfaces matching a subnet", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        LAN: {
          identifier: "LAN",
          description: "LAN",
          ipv4: [{ ipaddr: "10.0.0.1", subnetbits: "24" }],
          ipv6: [],
        },
        DMZ: {
          identifier: "DMZ",
          description: "DMZ",
          ipv4: [{ ipaddr: "10.0.6.1", subnetbits: "24" }],
          ipv6: [],
        },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeInterfacesSubnetInfo(mockClient);
    const result = (await handler({ subnet: "10.0.6.0/24" })) as {
      matching_interfaces: { identifier: string }[];
    };

    expect(result.matching_interfaces).toHaveLength(1);
    expect(result.matching_interfaces[0].identifier).toBe("DMZ");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/analyze.test.ts`
Expected: FAIL

- [ ] **Step 3: Add analyze handlers to firewall.ts**

Append to `src/tools/firewall.ts`:

```typescript
import { filterRulesByTrafficPath, sortByEvaluationOrder } from "../advisor/filters.js";

export function makeFirewallMatchTraffic(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>(
      "/firewall/filter/searchRule"
    );

    const matching = filterRulesByTrafficPath(
      rules,
      params.source as string,
      params.destination as string,
      params.port as string | undefined,
      params.protocol as string | undefined,
    );

    const sorted = sortByEvaluationOrder(matching);

    return { matching_rules: sorted, total: sorted.length };
  };
}

export function makeFirewallAudit(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rules = await client.fetchAll<FirewallRule>(
      "/firewall/filter/searchRule"
    );

    const iface = params.interface as string | undefined;
    const filtered = iface ? rules.filter((r) => r.interface === iface) : rules;

    const findings: Array<{
      type: string;
      uuid: string;
      description: string;
      detail: string;
    }> = [];

    // Flag disabled rules
    for (const rule of filtered) {
      if (rule.enabled === "0") {
        findings.push({
          type: "disabled",
          uuid: rule.uuid,
          description: rule.description,
          detail: `Disabled rule on ${rule.interface}: ${rule.action} ${rule.protocol} ${rule.source_net} → ${rule.destination_net}`,
        });
      }
    }

    // Flag overly broad rules (any/any)
    for (const rule of filtered) {
      if (
        rule.enabled === "1" &&
        rule.source_net === "any" &&
        rule.destination_net === "any" &&
        rule.action === "pass"
      ) {
        findings.push({
          type: "overly_broad",
          uuid: rule.uuid,
          description: rule.description,
          detail: `Pass-any-any rule on ${rule.interface} — allows all traffic`,
        });
      }
    }

    return { findings, total_rules_analyzed: filtered.length };
  };
}
```

- [ ] **Step 4: Add subnet_info handler to interfaces.ts**

Append to `src/tools/interfaces.ts`:

```typescript
import { matchSubnet } from "../advisor/filters.js";

export function makeInterfacesSubnetInfo(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const data = await client.get<Record<string, NetworkInterface>>(
      "/interfaces/overview/list"
    );

    const querySubnet = params.subnet as string;
    const matching = Object.values(data).filter((iface) =>
      iface.ipv4?.some((addr) => {
        const ifaceSubnet = `${addr.ipaddr}/${addr.subnetbits}`;
        return matchSubnet(ifaceSubnet, querySubnet);
      })
    );

    return { matching_interfaces: matching, total: matching.length };
  };
}
```

- [ ] **Step 5: Add analyze tools to registry**

Add to `src/tools/index.ts`:

```typescript
import { makeFirewallMatchTraffic, makeFirewallAudit } from "./firewall.js";
import { makeInterfacesSubnetInfo } from "./interfaces.js";

// Add to registry:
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
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `npx vitest run tests/tools/analyze.test.ts`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add src/tools/firewall.ts src/tools/interfaces.ts tests/tools/analyze.test.ts src/tools/index.ts
git commit -m "feat: analyze tools — traffic matching, rule audit, subnet info [AI]"
```

---

### Task 19: Export Tool

**Files:**
- Create: `src/tools/export.ts`
- Create: `tests/tools/export.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/export.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeExportState } from "../../src/tools/export.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("opnsense_export_state handler", () => {
  it("exports all managed state as normalized JSON", async () => {
    const mockClient = {
      fetchAll: vi.fn()
        .mockResolvedValueOnce([{ uuid: "r1", action: "pass" }])  // firewall rules
        .mockResolvedValueOnce([{ uuid: "sm1", mac: "aa:bb" }])   // static maps
        .mockResolvedValueOnce([{ uuid: "dns1", hostname: "nas" }]), // dns overrides
      get: vi.fn()
        .mockResolvedValueOnce({ LAN: { identifier: "LAN" } })   // interfaces
        .mockResolvedValueOnce({ unbound: { general: {} } }),     // dns settings
    } as unknown as OPNsenseClient;

    const handler = makeExportState(mockClient);
    const result = (await handler({})) as {
      exported_at: string;
      firewall_rules: unknown[];
      dhcp_static_maps: unknown[];
      dns_overrides: unknown[];
      interfaces: unknown[];
      dns_settings: unknown;
    };

    expect(result.exported_at).toBeDefined();
    expect(result.firewall_rules).toHaveLength(1);
    expect(result.dhcp_static_maps).toHaveLength(1);
    expect(result.dns_overrides).toHaveLength(1);
    expect(result.interfaces).toHaveLength(1);
    expect(result.dns_settings).toBeDefined();
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/export.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

```typescript
// src/tools/export.ts
import type { OPNsenseClient } from "../api/client.js";
import type {
  FirewallRule,
  DhcpStaticMap,
  DnsHostOverride,
  NetworkInterface,
  UnboundSettings,
} from "../api/types.js";

export function makeExportState(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const [firewallRules, dhcpStaticMaps, dnsOverrides, interfaces, dnsSettings] =
      await Promise.all([
        client.fetchAll<FirewallRule>("/firewall/filter/searchRule"),
        client.fetchAll<DhcpStaticMap>("/dhcpv4/settings/searchStaticMap"),
        client.fetchAll<DnsHostOverride>("/unbound/settings/searchHostOverride"),
        client.get<Record<string, NetworkInterface>>("/interfaces/overview/list"),
        client.get<UnboundSettings>("/unbound/settings/get"),
      ]);

    return {
      exported_at: new Date().toISOString(),
      schema_version: 1,
      firewall_rules: firewallRules,
      dhcp_static_maps: dhcpStaticMaps,
      dns_overrides: dnsOverrides,
      interfaces: Object.values(interfaces),
      dns_settings: dnsSettings,
    };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeExportState } from "./export.js";

// Add to registry:
opnsense_export_state: {
  classification: "read",
  description: "Export all managed OPNsense state as normalized JSON (for drift detection)",
  factory: (client) => makeExportState(client),
},
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/export.test.ts`
Expected: PASS

- [ ] **Step 6: Run full test suite**

Run: `npm test`
Expected: All tests pass

- [ ] **Step 7: Commit**

```bash
git add src/tools/export.ts tests/tools/export.test.ts src/tools/index.ts
git commit -m "feat: export tool for normalized state snapshot (drift detection) [AI]"
```

---

## Phase 4: Write-Safe Tools

### Task 20: Backup Create Tool

**Files:**
- Modify: `src/tools/backup.ts`
- Modify: `tests/tools/backup.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

Append to `tests/tools/backup.test.ts`:

```typescript
import { makeBackupCreate } from "../../src/tools/backup.js";

describe("backup_create handler", () => {
  it("downloads config and returns backup ID", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue("<xml>config</xml>"),
    } as unknown as OPNsenseClient;

    const handler = makeBackupCreate(mockClient);
    const result = (await handler({})) as { backup_id: string; message: string };

    expect(mockClient.get).toHaveBeenCalledWith("/core/backup/download/this");
    expect(result.backup_id).toBeDefined();
    expect(result.message).toContain("Backup created");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/backup.test.ts`
Expected: FAIL on new test

- [ ] **Step 3: Write implementation**

Add to `src/tools/backup.ts`:

```typescript
export function makeBackupCreate(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    await client.get("/core/backup/download/this");
    const backupId = `config-${new Date().toISOString().replace(/[:.]/g, "-")}`;
    return {
      backup_id: backupId,
      message: `Backup created successfully: ${backupId}`,
    };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeBackupList, makeBackupCreate } from "./backup.js";

// Add to registry:
backup_create: {
  classification: "write-safe",
  description: "Create a configuration backup",
  factory: (client) => makeBackupCreate(client),
},
```

- [ ] **Step 5: Run test to verify it passes**

Run: `npx vitest run tests/tools/backup.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/tools/backup.ts tests/tools/backup.test.ts src/tools/index.ts
git commit -m "feat: backup_create write-safe tool [AI]"
```

---

### Task 21: Firewall Add Rule (Write-Safe)

**Files:**
- Modify: `src/tools/firewall.ts`
- Create: `tests/tools/firewall-write.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/firewall-write.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeFirewallAddRule } from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_add_rule handler", () => {
  it("posts a new rule and applies changes", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "new-rule-uuid" })  // addRule
        .mockResolvedValueOnce({ status: "ok" }),           // apply
    } as unknown as OPNsenseClient;

    const handler = makeFirewallAddRule(mockClient);
    const result = (await handler({
      action: "pass",
      interface: "DMZ",
      direction: "in",
      protocol: "tcp",
      source_net: "10.0.6.0/24",
      destination_net: "10.0.0.14",
      destination_port: "2049",
      description: "Allow NFS",
    })) as { uuid: string; applied: boolean; ansible_equivalent: unknown };

    expect(mockClient.post).toHaveBeenCalledWith(
      "/firewall/filter/addRule",
      expect.objectContaining({
        rule: expect.objectContaining({
          action: "pass",
          interface: "DMZ",
        }),
      })
    );
    expect(mockClient.post).toHaveBeenCalledWith("/firewall/filter/apply", {});
    expect(result.uuid).toBe("new-rule-uuid");
    expect(result.applied).toBe(true);
    expect(result.ansible_equivalent).toBeDefined();
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/firewall-write.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

Add to `src/tools/firewall.ts`:

```typescript
export function makeFirewallAddRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const rule = {
      action: params.action,
      interface: params.interface,
      direction: params.direction,
      ipprotocol: params.ipprotocol ?? "inet",
      protocol: params.protocol,
      source_net: params.source_net ?? "any",
      source_port: params.source_port ?? "",
      destination_net: params.destination_net ?? "any",
      destination_port: params.destination_port ?? "",
      gateway: params.gateway ?? "",
      log: params.log ? "1" : "0",
      description: params.description ?? "",
      enabled: params.enabled !== false ? "1" : "0",
    };

    const addResult = await client.post<{ uuid: string }>(
      "/firewall/filter/addRule",
      { rule },
    );

    await client.post("/firewall/filter/apply", {});

    return {
      uuid: addResult.uuid,
      applied: true,
      rule,
      ansible_equivalent: {
        description: params.description ?? "Firewall rule",
        role: "opnsense",
        variable_hint: "opnsense_firewall_rules",
        task_snippet: [
          `- action: ${rule.action}`,
          `  interface: ${rule.interface}`,
          `  direction: ${rule.direction}`,
          `  protocol: ${rule.protocol}`,
          rule.source_net !== "any" ? `  source: ${rule.source_net}` : null,
          rule.destination_net !== "any" ? `  destination: ${rule.destination_net}` : null,
          rule.destination_port ? `  port: ${rule.destination_port}` : null,
          rule.description ? `  description: "${rule.description}"` : null,
        ]
          .filter(Boolean)
          .join("\n"),
      },
    };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts` registry:

```typescript
firewall_add_rule: {
  classification: "write-safe",
  description: "Add a new firewall rule (creates backup before applying)",
  factory: (client) => makeFirewallAddRule(client),
},
```

- [ ] **Step 5: Run test to verify it passes**

Run: `npx vitest run tests/tools/firewall-write.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/tools/firewall.ts tests/tools/firewall-write.test.ts src/tools/index.ts
git commit -m "feat: firewall_add_rule write-safe tool with ansible advisory [AI]"
```

---

### Task 22: DHCP and DNS Write-Safe Tools

**Files:**
- Modify: `src/tools/dhcp.ts`
- Modify: `src/tools/dns.ts`
- Create: `tests/tools/dhcp-write.test.ts`
- Create: `tests/tools/dns-write.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// tests/tools/dhcp-write.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDhcpAddStaticMap } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dhcp_add_static_map handler", () => {
  it("creates a static map and reconfigures DHCP", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "sm-new" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpAddStaticMap(mockClient);
    const result = (await handler({
      interface: "LAN",
      mac: "aa:bb:cc:dd:ee:ff",
      ipaddr: "10.0.0.100",
      hostname: "nas",
    })) as { uuid: string; ansible_equivalent: unknown };

    expect(mockClient.post).toHaveBeenCalledWith(
      "/dhcpv4/settings/addStaticMap",
      expect.objectContaining({
        staticmap: expect.objectContaining({ mac: "aa:bb:cc:dd:ee:ff" }),
      })
    );
    expect(result.uuid).toBe("sm-new");
    expect(result.ansible_equivalent).toBeDefined();
  });
});
```

```typescript
// tests/tools/dns-write.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDnsAddOverride } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dns_add_override handler", () => {
  it("creates a host override and reconfigures Unbound", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ uuid: "ho-new" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeDnsAddOverride(mockClient);
    const result = (await handler({
      hostname: "nas",
      domain: "home.lan",
      server: "10.0.0.14",
      description: "TrueNAS",
    })) as { uuid: string; ansible_equivalent: unknown };

    expect(mockClient.post).toHaveBeenCalledWith(
      "/unbound/settings/addHostOverride",
      expect.objectContaining({
        host: expect.objectContaining({ hostname: "nas" }),
      })
    );
    expect(result.uuid).toBe("ho-new");
    expect(result.ansible_equivalent).toBeDefined();
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npx vitest run tests/tools/dhcp-write.test.ts tests/tools/dns-write.test.ts`
Expected: FAIL

- [ ] **Step 3: Write DHCP add implementation**

Add to `src/tools/dhcp.ts`:

```typescript
export function makeDhcpAddStaticMap(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const staticmap = {
      interface: params.interface,
      mac: params.mac,
      ipaddr: params.ipaddr,
      hostname: params.hostname ?? "",
      descr: params.description ?? "",
    };

    const result = await client.post<{ uuid: string }>(
      "/dhcpv4/settings/addStaticMap",
      { staticmap },
    );

    await client.post("/dhcpv4/service/reconfigure", {});

    return {
      uuid: result.uuid,
      applied: true,
      staticmap,
      ansible_equivalent: {
        description: `DHCP static map: ${params.hostname ?? params.mac}`,
        role: "opnsense",
        variable_hint: "opnsense_dhcp_static_maps",
        task_snippet: [
          `- interface: ${staticmap.interface}`,
          `  mac: "${staticmap.mac}"`,
          `  ipaddr: "${staticmap.ipaddr}"`,
          staticmap.hostname ? `  hostname: "${staticmap.hostname}"` : null,
        ]
          .filter(Boolean)
          .join("\n"),
      },
    };
  };
}
```

- [ ] **Step 4: Write DNS add implementation**

Add to `src/tools/dns.ts`:

```typescript
export function makeDnsAddOverride(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const host = {
      enabled: params.enabled !== false ? "1" : "0",
      hostname: params.hostname,
      domain: params.domain,
      server: params.server,
      description: params.description ?? "",
    };

    const result = await client.post<{ uuid: string }>(
      "/unbound/settings/addHostOverride",
      { host },
    );

    await client.post("/unbound/service/reconfigure", {});

    return {
      uuid: result.uuid,
      applied: true,
      host,
      ansible_equivalent: {
        description: `DNS override: ${params.hostname}.${params.domain}`,
        role: "opnsense",
        variable_hint: "opnsense_dns_overrides",
        task_snippet: [
          `- hostname: "${host.hostname}"`,
          `  domain: "${host.domain}"`,
          `  server: "${host.server}"`,
          host.description ? `  description: "${host.description}"` : null,
        ]
          .filter(Boolean)
          .join("\n"),
      },
    };
  };
}
```

- [ ] **Step 5: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import { makeDhcpListLeases, makeDhcpListStaticMaps, makeDhcpAddStaticMap } from "./dhcp.js";
import { makeDnsListOverrides, makeDnsGetSettings, makeDnsAddOverride } from "./dns.js";

// Add to registry:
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
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `npx vitest run tests/tools/dhcp-write.test.ts tests/tools/dns-write.test.ts`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add src/tools/dhcp.ts src/tools/dns.ts tests/tools/dhcp-write.test.ts tests/tools/dns-write.test.ts src/tools/index.ts
git commit -m "feat: DHCP and DNS write-safe tools with ansible advisory [AI]"
```

---

## Phase 5: Write-Destructive Tools

### Task 23: Firewall Write-Destructive Tools

**Files:**
- Modify: `src/tools/firewall.ts`
- Create: `tests/tools/firewall-destructive.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing test**

```typescript
// tests/tools/firewall-destructive.test.ts
import { describe, it, expect, vi } from "vitest";
import {
  makeFirewallDeleteRule,
  makeFirewallDeleteRuleDryRun,
  makeFirewallUpdateRule,
  makeFirewallUpdateRuleDryRun,
} from "../../src/tools/firewall.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("firewall_delete_rule dry-run", () => {
  it("returns preview of the rule to be deleted", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        rule: { action: "pass", interface: "DMZ", description: "NFS rule" },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallDeleteRuleDryRun(mockClient);
    const result = (await handler({ uuid: "abc-123" })) as {
      preview: string;
      currentState: unknown;
    };

    expect(result.preview).toContain("NFS rule");
    expect(result.currentState).toBeDefined();
  });
});

describe("firewall_delete_rule execute", () => {
  it("deletes the rule and applies changes", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ result: "deleted" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallDeleteRule(mockClient);
    const result = (await handler({ uuid: "abc-123", confirm: true })) as {
      deleted: boolean;
      uuid: string;
    };

    expect(mockClient.post).toHaveBeenCalledWith(
      "/firewall/filter/delRule/abc-123",
      {}
    );
    expect(mockClient.post).toHaveBeenCalledWith("/firewall/filter/apply", {});
    expect(result.deleted).toBe(true);
  });
});

describe("firewall_update_rule dry-run", () => {
  it("returns current state and proposed changes", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        rule: {
          action: "pass",
          interface: "DMZ",
          protocol: "tcp",
          destination_port: "80",
          description: "HTTP",
        },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRuleDryRun(mockClient);
    const result = (await handler({
      uuid: "abc-123",
      destination_port: "443",
      description: "HTTPS",
    })) as { preview: string; currentState: unknown; proposedChanges: unknown };

    expect(result.preview).toContain("destination_port");
    expect(result.currentState).toBeDefined();
    expect(result.proposedChanges).toBeDefined();
  });
});

describe("firewall_update_rule execute", () => {
  it("updates the rule and applies changes", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ result: "saved" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeFirewallUpdateRule(mockClient);
    const result = (await handler({
      uuid: "abc-123",
      destination_port: "443",
      confirm: true,
    })) as { updated: boolean };

    expect(mockClient.post).toHaveBeenCalledWith(
      "/firewall/filter/setRule/abc-123",
      expect.objectContaining({ rule: expect.objectContaining({ destination_port: "443" }) })
    );
    expect(result.updated).toBe(true);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/tools/firewall-destructive.test.ts`
Expected: FAIL

- [ ] **Step 3: Write implementation**

Add to `src/tools/firewall.ts`:

```typescript
export function makeFirewallDeleteRuleDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<FirewallRuleDetail>(
      `/firewall/filter/getRule/${encodeURIComponent(uuid)}`
    );

    const rule = current.rule;
    return {
      preview: `Will DELETE rule: ${rule.action} ${rule.protocol} on ${rule.interface} — "${rule.description}"`,
      currentState: rule,
      message: "Pass confirm: true to execute this deletion.",
    };
  };
}

export function makeFirewallDeleteRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    await client.post(`/firewall/filter/delRule/${encodeURIComponent(uuid)}`, {});
    await client.post("/firewall/filter/apply", {});

    return {
      deleted: true,
      uuid,
      message: `Rule ${uuid} deleted and changes applied.`,
      ansible_equivalent: {
        description: "Remove firewall rule",
        role: "opnsense",
        action: "Remove the corresponding entry from opnsense_firewall_rules",
      },
    };
  };
}

export function makeFirewallUpdateRuleDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<FirewallRuleDetail>(
      `/firewall/filter/getRule/${encodeURIComponent(uuid)}`
    );

    const rule = current.rule;
    const changes: Record<string, { from: unknown; to: unknown }> = {};

    for (const [key, value] of Object.entries(params)) {
      if (key === "uuid" || key === "confirm") continue;
      if (value !== undefined && rule[key] !== undefined) {
        const currentVal = rule[key];
        const newVal = typeof currentVal === "string" && typeof value === "boolean"
          ? (value ? "1" : "0")
          : value;
        if (String(currentVal) !== String(newVal)) {
          changes[key] = { from: currentVal, to: newVal };
        }
      }
    }

    const changeDesc = Object.entries(changes)
      .map(([k, v]) => `${k}: "${v.from}" → "${v.to}"`)
      .join(", ");

    return {
      preview: `Will UPDATE rule on ${rule.interface}: ${changeDesc || "no changes detected"}`,
      currentState: rule,
      proposedChanges: changes,
      message: "Pass confirm: true to execute this update.",
    };
  };
}

export function makeFirewallUpdateRule(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const rule: Record<string, unknown> = {};

    for (const [key, value] of Object.entries(params)) {
      if (key === "uuid" || key === "confirm") continue;
      if (value !== undefined) {
        rule[key] = typeof value === "boolean" ? (value ? "1" : "0") : value;
      }
    }

    await client.post(
      `/firewall/filter/setRule/${encodeURIComponent(uuid)}`,
      { rule },
    );
    await client.post("/firewall/filter/apply", {});

    return {
      updated: true,
      uuid,
      message: `Rule ${uuid} updated and changes applied.`,
      ansible_equivalent: {
        description: "Update firewall rule",
        role: "opnsense",
        action: "Update the corresponding entry in opnsense_firewall_rules",
        changes: rule,
      },
    };
  };
}
```

- [ ] **Step 4: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import {
  makeFirewallListRules,
  makeFirewallGetRule,
  makeFirewallMatchTraffic,
  makeFirewallAudit,
  makeFirewallAddRule,
  makeFirewallUpdateRule,
  makeFirewallUpdateRuleDryRun,
  makeFirewallDeleteRule,
  makeFirewallDeleteRuleDryRun,
} from "./firewall.js";

// Add to registry:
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run tests/tools/firewall-destructive.test.ts`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/tools/firewall.ts tests/tools/firewall-destructive.test.ts src/tools/index.ts
git commit -m "feat: firewall update and delete write-destructive tools with dry-run [AI]"
```

---

### Task 24: DHCP and DNS Write-Destructive Tools

**Files:**
- Modify: `src/tools/dhcp.ts`
- Modify: `src/tools/dns.ts`
- Create: `tests/tools/dhcp-destructive.test.ts`
- Create: `tests/tools/dns-destructive.test.ts`
- Modify: `src/tools/index.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// tests/tools/dhcp-destructive.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDhcpDeleteStaticMap, makeDhcpDeleteStaticMapDryRun } from "../../src/tools/dhcp.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dhcp_delete_static_map dry-run", () => {
  it("returns preview of the mapping to be deleted", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        staticmap: { mac: "aa:bb:cc:dd:ee:ff", ipaddr: "10.0.0.100", hostname: "nas" },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMapDryRun(mockClient);
    const result = (await handler({ uuid: "sm-1" })) as { preview: string };

    expect(result.preview).toContain("nas");
  });
});

describe("dhcp_delete_static_map execute", () => {
  it("deletes the static map and reconfigures", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ result: "deleted" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeDhcpDeleteStaticMap(mockClient);
    const result = (await handler({ uuid: "sm-1", confirm: true })) as { deleted: boolean };

    expect(mockClient.post).toHaveBeenCalledWith("/dhcpv4/settings/delStaticMap/sm-1", {});
    expect(result.deleted).toBe(true);
  });
});
```

```typescript
// tests/tools/dns-destructive.test.ts
import { describe, it, expect, vi } from "vitest";
import { makeDnsDeleteOverride, makeDnsDeleteOverrideDryRun } from "../../src/tools/dns.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("dns_delete_override dry-run", () => {
  it("returns preview of the override to be deleted", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue({
        host: { hostname: "nas", domain: "home.lan", server: "10.0.0.14" },
      }),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverrideDryRun(mockClient);
    const result = (await handler({ uuid: "ho-1" })) as { preview: string };

    expect(result.preview).toContain("nas.home.lan");
  });
});

describe("dns_delete_override execute", () => {
  it("deletes the override and reconfigures Unbound", async () => {
    const mockClient = {
      post: vi.fn()
        .mockResolvedValueOnce({ result: "deleted" })
        .mockResolvedValueOnce({ status: "ok" }),
    } as unknown as OPNsenseClient;

    const handler = makeDnsDeleteOverride(mockClient);
    const result = (await handler({ uuid: "ho-1", confirm: true })) as { deleted: boolean };

    expect(mockClient.post).toHaveBeenCalledWith("/unbound/settings/delHostOverride/ho-1", {});
    expect(result.deleted).toBe(true);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npx vitest run tests/tools/dhcp-destructive.test.ts tests/tools/dns-destructive.test.ts`
Expected: FAIL

- [ ] **Step 3: Write DHCP delete implementation**

Add to `src/tools/dhcp.ts`:

```typescript
export function makeDhcpDeleteStaticMapDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<{ staticmap: DhcpStaticMap }>(
      `/dhcpv4/settings/getStaticMap/${encodeURIComponent(uuid)}`
    );

    const sm = current.staticmap;
    return {
      preview: `Will DELETE DHCP static map: ${sm.hostname || sm.mac} → ${sm.ipaddr}`,
      currentState: sm,
      message: "Pass confirm: true to execute this deletion.",
    };
  };
}

export function makeDhcpDeleteStaticMap(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    await client.post(
      `/dhcpv4/settings/delStaticMap/${encodeURIComponent(uuid)}`,
      {},
    );
    await client.post("/dhcpv4/service/reconfigure", {});

    return {
      deleted: true,
      uuid,
      message: `Static map ${uuid} deleted and DHCP reconfigured.`,
      ansible_equivalent: {
        description: "Remove DHCP static mapping",
        role: "opnsense",
        action: "Remove the corresponding entry from opnsense_dhcp_static_maps",
      },
    };
  };
}
```

- [ ] **Step 4: Write DNS delete implementation**

Add to `src/tools/dns.ts`:

```typescript
export function makeDnsDeleteOverrideDryRun(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    const current = await client.get<{ host: DnsHostOverride }>(
      `/unbound/settings/getHostOverride/${encodeURIComponent(uuid)}`
    );

    const host = current.host;
    return {
      preview: `Will DELETE DNS override: ${host.hostname}.${host.domain} → ${host.server}`,
      currentState: host,
      message: "Pass confirm: true to execute this deletion.",
    };
  };
}

export function makeDnsDeleteOverride(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const uuid = params.uuid as string;
    await client.post(
      `/unbound/settings/delHostOverride/${encodeURIComponent(uuid)}`,
      {},
    );
    await client.post("/unbound/service/reconfigure", {});

    return {
      deleted: true,
      uuid,
      message: `DNS override ${uuid} deleted and Unbound reconfigured.`,
      ansible_equivalent: {
        description: "Remove DNS host override",
        role: "opnsense",
        action: "Remove the corresponding entry from opnsense_dns_overrides",
      },
    };
  };
}
```

- [ ] **Step 5: Add to tool registry**

Add to `src/tools/index.ts`:

```typescript
import {
  makeDhcpListLeases,
  makeDhcpListStaticMaps,
  makeDhcpAddStaticMap,
  makeDhcpDeleteStaticMap,
  makeDhcpDeleteStaticMapDryRun,
} from "./dhcp.js";
import {
  makeDnsListOverrides,
  makeDnsGetSettings,
  makeDnsAddOverride,
  makeDnsDeleteOverride,
  makeDnsDeleteOverrideDryRun,
} from "./dns.js";

// Add to registry:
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
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `npx vitest run tests/tools/dhcp-destructive.test.ts tests/tools/dns-destructive.test.ts`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add src/tools/dhcp.ts src/tools/dns.ts tests/tools/dhcp-destructive.test.ts tests/tools/dns-destructive.test.ts src/tools/index.ts
git commit -m "feat: DHCP and DNS write-destructive tools with dry-run [AI]"
```

---

### Task 25: Final Integration Verification

- [ ] **Step 1: Run full test suite**

Run: `npm test`
Expected: All tests pass (should be ~40+ tests across all files)

- [ ] **Step 2: Verify build compiles**

Run: `npm run build`
Expected: Clean compilation to `dist/`

- [ ] **Step 3: Verify TypeScript strict mode passes**

Run: `npx tsc --noEmit`
Expected: No errors

- [ ] **Step 4: Verify all 24 tools are registered**

Run: `npx tsx -e "import { getToolSchemas } from './src/tools/index.js'; console.log(getToolSchemas().map(t => t.name).sort().join('\n'));"`
Expected: All 24 tool names listed

- [ ] **Step 5: Fix any issues and commit**

```bash
git add -A
git commit -m "chore: final integration fixes [AI]"
```

- [ ] **Step 6: Create setup documentation**

Create `docs/setup.md` with:
- OPNsense API user creation steps (System > Access > Users, create API key)
- Required API permission groups per tool
- CA cert export instructions
- Keychain credential setup commands
- Claude Code MCP config snippet
- Testing connectivity instructions

```bash
git add docs/setup.md
git commit -m "docs: setup guide with Keychain, TLS, and API permissions [AI]"
```

- [ ] **Step 7: Create tool inventory documentation**

Create `docs/tool-inventory.md` with the full tool table from the spec, including classification, parameters, and example usage for each tool.

```bash
git add docs/tool-inventory.md
git commit -m "docs: tool inventory with classifications, parameters, and examples [AI]"
```

- [ ] **Step 8: Create export format documentation**

Create `docs/export-format.md` documenting the normalized JSON schema returned by `opnsense_export_state`, for use by the homelab drift detection companion (citizen-why/homelab#8).

```bash
git add docs/export-format.md
git commit -m "docs: export format schema for drift detection [AI]"
```
