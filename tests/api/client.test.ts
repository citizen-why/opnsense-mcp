// tests/api/client.test.ts
import { describe, it, expect, vi, beforeEach } from "vitest";
import { OPNsenseClient } from "../../src/api/client.js";
import type { AppConfig } from "../../src/config.js";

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
    const { writeFileSync } = await import("node:fs");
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
