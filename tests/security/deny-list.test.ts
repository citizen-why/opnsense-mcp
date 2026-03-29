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
      match: { tools: ["firewall_delete_rule", "firewall_update_rule"], params: { interface: ["wan", "WAN"] } },
      condition: "interface_is_wan",
    },
    {
      id: "protect-management-interface",
      description: "Prevent operations on management interface",
      match: { tools: ["firewall_delete_rule", "firewall_update_rule"], params: {} },
      condition: "interface_is_management",
    },
    {
      id: "no-bulk-delete",
      description: "Prevent rapid bulk deletions",
      match: { tools: ["firewall_delete_rule"], params: {} },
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
    const result = denyList.check("firewall_delete_rule", { uuid: "abc", interface: "WAN" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-wan-interface");
  });

  it("blocks operations on management interface", () => {
    const result = denyList.check("firewall_delete_rule", { uuid: "abc", interface: "LAN" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-management-interface");
  });

  it("allows operations on non-protected interfaces", () => {
    const result = denyList.check("firewall_delete_rule", { uuid: "abc", interface: "DMZ" });
    expect(result.denied).toBe(false);
  });

  it("does not apply deny-list to read tools", () => {
    const result = denyList.check("firewall_list_rules", { interface: "WAN" });
    expect(result.denied).toBe(false);
  });

  it("detects bulk delete operations", () => {
    for (let i = 0; i < 3; i++) {
      const result = denyList.check("firewall_delete_rule", { uuid: `rule-${i}`, interface: "DMZ" });
      expect(result.denied).toBe(false);
    }
    const result = denyList.check("firewall_delete_rule", { uuid: "rule-3", interface: "DMZ" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("no-bulk-delete");
  });
});
