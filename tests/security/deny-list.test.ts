import { describe, it, expect, beforeEach } from "vitest";
import { DenyList, type DenyListConfig, type RuleFetcher } from "../../src/security/deny-list.js";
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
      id: "protect-api-access",
      description: "Prevent deleting rules that permit API access",
      match: { tools: ["firewall_delete_rule"], params: {} },
      condition: "rule_permits_api_access",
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

  it("blocks operations on WAN interface by param match", async () => {
    const result = await denyList.check("firewall_delete_rule", { uuid: "abc", interface: "WAN" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-wan-interface");
  });

  it("blocks operations on management interface", async () => {
    const result = await denyList.check("firewall_delete_rule", { uuid: "abc", interface: "LAN" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("protect-management-interface");
  });

  it("allows operations on non-protected interfaces", async () => {
    const result = await denyList.check("firewall_delete_rule", { uuid: "abc", interface: "DMZ" });
    expect(result.denied).toBe(false);
  });

  it("does not apply deny-list to read tools", async () => {
    const result = await denyList.check("firewall_list_rules", { interface: "WAN" });
    expect(result.denied).toBe(false);
  });

  it("detects bulk delete operations", async () => {
    for (let i = 0; i < 3; i++) {
      const result = await denyList.check("firewall_delete_rule", { uuid: `rule-${i}`, interface: "DMZ" });
      expect(result.denied).toBe(false);
    }
    const result = await denyList.check("firewall_delete_rule", { uuid: "rule-3", interface: "DMZ" });
    expect(result.denied).toBe(true);
    expect(result.ruleId).toBe("no-bulk-delete");
  });

  describe("rule_permits_api_access", () => {
    it("blocks deleting a rule that permits access to OPNsense API port", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "DMZ",
        destination_net: "10.0.0.1",
        destination_port: "443",
        source_net: "any",
      });
      const result = await denyList.check("firewall_delete_rule", { uuid: "some-uuid", interface: "DMZ" }, fetcher);
      expect(result.denied).toBe(true);
      expect(result.ruleId).toBe("protect-api-access");
    });

    it("blocks deleting a rule with 'any' destination that could reach the API port", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "DMZ",
        destination_net: "any",
        destination_port: "any",
        source_net: "any",
      });
      const result = await denyList.check("firewall_delete_rule", { uuid: "some-uuid", interface: "DMZ" }, fetcher);
      expect(result.denied).toBe(true);
      expect(result.ruleId).toBe("protect-api-access");
    });

    it("allows deleting a rule that does not target the API port", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "DMZ",
        destination_net: "192.168.1.0/24",
        destination_port: "80",
        source_net: "any",
      });
      const result = await denyList.check("firewall_delete_rule", { uuid: "some-uuid", interface: "DMZ" }, fetcher);
      expect(result.denied).toBe(false);
    });

    it("allows deleting when no ruleFetcher is provided", async () => {
      const result = await denyList.check("firewall_delete_rule", { uuid: "some-uuid", interface: "DMZ" });
      expect(result.denied).toBe(false);
    });

    it("does not trigger for firewall_update_rule", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "DMZ",
        destination_net: "10.0.0.1",
        destination_port: "443",
        source_net: "any",
      });
      const result = await denyList.check("firewall_update_rule", { uuid: "some-uuid", interface: "DMZ" }, fetcher);
      // protect-api-access only matches firewall_delete_rule, so denied should be false
      expect(result.denied).toBe(false);
    });
  });

  describe("interface lookup via ruleFetcher", () => {
    it("blocks delete when fetched rule is on WAN and no interface param is provided", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "WAN",
        destination_net: "192.168.1.0/24",
        destination_port: "80",
        source_net: "any",
      });
      const result = await denyList.check("firewall_delete_rule", { uuid: "some-uuid" }, fetcher);
      expect(result.denied).toBe(true);
      expect(result.ruleId).toBe("protect-wan-interface");
    });

    it("blocks delete when fetched rule is on management interface and no interface param is provided", async () => {
      const fetcher: RuleFetcher = async (_uuid) => ({
        interface: "LAN",
        destination_net: "192.168.1.0/24",
        destination_port: "80",
        source_net: "any",
      });
      // Use a config where no API access rule is present to isolate the management check
      const simpleConfig: DenyListConfig = {
        version: 1,
        rules: [
          {
            id: "protect-management-interface",
            description: "Prevent operations on management interface",
            match: { tools: ["firewall_delete_rule", "firewall_update_rule"], params: {} },
            condition: "interface_is_management",
          },
        ],
      };
      const dl = new DenyList(simpleConfig, mockAppConfig);
      const result = await dl.check("firewall_delete_rule", { uuid: "some-uuid" }, fetcher);
      expect(result.denied).toBe(true);
      expect(result.ruleId).toBe("protect-management-interface");
    });
  });
});
