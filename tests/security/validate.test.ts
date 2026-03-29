// tests/security/validate.test.ts
import { describe, it, expect } from "vitest";
import { schemas } from "../../src/security/validate.js";

describe("validation schemas", () => {
  describe("firewall_list_rules", () => {
    it("accepts valid params with interface", () => {
      const result = schemas.firewall_list_rules.safeParse({ interface: "LAN" });
      expect(result.success).toBe(true);
    });

    it("accepts empty params (list all)", () => {
      const result = schemas.firewall_list_rules.safeParse({});
      expect(result.success).toBe(true);
    });

    it("rejects invalid interface type", () => {
      const result = schemas.firewall_list_rules.safeParse({ interface: 123 });
      expect(result.success).toBe(false);
    });
  });

  describe("firewall_get_rule", () => {
    it("requires uuid", () => {
      const result = schemas.firewall_get_rule.safeParse({});
      expect(result.success).toBe(false);
    });

    it("accepts valid uuid", () => {
      const result = schemas.firewall_get_rule.safeParse({ uuid: "abc-123-def" });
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
      const result = schemas.firewall_delete_rule.safeParse({ uuid: "abc-123", confirm: true });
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
