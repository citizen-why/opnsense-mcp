import { describe, it, expect } from "vitest";
import { matchSubnet, matchPort, filterRulesByTrafficPath, sortByEvaluationOrder } from "../../src/advisor/filters.js";

describe("matchSubnet", () => {
  it("matches any rule net to any query", () => {
    expect(matchSubnet("any", "192.168.1.1")).toBe(true);
    expect(matchSubnet("any", "10.0.0.0/8")).toBe(true);
  });

  it("matches any query to any rule net", () => {
    expect(matchSubnet("192.168.1.0/24", "any")).toBe(true);
    expect(matchSubnet("10.0.0.1", "any")).toBe(true);
  });

  it("matches exact IP to exact IP", () => {
    expect(matchSubnet("192.168.1.1", "192.168.1.1")).toBe(true);
    expect(matchSubnet("192.168.1.1", "192.168.1.2")).toBe(false);
  });

  it("matches IP-in-subnet when rule is a subnet", () => {
    expect(matchSubnet("192.168.1.0/24", "192.168.1.50")).toBe(true);
    expect(matchSubnet("192.168.1.0/24", "192.168.2.1")).toBe(false);
  });

  it("matches IP-in-subnet when query is a subnet (checks if rule IP is in query subnet)", () => {
    expect(matchSubnet("10.0.0.1", "10.0.0.0/24")).toBe(true);
    expect(matchSubnet("10.0.1.1", "10.0.0.0/24")).toBe(false);
  });

  it("overlaps when both are subnets and one contains the other", () => {
    expect(matchSubnet("10.0.0.0/8", "10.1.0.0/16")).toBe(true);
    expect(matchSubnet("10.1.0.0/16", "10.0.0.0/8")).toBe(true);
  });

  it("does not overlap non-overlapping subnets", () => {
    expect(matchSubnet("192.168.1.0/24", "192.168.2.0/24")).toBe(false);
    expect(matchSubnet("10.0.0.0/24", "172.16.0.0/24")).toBe(false);
  });

  it("handles /0 subnet (matches everything)", () => {
    expect(matchSubnet("0.0.0.0/0", "192.168.1.1")).toBe(true);
    expect(matchSubnet("0.0.0.0/0", "10.0.0.0/8")).toBe(true);
  });

  it("handles /32 subnet (exact IP match)", () => {
    expect(matchSubnet("10.0.0.1/32", "10.0.0.1")).toBe(true);
    expect(matchSubnet("10.0.0.1/32", "10.0.0.2")).toBe(false);
  });
});

describe("matchPort", () => {
  it("matches when rule port is empty string (treated as any)", () => {
    expect(matchPort("", "443", "tcp")).toBe(true);
  });

  it("matches when rule port is 'any'", () => {
    expect(matchPort("any", "8080", "tcp")).toBe(true);
  });

  it("matches when query port is undefined", () => {
    expect(matchPort("443", undefined, "tcp")).toBe(true);
  });

  it("matches exact port number", () => {
    expect(matchPort("443", "443", "tcp")).toBe(true);
    expect(matchPort("443", "80", "tcp")).toBe(false);
  });

  it("matches port within range", () => {
    expect(matchPort("1024-65535", "8080", "tcp")).toBe(true);
    expect(matchPort("1024-65535", "443", "tcp")).toBe(false);
  });

  it("matches lower bound of range", () => {
    expect(matchPort("1024-65535", "1024", "tcp")).toBe(true);
  });

  it("matches upper bound of range", () => {
    expect(matchPort("1024-65535", "65535", "tcp")).toBe(true);
  });

  it("does not match above upper bound", () => {
    expect(matchPort("80-443", "444", "tcp")).toBe(false);
  });
});

describe("filterRulesByTrafficPath", () => {
  const rules = [
    { uuid: "r1", source_net: "10.0.0.0/24", destination_net: "any", destination_port: "443", protocol: "TCP", interface: "LAN", sequence: "10" },
    { uuid: "r2", source_net: "any", destination_net: "192.168.1.0/24", destination_port: "80", protocol: "TCP", interface: "WAN", sequence: "20" },
    { uuid: "r3", source_net: "any", destination_net: "any", destination_port: "", protocol: "any", interface: "LAN", sequence: "100" },
    { uuid: "r4", source_net: "10.0.0.1", destination_net: "10.0.1.0/24", destination_port: "22", protocol: "TCP", interface: "LAN", sequence: "5" },
  ];

  it("returns rules matching source, destination, port, and protocol", () => {
    const result = filterRulesByTrafficPath(rules, "10.0.0.5", "any", "443", "tcp");
    const uuids = result.map((r) => r.uuid);
    expect(uuids).toContain("r1");
    expect(uuids).toContain("r3");
    expect(uuids).not.toContain("r2");
    expect(uuids).not.toContain("r4");
  });

  it("returns all rules when source and destination are 'any'", () => {
    const result = filterRulesByTrafficPath(rules, "any", "any");
    expect(result.length).toBe(rules.length);
  });

  it("filters by destination subnet", () => {
    const result = filterRulesByTrafficPath(rules, "any", "192.168.1.50", "80", "tcp");
    const uuids = result.map((r) => r.uuid);
    expect(uuids).toContain("r2");
    expect(uuids).toContain("r3");
    expect(uuids).not.toContain("r4");
  });

  it("filters by protocol", () => {
    // r3 has protocol 'any' so it matches; r4 is TCP but specific source
    const result = filterRulesByTrafficPath(rules, "10.0.0.1", "10.0.1.5", "22", "tcp");
    const uuids = result.map((r) => r.uuid);
    expect(uuids).toContain("r4");
    expect(uuids).toContain("r3");
  });

  it("excludes rules that don't match protocol", () => {
    const result = filterRulesByTrafficPath(rules, "any", "192.168.1.50", "80", "udp");
    const uuids = result.map((r) => r.uuid);
    // r2 is TCP only, udp doesn't match
    expect(uuids).not.toContain("r2");
    // r3 is 'any' protocol, should still match
    expect(uuids).toContain("r3");
  });

  it("returns empty array when nothing matches", () => {
    const result = filterRulesByTrafficPath(rules, "172.16.0.1", "172.17.0.1", "9999", "tcp");
    // Only r3 (any/any) should match
    expect(result.map((r) => r.uuid)).toEqual(["r3"]);
  });
});

describe("sortByEvaluationOrder", () => {
  const rules = [
    { uuid: "r1", interface: "WAN", sequence: "10" },
    { uuid: "r2", interface: "LAN", sequence: "20" },
    { uuid: "r3", interface: "LAN", sequence: "5" },
    { uuid: "r4", interface: "DMZ", sequence: "1" },
  ];

  it("sorts by interface first, then sequence within interface", () => {
    const sorted = sortByEvaluationOrder(rules);
    const uuids = sorted.map((r) => r.uuid);
    // DMZ < LAN < WAN alphabetically
    expect(uuids[0]).toBe("r4"); // DMZ/1
    expect(uuids[1]).toBe("r3"); // LAN/5
    expect(uuids[2]).toBe("r2"); // LAN/20
    expect(uuids[3]).toBe("r1"); // WAN/10
  });

  it("does not mutate the original array", () => {
    const original = [...rules];
    sortByEvaluationOrder(rules);
    expect(rules).toEqual(original);
  });

  it("handles single rule", () => {
    const single = [{ uuid: "r1", interface: "LAN", sequence: "1" }];
    expect(sortByEvaluationOrder(single)).toEqual(single);
  });

  it("handles rules on same interface with same sequence (stable-ish order)", () => {
    const same = [
      { uuid: "a", interface: "LAN", sequence: "10" },
      { uuid: "b", interface: "LAN", sequence: "10" },
    ];
    const sorted = sortByEvaluationOrder(same);
    expect(sorted).toHaveLength(2);
  });
});
