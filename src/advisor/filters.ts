// src/advisor/filters.ts
// Pure functions for subnet matching, port matching, and rule filtering. No API calls.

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

function parseCidr(cidr: string): { base: number; maskBits: number } | null {
  const parts = cidr.split("/");
  const ip = parts[0];
  const maskBits = parts[1] ? parseInt(parts[1], 10) : 32;
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) return null;
  const base = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  return { base, maskBits };
}

function ipToNum(ip: string): number | null {
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) return null;
  return ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
}

function subnetsOverlap(a: string, b: string): boolean {
  const aParsed = parseCidr(a);
  const bParsed = parseCidr(b);
  if (!aParsed || !bParsed) return false;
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
  if (ruleNet.includes("/") && queryNet.includes("/")) return subnetsOverlap(ruleNet, queryNet);
  if (ruleNet.includes("/")) return ipInSubnet(queryNet, ruleNet);
  if (queryNet.includes("/")) return ipInSubnet(ruleNet, queryNet);
  return ruleNet === queryNet;
}

export function matchPort(rulePort: string, queryPort: string | undefined, _protocol: string): boolean {
  if (!rulePort || rulePort === "any") return true;
  if (!queryPort) return true;
  const qPort = parseInt(queryPort, 10);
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

export function sortByEvaluationOrder<T extends { interface: string; sequence: string }>(rules: T[]): T[] {
  return [...rules].sort((a, b) => {
    const ifCmp = a.interface.localeCompare(b.interface);
    if (ifCmp !== 0) return ifCmp;
    return parseInt(a.sequence, 10) - parseInt(b.sequence, 10);
  });
}
