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
      ? services.filter((s) => s.name.includes(search) || s.description.includes(search))
      : services;
    return { services: filtered, total: filtered.length };
  };
}
