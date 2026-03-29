import type { OPNsenseClient } from "../api/client.js";
import type { Route } from "../api/types.js";

export function makeDiagnosticsRoutes(client: OPNsenseClient) {
  return async (params: Record<string, unknown>) => {
    const routes = await client.fetchAll<Route>("/routes/routes/searchroute");
    const search = params.search as string | undefined;
    const filtered = search
      ? routes.filter((r) => r.network.includes(search) || r.gateway.includes(search) || r.interface.includes(search))
      : routes;
    return { routes: filtered, total: filtered.length };
  };
}
