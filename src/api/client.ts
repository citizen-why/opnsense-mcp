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

  async fetchAll<T>(path: string, rowCount = 50): Promise<T[]> {
    const allRows: T[] = [];
    let current = 1;

    while (allRows.length < this.maxRows) {
      const response = await this.post<SearchResponse<T>>(path, {
        current,
        rowCount,
        searchPhrase: "",
      });

      allRows.push(...response.rows);

      if (response.rows.length < rowCount || allRows.length >= response.total) {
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
      const status = axiosError.response?.status;
      const isRetryable = !status || status >= 500;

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
