import { API_URL } from "./config";
import type {
  Alert,
  AlertList,
  CaptureSession,
  CaptureStatus,
  Device,
  DeviceList,
  EndpointList,
  InterfacesResponse,
  Packet,
  PacketPage,
  PacketQuery,
  ProtocolsResponse,
  RuntimeSettings,
  SessionList,
  SessionReport,
  Severity,
  StartCaptureRequest,
  TrafficHistory,
  TrafficSummary,
} from "./types";

/** Mirrors apps/api/app/schemas/health.py. */
export interface EngineInfo {
  name: "netscope-engine";
  version: string;
  ipc_protocol_version: number;
  build: {
    compiler: string;
    platform: string;
    architecture: string;
    cxx_standard: number;
    build_type: string;
  };
  capabilities: {
    /** Capture library the engine loaded at runtime ("none" when Npcap/libpcap is not installed). */
    pcap_backend: "npcap" | "libpcap" | "none";
    pcap_version?: string | null;
    live_capture: boolean;
    /** Why live capture is unavailable. */
    live_capture_detail?: string | null;
    offline_capture: boolean;
  };
}

export interface HealthResponse {
  status: "ok" | "degraded" | "error";
  environment: string;
  server_time: string;
  uptime_seconds: number;
  components: {
    api: { status: "ok"; version: string };
    database: { status: "ok" | "error"; dialect: string; detail: string | null };
    engine: {
      status: "ok" | "unavailable" | "error";
      binary: string | null;
      detail: string | null;
      info: EngineInfo | null;
    };
  };
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly code: string | null = null,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function isHealthResponse(value: unknown): value is HealthResponse {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  const components = v.components as Record<string, unknown> | undefined;
  return (
    typeof v.status === "string" &&
    typeof components === "object" &&
    components !== null &&
    typeof components.api === "object" &&
    typeof components.database === "object" &&
    typeof components.engine === "object"
  );
}

function unreachable(baseUrl: string): ApiError {
  return new ApiError(`Cannot reach the NetScope API at ${baseUrl}. Is it running?`, null);
}

function isAbort(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

/**
 * GET /api/v1/health. A 503 still carries a valid health body (database down),
 * so it is returned rather than thrown.
 */
export async function fetchHealth(signal?: AbortSignal, baseUrl: string = API_URL): Promise<HealthResponse> {
  let response: Response;
  try {
    response = await fetch(`${baseUrl}/api/v1/health`, { signal, cache: "no-store" });
  } catch (err) {
    if (isAbort(err)) throw err;
    throw unreachable(baseUrl);
  }

  if (!response.ok && response.status !== 503) {
    throw new ApiError(`API returned HTTP ${response.status}`, response.status);
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new ApiError("API returned a response that is not JSON", response.status);
  }
  if (!isHealthResponse(body)) {
    throw new ApiError("API returned an unexpected health response", response.status);
  }
  return body;
}

/** Turns FastAPI's `detail` (string, {code, message} or validation list) into one readable message. */
export function describeErrorBody(body: unknown, status: number): { message: string; code: string | null } {
  const detail = typeof body === "object" && body !== null ? (body as { detail?: unknown }).detail : undefined;
  if (typeof detail === "string") return { message: detail, code: null };
  if (typeof detail === "object" && detail !== null && !Array.isArray(detail)) {
    const d = detail as { code?: unknown; message?: unknown };
    if (typeof d.message === "string") return { message: d.message, code: typeof d.code === "string" ? d.code : null };
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const parts = detail.slice(0, 3).map((item) => {
      const e = item as { loc?: unknown; msg?: unknown };
      const loc = Array.isArray(e.loc) ? e.loc.filter((p) => p !== "body" && p !== "query").join(".") : "";
      const msg = typeof e.msg === "string" ? e.msg : "invalid value";
      return loc ? `${loc}: ${msg}` : msg;
    });
    return { message: parts.join("; "), code: "validation_error" };
  }
  return { message: `API returned HTTP ${status}`, code: null };
}

type QueryValue = string | number | boolean | null | undefined;

export function buildQuery(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  baseUrl?: string;
}

/** JSON request against /api/v1. Throws ApiError with the server's message on failure. */
export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const baseUrl = options.baseUrl ?? API_URL;
  const init: RequestInit = { method: options.method ?? "GET", signal: options.signal, cache: "no-store" };
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
    init.headers = { "Content-Type": "application/json" };
  }
  let response: Response;
  try {
    response = await fetch(`${baseUrl}/api/v1${path}`, init);
  } catch (err) {
    if (isAbort(err)) throw err;
    throw unreachable(baseUrl);
  }
  if (response.status === 204) return undefined as T;
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    if (response.ok) throw new ApiError("API returned a response that is not JSON", response.status);
  }
  if (!response.ok) {
    const { message, code } = describeErrorBody(body, response.status);
    throw new ApiError(message, response.status, code);
  }
  return body as T;
}

// ------------------------------------------------------------------ capture

export const api = {
  interfaces: (signal?: AbortSignal) => apiRequest<InterfacesResponse>("/interfaces", { signal }),
  captureStatus: (signal?: AbortSignal) => apiRequest<CaptureStatus>("/capture/status", { signal }),
  startCapture: (body: StartCaptureRequest) =>
    apiRequest<CaptureSession>("/capture/start", { method: "POST", body }),
  stopCapture: () => apiRequest<CaptureSession>("/capture/stop", { method: "POST" }),

  sessions: (params: { limit?: number; offset?: number; kind?: "live" | "file" } = {}, signal?: AbortSignal) =>
    apiRequest<SessionList>(`/sessions${buildQuery(params)}`, { signal }),
  session: (id: number, signal?: AbortSignal) => apiRequest<CaptureSession>(`/sessions/${id}`, { signal }),
  deleteSession: (id: number) => apiRequest<void>(`/sessions/${id}`, { method: "DELETE" }),

  packets: (query: PacketQuery = {}, signal?: AbortSignal) =>
    apiRequest<PacketPage>(`/packets${buildQuery({ ...query })}`, { signal }),
  packet: (id: number, signal?: AbortSignal) => apiRequest<Packet>(`/packets/${id}`, { signal }),
  packetsCsvUrl: (query: PacketQuery = {}, baseUrl: string = API_URL) => {
    const { before_id: _before, limit: _limit, ...rest } = query;
    return `${baseUrl}/api/v1/packets/export.csv${buildQuery({ ...rest })}`;
  },

  trafficSummary: (sessionId?: number | null, signal?: AbortSignal) =>
    apiRequest<TrafficSummary>(`/traffic/summary${buildQuery({ session_id: sessionId })}`, { signal }),
  trafficHistory: (
    params: { session_id?: number | null; bucket_seconds?: number; last_seconds?: number } = {},
    signal?: AbortSignal,
  ) => apiRequest<TrafficHistory>(`/traffic/history${buildQuery(params)}`, { signal }),
  protocols: (sessionId?: number | null, signal?: AbortSignal) =>
    apiRequest<ProtocolsResponse>(`/protocols${buildQuery({ session_id: sessionId })}`, { signal }),

  devices: (params: { q?: string; sort?: string; limit?: number; offset?: number } = {}, signal?: AbortSignal) =>
    apiRequest<DeviceList>(`/devices${buildQuery(params)}`, { signal }),
  device: (id: number, signal?: AbortSignal) => apiRequest<Device>(`/devices/${id}`, { signal }),
  endpoints: (
    params: { q?: string; scope?: "all" | "local" | "remote"; sort?: string; limit?: number; offset?: number } = {},
    signal?: AbortSignal,
  ) => apiRequest<EndpointList>(`/endpoints${buildQuery(params)}`, { signal }),

  alerts: (
    params: {
      status?: "open" | "acknowledged" | "all";
      severity?: Severity;
      session_id?: number;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ) => apiRequest<AlertList>(`/alerts${buildQuery(params)}`, { signal }),
  acknowledgeAlert: (id: number) => apiRequest<Alert>(`/alerts/${id}/acknowledge`, { method: "PATCH" }),
  reopenAlert: (id: number) => apiRequest<Alert>(`/alerts/${id}/reopen`, { method: "PATCH" }),
  acknowledgeAll: () => apiRequest<{ acknowledged: number }>("/alerts/acknowledge-all", { method: "POST" }),

  sessionReport: (id: number, top = 20, signal?: AbortSignal) =>
    apiRequest<SessionReport>(`/reports/sessions/${id}${buildQuery({ top })}`, { signal }),

  settings: (signal?: AbortSignal) => apiRequest<RuntimeSettings>("/settings", { signal }),
  saveSettings: (body: RuntimeSettings) => apiRequest<RuntimeSettings>("/settings", { method: "PUT", body }),
};

/**
 * Uploads a capture file as the raw request body (the API requires
 * application/octet-stream). XHR instead of fetch so upload progress can be shown.
 */
export function importCapture(
  file: Blob,
  options: { filename: string; filter?: string; onProgress?: (fraction: number) => void; baseUrl?: string },
): { promise: Promise<CaptureSession>; abort: () => void } {
  const baseUrl = options.baseUrl ?? API_URL;
  const xhr = new XMLHttpRequest();
  const promise = new Promise<CaptureSession>((resolve, reject) => {
    xhr.open("POST", `${baseUrl}/api/v1/capture/import${buildQuery({ filename: options.filename, filter: options.filter })}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) options.onProgress?.(e.loaded / e.total);
    };
    xhr.onerror = () => reject(unreachable(baseUrl));
    xhr.onabort = () => reject(new ApiError("Upload cancelled", null, "aborted"));
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        // handled below
      }
      if (xhr.status >= 200 && xhr.status < 300 && body) {
        resolve(body as CaptureSession);
      } else {
        const { message, code } = describeErrorBody(body, xhr.status);
        reject(new ApiError(message, xhr.status, code));
      }
    };
    xhr.send(file);
  });
  return { promise, abort: () => xhr.abort() };
}
