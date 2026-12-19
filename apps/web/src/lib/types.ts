/** Mirrors apps/api/app/schemas/api.py and settings.py. Timestamps are ISO 8601 strings. */

export interface InterfaceAddress {
  address: string;
  prefix_length: number | null;
}

export interface CaptureInterface {
  name: string;
  description: string;
  addresses: InterfaceAddress[];
  loopback: boolean;
  up: boolean;
  running: boolean;
  wireless: boolean;
}

export interface InterfacesResponse {
  available: boolean;
  detail: string | null;
  pcap_backend: string | null;
  pcap_version: string | null;
  interfaces: CaptureInterface[];
}

export type SessionStatus = "starting" | "running" | "completed" | "stopped" | "failed";

export interface CaptureSession {
  id: number;
  kind: "live" | "file";
  source: string;
  source_label: string | null;
  filter: string | null;
  status: SessionStatus;
  started_at: string;
  ended_at: string | null;
  first_packet_at: string | null;
  last_packet_at: string | null;
  link_type: string | null;
  packets: number;
  bytes: number;
  dropped_kernel: number;
  dropped_queue: number;
  packets_stored: number;
  packets_suppressed: number;
  malformed: number;
  end_reason: string | null;
  error: string | null;
  packets_purged: boolean;
}

export interface SessionList {
  items: CaptureSession[];
  total: number;
}

export interface LiveCounters {
  session_id: number;
  kind: string;
  source: string;
  elapsed_seconds: number;
  packets: number;
  bytes: number;
  dropped_kernel: number;
  dropped_queue: number;
  packets_stored: number;
  last_window_packets: number;
  last_window_bytes: number;
  stop_requested: boolean;
}

export interface CaptureStatus {
  active: boolean;
  session: CaptureSession | null;
  live: LiveCounters | null;
  live_capture_available: boolean;
  live_capture_detail: string | null;
  offline_capture_available: boolean;
}

export interface StartCaptureRequest {
  interface: string;
  filter?: string | null;
  promiscuous?: boolean;
  duration_seconds?: number | null;
}

export interface Packet {
  id: number;
  session_id: number;
  ts: string;
  length: number;
  caplen: number;
  proto: string;
  network: string | null;
  transport: string | null;
  app: string | null;
  src: string | null;
  dst: string | null;
  sport: number | null;
  dport: number | null;
  src_mac: string | null;
  dst_mac: string | null;
  ttl: number | null;
  flags: string | null;
  vlan: number | null;
  name: string | null;
  info: string;
  malformed: string | null;
  truncated: boolean;
}

export interface PacketPage {
  items: Packet[];
  next_before_id: number | null;
  total_estimate: number | null;
}

export interface PacketQuery {
  session_id?: number;
  protocol?: string;
  ip?: string;
  port?: number;
  q?: string;
  malformed?: boolean;
  before_id?: number;
  limit?: number;
}

export interface ProtocolStat {
  name: string;
  packets: number;
  bytes: number;
  share_bytes: number;
  share_packets: number;
}

export interface TrafficSummary {
  session: CaptureSession | null;
  packets: number;
  bytes: number;
  duration_seconds: number;
  avg_bytes_per_second: number;
  avg_packets_per_second: number;
  peak_bytes_per_second: number;
  protocols: ProtocolStat[];
}

export interface HistoryPoint {
  ts: string;
  packets: number;
  bytes: number;
  dropped: number;
}

export interface TrafficHistory {
  session_id: number | null;
  bucket_seconds: number;
  points: HistoryPoint[];
  protocols: string[];
  protocol_series: Record<string, number[]>;
}

export interface ProtocolsResponse {
  session_id: number | null;
  application: ProtocolStat[];
  transport: ProtocolStat[];
}

export interface Device {
  id: number;
  mac: string;
  hostname: string | null;
  ipv4: string | null;
  ipv6: string | null;
  addresses: string[];
  sources: string[];
  locally_administered: boolean;
  first_seen: string;
  last_seen: string;
  packets: number;
}

export interface DeviceList {
  items: Device[];
  total: number;
}

export interface NetEndpoint {
  id: number;
  ip: string;
  hostname: string | null;
  mac: string | null;
  is_local: boolean;
  first_seen: string;
  last_seen: string;
  bytes_in: number;
  bytes_out: number;
  packets_in: number;
  packets_out: number;
  sessions: number;
}

export interface EndpointList {
  items: NetEndpoint[];
  total: number;
}

export type Severity = "info" | "low" | "medium" | "high";

export interface Alert {
  id: number;
  session_id: number | null;
  rule: string;
  severity: Severity;
  subject: string;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  created_at: string;
  first_seen: string;
  last_seen: string;
  count: number;
  status: "open" | "acknowledged";
  acknowledged_at: string | null;
}

export interface AlertList {
  items: Alert[];
  total: number;
  open_by_severity: Record<string, number>;
}

export interface Talker {
  ip: string;
  hostname: string | null;
  is_local: boolean;
  bytes_in: number;
  bytes_out: number;
  packets_in: number;
  packets_out: number;
}

export interface NameStat {
  name: string;
  count: number;
  sources: string[];
}

export interface Conversation {
  client: string;
  server: string;
  proto: string;
  port: number;
  service: string | null;
  packets: number;
  bytes: number;
}

export interface SessionReport {
  generated_at: string;
  session: CaptureSession;
  summary: TrafficSummary;
  transport: ProtocolStat[];
  top_talkers: Talker[];
  top_domains: NameStat[];
  conversations: Conversation[];
  devices: Device[];
  alerts: Alert[];
  notes: string[];
}

export interface DetectionSettings {
  port_scan_ports: number;
  host_sweep_hosts: number;
  arp_scan_targets: number;
  syn_flood_rate: number;
  traffic_spike_factor: number;
  traffic_spike_min_bytes: number;
  dns_nxdomain_rate: number;
  malformed_rate: number;
  new_device_alerts: boolean;
  arp_conflict_alerts: boolean;
  capture_drop_alerts: boolean;
}

export interface RuntimeSettings {
  packet_rate_live: number;
  packet_rate_file: number;
  retention_packet_hours: number;
  retention_session_days: number;
  default_interface: string | null;
  default_filter: string | null;
  promiscuous: boolean;
  detection: DetectionSettings;
}
