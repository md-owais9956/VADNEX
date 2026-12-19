"""Request and response models of the REST API (/api/v1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- interfaces


class InterfaceAddressOut(BaseModel):
    address: str
    prefix_length: int | None


class InterfaceOut(BaseModel):
    name: str
    description: str
    addresses: list[InterfaceAddressOut]
    loopback: bool
    up: bool
    running: bool
    wireless: bool


class InterfacesResponse(BaseModel):
    available: bool = Field(description="Whether live capture is possible on this machine")
    detail: str | None = Field(description="Why live capture is unavailable")
    pcap_backend: str | None
    pcap_version: str | None
    interfaces: list[InterfaceOut]


# ---------------------------------------------------------------- capture


def _printable(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError("must not contain control characters")
    return value or None


class StartCaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interface: str = Field(min_length=1, max_length=512)
    filter: str | None = Field(default=None, max_length=1024, description="BPF capture filter, e.g. 'tcp port 443'")
    promiscuous: bool = False
    duration_seconds: int | None = Field(default=None, ge=1, le=30 * 24 * 3600)

    @field_validator("interface")
    @classmethod
    def _clean_interface(cls, value: str) -> str:
        cleaned = _printable(value)
        if not cleaned:
            raise ValueError("must not be empty")
        return cleaned

    @field_validator("filter")
    @classmethod
    def _clean_filter(cls, value: str | None) -> str | None:
        return _printable(value)


class SessionOut(ORM):
    id: int
    kind: Literal["live", "file"]
    source: str
    source_label: str | None
    filter: str | None
    status: Literal["starting", "running", "completed", "stopped", "failed"]
    started_at: datetime
    ended_at: datetime | None
    first_packet_at: datetime | None
    last_packet_at: datetime | None
    link_type: str | None
    packets: int
    bytes: int
    dropped_kernel: int
    dropped_queue: int
    packets_stored: int
    packets_suppressed: int
    malformed: int
    end_reason: str | None
    error: str | None
    packets_purged: bool


class SessionList(BaseModel):
    items: list[SessionOut]
    total: int


class LiveCounters(BaseModel):
    session_id: int
    kind: str
    source: str
    elapsed_seconds: float
    packets: int
    bytes: int
    dropped_kernel: int
    dropped_queue: int
    packets_stored: int
    last_window_packets: int
    last_window_bytes: int
    stop_requested: bool


class CaptureStatus(BaseModel):
    active: bool
    session: SessionOut | None
    live: LiveCounters | None
    live_capture_available: bool
    live_capture_detail: str | None
    offline_capture_available: bool


# ---------------------------------------------------------------- packets


class PacketOut(ORM):
    id: int
    session_id: int
    ts: datetime
    length: int
    caplen: int
    proto: str
    network: str | None
    transport: str | None
    app: str | None
    src: str | None
    dst: str | None
    sport: int | None
    dport: int | None
    src_mac: str | None
    dst_mac: str | None
    ttl: int | None
    flags: str | None
    vlan: int | None
    name: str | None
    info: str
    malformed: str | None
    truncated: bool


class PacketPage(BaseModel):
    items: list[PacketOut]
    next_before_id: int | None = Field(description="Pass as before_id to get the next (older) page")
    total_estimate: int | None


# ---------------------------------------------------------------- traffic


class ProtocolStat(BaseModel):
    name: str
    packets: int
    bytes: int
    share_bytes: float
    share_packets: float


class TrafficSummary(BaseModel):
    session: SessionOut | None
    packets: int
    bytes: int
    duration_seconds: float
    avg_bytes_per_second: float
    avg_packets_per_second: float
    peak_bytes_per_second: int
    protocols: list[ProtocolStat]


class HistoryPoint(BaseModel):
    ts: datetime
    packets: int
    bytes: int
    dropped: int


class TrafficHistory(BaseModel):
    session_id: int | None
    bucket_seconds: int
    points: list[HistoryPoint]
    protocols: list[str] = Field(description="Protocols present, most bytes first")
    protocol_series: dict[str, list[int]] = Field(description="Bytes per bucket for the top protocols")


class ProtocolsResponse(BaseModel):
    session_id: int | None
    application: list[ProtocolStat]
    transport: list[ProtocolStat]


# ---------------------------------------------------------------- devices / endpoints


class DeviceOut(ORM):
    id: int
    mac: str
    hostname: str | None
    ipv4: str | None
    ipv6: str | None
    addresses: list[str]
    sources: list[str]
    locally_administered: bool
    first_seen: datetime
    last_seen: datetime
    packets: int


class DeviceList(BaseModel):
    items: list[DeviceOut]
    total: int


class EndpointOut(ORM):
    id: int
    ip: str
    hostname: str | None
    mac: str | None
    is_local: bool
    first_seen: datetime
    last_seen: datetime
    bytes_in: int
    bytes_out: int
    packets_in: int
    packets_out: int
    sessions: int


class EndpointList(BaseModel):
    items: list[EndpointOut]
    total: int


# ---------------------------------------------------------------- alerts


class AlertOut(ORM):
    id: int
    session_id: int | None
    rule: str
    severity: Literal["info", "low", "medium", "high"]
    subject: str
    title: str
    description: str
    evidence: dict[str, Any]
    created_at: datetime
    first_seen: datetime
    last_seen: datetime
    count: int
    status: Literal["open", "acknowledged"]
    acknowledged_at: datetime | None


class AlertList(BaseModel):
    items: list[AlertOut]
    total: int
    open_by_severity: dict[str, int]


# ---------------------------------------------------------------- reports


class TalkerOut(BaseModel):
    ip: str
    hostname: str | None
    is_local: bool
    bytes_in: int
    bytes_out: int
    packets_in: int
    packets_out: int


class NameStat(BaseModel):
    name: str
    count: int
    sources: list[str]


class ConversationOut(BaseModel):
    client: str
    server: str
    proto: str
    port: int
    service: str | None
    packets: int
    bytes: int


class SessionReport(BaseModel):
    generated_at: datetime
    session: SessionOut
    summary: TrafficSummary
    transport: list[ProtocolStat]
    top_talkers: list[TalkerOut]
    top_domains: list[NameStat]
    conversations: list[ConversationOut]
    devices: list[DeviceOut]
    alerts: list[AlertOut]
    notes: list[str]
