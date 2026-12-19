"""Runtime settings, editable from the dashboard and stored in the database."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class DetectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port_scan_ports: int = Field(
        default=50, ge=5, le=65535, description="Distinct TCP ports probed with SYNs by one host within one second"
    )
    host_sweep_hosts: int = Field(
        default=30, ge=5, le=65535, description="Distinct hosts probed (SYN or ICMP echo) by one host within one second"
    )
    arp_scan_targets: int = Field(
        default=30, ge=5, le=65535, description="Distinct addresses ARP-requested by one host within one second"
    )
    syn_flood_rate: int = Field(default=500, ge=10, le=10_000_000, description="SYN packets per second from one host")
    traffic_spike_factor: float = Field(
        default=5.0, ge=1.5, le=1000, description="Throughput above this multiple of the recent average is a spike"
    )
    traffic_spike_min_bytes: int = Field(
        default=1_000_000, ge=1000, description="Spikes below this many bytes per second are ignored"
    )
    dns_nxdomain_rate: int = Field(default=30, ge=1, le=1_000_000, description="NXDOMAIN responses per second")
    malformed_rate: int = Field(default=100, ge=1, le=1_000_000, description="Malformed packets per second")
    new_device_alerts: bool = True
    arp_conflict_alerts: bool = True
    capture_drop_alerts: bool = True


class RuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    packet_rate_live: int = Field(
        default=200, ge=0, le=10_000, description="Packet summaries stored per second during live capture"
    )
    packet_rate_file: int = Field(
        default=2000, ge=0, le=100_000, description="Packet summaries stored per second of traffic in a capture file"
    )
    retention_packet_hours: int = Field(
        default=24, ge=1, le=24 * 365, description="Packet metadata is deleted this long after its session started"
    )
    retention_session_days: int = Field(
        default=30, ge=1, le=3650, description="Sessions, statistics and their alerts are deleted after this many days"
    )
    default_interface: str | None = Field(default=None, max_length=512)
    default_filter: str | None = Field(default=None, max_length=1024)
    promiscuous: bool = False
    detection: DetectionSettings = DetectionSettings()
