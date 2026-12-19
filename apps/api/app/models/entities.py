"""Database tables.

Privacy: nothing here stores packet payloads. Packet records hold header
metadata only (addresses, ports, protocol, lengths, and the names listed in
docs/security.md: DNS query names, TLS SNI, HTTP host). Retention limits are
applied by app.services.retention.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import UtcDateTime

# SQLite stores INTEGER as 64-bit anyway; BigInteger keeps PostgreSQL correct.
Counter = BigInteger().with_variant(Integer(), "sqlite")
Id = BigInteger().with_variant(Integer(), "sqlite")


class CaptureSession(Base):
    __tablename__ = "capture_sessions"

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(8))  # "live" | "file"
    source: Mapped[str] = mapped_column(String(512))  # interface name or uploaded file name
    source_label: Mapped[str | None] = mapped_column(String(512))  # interface description
    filter: Mapped[str | None] = mapped_column(String(1024))
    status: Mapped[str] = mapped_column(String(16), index=True)  # starting|running|completed|stopped|failed
    started_at: Mapped[datetime] = mapped_column(UtcDateTime(), index=True)
    ended_at: Mapped[datetime | None] = mapped_column(UtcDateTime())
    first_packet_at: Mapped[datetime | None] = mapped_column(UtcDateTime())
    last_packet_at: Mapped[datetime | None] = mapped_column(UtcDateTime())
    link_type: Mapped[str | None] = mapped_column(String(32))
    packets: Mapped[int] = mapped_column(Counter, default=0)
    bytes: Mapped[int] = mapped_column(Counter, default=0)
    dropped_kernel: Mapped[int] = mapped_column(Counter, default=0)
    dropped_queue: Mapped[int] = mapped_column(Counter, default=0)
    packets_stored: Mapped[int] = mapped_column(Counter, default=0)
    packets_suppressed: Mapped[int] = mapped_column(Counter, default=0)
    malformed: Mapped[int] = mapped_column(Counter, default=0)
    end_reason: Mapped[str | None] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(Text)
    packets_purged: Mapped[bool] = mapped_column(Boolean, default=False)


class PacketRecord(Base):
    __tablename__ = "packets"
    __table_args__ = (
        Index("ix_packets_session_id_id", "session_id", "id"),
        Index("ix_packets_session_proto", "session_id", "proto"),
    )

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("capture_sessions.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(UtcDateTime())
    length: Mapped[int] = mapped_column(Integer)
    caplen: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(32))
    network: Mapped[str | None] = mapped_column(String(16))
    transport: Mapped[str | None] = mapped_column(String(16))
    app: Mapped[str | None] = mapped_column(String(32))
    src: Mapped[str | None] = mapped_column(String(64), index=True)
    dst: Mapped[str | None] = mapped_column(String(64), index=True)
    sport: Mapped[int | None] = mapped_column(Integer)
    dport: Mapped[int | None] = mapped_column(Integer)
    src_mac: Mapped[str | None] = mapped_column(String(17))
    dst_mac: Mapped[str | None] = mapped_column(String(17))
    ttl: Mapped[int | None] = mapped_column(Integer)
    flags: Mapped[str | None] = mapped_column(String(8))
    vlan: Mapped[int | None] = mapped_column(Integer)
    name: Mapped[str | None] = mapped_column(String(255))
    info: Mapped[str] = mapped_column(String(512))
    malformed: Mapped[str | None] = mapped_column(String(32))
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)


class TrafficSample(Base):
    """One engine stats window (normally one second)."""

    __tablename__ = "traffic_samples"
    __table_args__ = (Index("ix_traffic_samples_session_ts", "session_id", "ts"),)

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("capture_sessions.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(UtcDateTime())
    duration: Mapped[float] = mapped_column(Float)
    packets: Mapped[int] = mapped_column(Counter)
    bytes: Mapped[int] = mapped_column(Counter)
    protocols: Mapped[dict[str, Any]] = mapped_column(JSON)
    transport: Mapped[dict[str, Any]] = mapped_column(JSON)
    dropped: Mapped[int] = mapped_column(Counter, default=0)


class SessionEndpoint(Base):
    __tablename__ = "session_endpoints"
    __table_args__ = (Index("ix_session_endpoints_session_ip", "session_id", "ip", unique=True),)

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("capture_sessions.id", ondelete="CASCADE"))
    ip: Mapped[str] = mapped_column(String(64))
    bytes_in: Mapped[int] = mapped_column(Counter, default=0)
    bytes_out: Mapped[int] = mapped_column(Counter, default=0)
    packets_in: Mapped[int] = mapped_column(Counter, default=0)
    packets_out: Mapped[int] = mapped_column(Counter, default=0)


class SessionName(Base):
    """Per-session counts of DNS query names, TLS SNI and HTTP hosts."""

    __tablename__ = "session_names"
    __table_args__ = (Index("ix_session_names_key", "session_id", "kind", "name", unique=True),)

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("capture_sessions.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(8))  # dns | sni | http
    name: Mapped[str] = mapped_column(String(255))
    count: Mapped[int] = mapped_column(Counter, default=0)


class SessionConversation(Base):
    __tablename__ = "session_conversations"
    __table_args__ = (
        Index("ix_session_conversations_key", "session_id", "client", "server", "proto", "port", unique=True),
    )

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("capture_sessions.id", ondelete="CASCADE"))
    client: Mapped[str] = mapped_column(String(64))
    server: Mapped[str] = mapped_column(String(64))
    proto: Mapped[int] = mapped_column(Integer)
    port: Mapped[int] = mapped_column(Integer)
    packets: Mapped[int] = mapped_column(Counter, default=0)
    bytes: Mapped[int] = mapped_column(Counter, default=0)


class Device(Base):
    """A host on the monitored link, identified by MAC address (passive discovery)."""

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    ipv4: Mapped[str | None] = mapped_column(String(15))
    ipv6: Mapped[str | None] = mapped_column(String(64))
    addresses: Mapped[list[str]] = mapped_column(JSON, default=list)
    sources: Mapped[list[str]] = mapped_column(JSON, default=list)  # arp, dhcp, ndp, ip
    locally_administered: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime())
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime(), index=True)
    first_session_id: Mapped[int | None] = mapped_column(Integer)
    last_session_id: Mapped[int | None] = mapped_column(Integer)
    packets: Mapped[int] = mapped_column(Counter, default=0)


class Endpoint(Base):
    """An IP address seen in traffic, across all sessions."""

    __tablename__ = "endpoints"

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    mac: Mapped[str | None] = mapped_column(String(17))
    is_local: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime())
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime(), index=True)
    bytes_in: Mapped[int] = mapped_column(Counter, default=0)
    bytes_out: Mapped[int] = mapped_column(Counter, default=0)
    packets_in: Mapped[int] = mapped_column(Counter, default=0)
    packets_out: Mapped[int] = mapped_column(Counter, default=0)
    sessions: Mapped[int] = mapped_column(Integer, default=0)
    last_session_id: Mapped[int | None] = mapped_column(Integer)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_rule_subject", "rule", "subject"),)

    id: Mapped[int] = mapped_column(Id, primary_key=True, autoincrement=True)
    session_id: Mapped[int | None] = mapped_column(ForeignKey("capture_sessions.id", ondelete="SET NULL"))
    rule: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(8))  # info | low | medium | high
    subject: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime(), index=True)
    first_seen: Mapped[datetime] = mapped_column(UtcDateTime())
    last_seen: Mapped[datetime] = mapped_column(UtcDateTime())
    count: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(16), index=True, default="open")  # open | acknowledged
    acknowledged_at: Mapped[datetime | None] = mapped_column(UtcDateTime())


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime())
