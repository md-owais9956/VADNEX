"""Turns engine events of one capture session into database rows and live events.

Event handling (`handle_*`) is cheap and runs on the event loop. Database work
happens in `flush()`, which the capture manager runs in a worker thread in
batches (every `db_flush_seconds` or `db_flush_rows` rows), so capture never
waits on the database for each packet (architecture.md §3.5).
"""

from __future__ import annotations

import ipaddress
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session, sessionmaker

from app.models import (
    Alert,
    CaptureSession,
    Device,
    Endpoint,
    PacketRecord,
    SessionConversation,
    SessionEndpoint,
    SessionName,
    TrafficSample,
)
from app.schemas.engine_events import ByeEvent, HelloEvent, PacketsEvent, StatsEvent
from app.schemas.settings import RuntimeSettings
from app.services.bus import EventBus
from app.services.detection import AlertCandidate, Detector, new_device_alert

log = logging.getLogger("netscope.ingest")

MAX_SESSION_KEYS = 5000  # per-session top tables kept in memory
SESSION_TABLE_FLUSH_SECONDS = 10.0
ALERT_DEDUP_WINDOW = timedelta(minutes=5)
FILE_PROGRESS_INTERVAL = 0.25


def is_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return addr.is_private or addr.is_link_local or addr.is_loopback


def _ts_us(value: int) -> datetime:
    return datetime.fromtimestamp(value / 1_000_000, UTC)


@dataclass
class DeviceObs:
    ips: set[str] = field(default_factory=set)
    hostname: str | None = None
    sources: set[str] = field(default_factory=set)
    packets: int = 0
    first: datetime | None = None
    last: datetime | None = None


@dataclass
class EndpointObs:
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    mac: str | None = None
    hostname: str | None = None
    first: datetime | None = None
    last: datetime | None = None


@dataclass
class Totals:
    packets: int = 0
    bytes: int = 0
    dropped_kernel: int = 0
    dropped_queue: int = 0
    packets_stored: int = 0
    packets_suppressed: int = 0
    malformed: int = 0
    windows: int = 0
    first_packet: datetime | None = None
    last_packet: datetime | None = None
    last_window_bytes: int = 0
    last_window_packets: int = 0


class SessionIngestor:
    def __init__(
        self,
        session_id: int,
        kind: str,
        runtime: RuntimeSettings,
        factory: sessionmaker[Session],
        bus: EventBus,
        ws_packets_per_second: int,
        new_device_baseline: bool,
    ) -> None:
        self.session_id = session_id
        self.kind = kind
        self.runtime = runtime
        self._factory = factory
        self._bus = bus
        self._ws_pps = ws_packets_per_second
        self._new_device_alerts = runtime.detection.new_device_alerts and new_device_baseline and kind == "live"
        self.detector = Detector(runtime.detection)
        self.totals = Totals()
        self.hello: HelloEvent | None = None
        self.bye: ByeEvent | None = None
        self.engine_error: str | None = None
        self.invalid_events = 0

        self._packets: list[dict[str, Any]] = []
        self._samples: list[dict[str, Any]] = []
        self._alerts: list[AlertCandidate] = []
        self._session_endpoints: dict[str, list[int]] = {}
        self._session_names: dict[tuple[str, str], int] = {}
        self._session_convs: dict[tuple[str, str, int, int], list[int]] = {}
        self._session_tables_dirty = False
        self._session_tables_flushed = 0.0
        self._devices: dict[str, DeviceObs] = {}
        self._endpoints: dict[str, EndpointObs] = {}
        self._hostnames: dict[str, str] = {}  # ip -> name from DNS answers / DHCP
        self._alert_cache: dict[tuple[str, str], tuple[int, datetime]] = {}
        self._ws_second = 0
        self._ws_sent = 0
        self._last_progress = 0.0
        self.last_flush = time.monotonic()

    # ------------------------------------------------------------------ events

    @property
    def pending_rows(self) -> int:
        return len(self._packets) + len(self._samples)

    def handle_hello(self, event: HelloEvent) -> None:
        self.hello = event
        self._bus.publish(
            {
                "type": "capture_state",
                "session_id": self.session_id,
                "status": "running",
                "kind": self.kind,
                "source": event.source.name,
            }
        )

    def handle_bye(self, event: ByeEvent) -> None:
        self.bye = event
        t = self.totals
        t.dropped_kernel = max(t.dropped_kernel, event.totals.dropped_kernel)
        t.dropped_queue = max(t.dropped_queue, event.totals.dropped_queue)
        # Summaries not stored: over the per-second rate limit, or dropped by
        # the engine's output under backpressure (live capture only).
        t.packets_suppressed = max(t.packets_suppressed, event.totals.packets_suppressed + event.totals.output_dropped)

    def handle_error(self, message: str) -> None:
        self.engine_error = message[:2000]

    def handle_stats(self, ev: StatsEvent) -> None:
        t = self.totals
        at = datetime.fromtimestamp(ev.ts, UTC)
        t.packets += ev.packets
        t.bytes += ev.bytes
        t.windows += 1
        t.malformed += sum(ev.malformed.values())
        t.dropped_kernel = ev.capture.dropped_kernel
        t.dropped_queue = ev.capture.dropped_queue
        t.packets_suppressed = ev.capture.packets_suppressed + ev.capture.output_dropped
        t.last_window_bytes = ev.bytes
        t.last_window_packets = ev.packets
        if ev.packets:
            t.first_packet = at if t.first_packet is None else min(t.first_packet, at)
            t.last_packet = at if t.last_packet is None else max(t.last_packet, at)

        self._samples.append(
            {
                "session_id": self.session_id,
                "ts": at,
                "duration": ev.duration,
                "packets": ev.packets,
                "bytes": ev.bytes,
                "protocols": {k: v.model_dump() for k, v in ev.protocols.items()},
                "transport": {k: v.model_dump() for k, v in ev.transport.items()},
                "dropped": ev.capture.dropped_kernel + ev.capture.dropped_queue,
            }
        )

        for a in ev.dns.answers:
            self._hostnames[a.ip] = a.name
        for e in ev.endpoints:
            row = self._session_endpoints.get(e.ip)
            if row is None and len(self._session_endpoints) < MAX_SESSION_KEYS:
                row = self._session_endpoints[e.ip] = [0, 0, 0, 0]
            if row is not None:
                row[0] += e.bytes_in
                row[1] += e.bytes_out
                row[2] += e.packets_in
                row[3] += e.packets_out
            obs = self._endpoints.setdefault(e.ip, EndpointObs())
            obs.bytes_in += e.bytes_in
            obs.bytes_out += e.bytes_out
            obs.packets_in += e.packets_in
            obs.packets_out += e.packets_out
            if e.mac and is_local_ip(e.ip):
                obs.mac = e.mac
            obs.first = obs.first or at
            obs.last = at
        for kind, items in (("dns", ev.dns.top_queries), ("sni", ev.tls_sni), ("http", ev.http_hosts)):
            for item in items:
                key = (kind, item.name)
                if key in self._session_names or len(self._session_names) < MAX_SESSION_KEYS:
                    self._session_names[key] = self._session_names.get(key, 0) + item.count
        for c in ev.conversations:
            ckey = (c.client, c.server, c.proto, c.port)
            crow = self._session_convs.get(ckey)
            if crow is None and len(self._session_convs) < MAX_SESSION_KEYS:
                crow = self._session_convs[ckey] = [0, 0]
            if crow is not None:
                crow[0] += c.packets
                crow[1] += c.bytes
        self._session_tables_dirty = True

        for n in ev.neighbors:
            dev = self._devices.setdefault(n.mac, DeviceObs())
            if n.ip:
                dev.ips.add(n.ip)
                if n.hostname:
                    self._hostnames.setdefault(n.ip, n.hostname)
            if n.hostname:
                dev.hostname = n.hostname
            dev.sources.add(n.source)
            dev.packets += n.packets
            dev.first = dev.first or at
            dev.last = at

        self._alerts.extend(self.detector.evaluate(ev))
        self._publish_stats(ev)

    def handle_packets(self, ev: PacketsEvent) -> None:
        sid = self.session_id
        for p in ev.items:
            self._packets.append(
                {
                    "session_id": sid,
                    "ts": _ts_us(p.ts_us),
                    "length": p.len,
                    "caplen": p.caplen,
                    "proto": p.proto,
                    "network": p.network or None,
                    "transport": p.transport,
                    "app": p.app,
                    "src": p.src,
                    "dst": p.dst,
                    "sport": p.sport,
                    "dport": p.dport,
                    "src_mac": p.src_mac,
                    "dst_mac": p.dst_mac,
                    "ttl": p.ttl,
                    "flags": p.flags,
                    "vlan": p.vlan,
                    "name": p.name,
                    "info": p.info[:512],
                    "malformed": p.malformed,
                    "truncated": p.truncated,
                }
            )
        self.totals.packets_stored += len(ev.items)

        if self.kind != "live" or self._ws_pps == 0:
            return
        second = int(time.monotonic())
        if second != self._ws_second:
            self._ws_second = second
            self._ws_sent = 0
        budget = self._ws_pps - self._ws_sent
        if budget <= 0:
            return
        items = [
            {
                "ts": p.ts_us / 1_000_000,
                "proto": p.proto,
                "src": p.src,
                "dst": p.dst,
                "sport": p.sport,
                "dport": p.dport,
                "len": p.len,
                "info": p.info[:200],
            }
            for p in ev.items[:budget]
        ]
        self._ws_sent += len(items)
        self._bus.publish({"type": "packets", "session_id": sid, "items": items})

    def _publish_stats(self, ev: StatsEvent) -> None:
        if self.kind == "file":
            now = time.monotonic()
            if now - self._last_progress < FILE_PROGRESS_INTERVAL:
                return
            self._last_progress = now
            self._bus.publish(
                {
                    "type": "capture_progress",
                    "session_id": self.session_id,
                    "packets": self.totals.packets,
                    "bytes": self.totals.bytes,
                    "packet_time": ev.ts,
                }
            )
            return
        top = sorted(ev.endpoints, key=lambda e: e.bytes_in + e.bytes_out, reverse=True)[:5]
        self._bus.publish(
            {
                "type": "stats",
                "session_id": self.session_id,
                "ts": ev.ts,
                "duration": ev.duration,
                "packets": ev.packets,
                "bytes": ev.bytes,
                "protocols": {k: {"packets": v.packets, "bytes": v.bytes} for k, v in ev.protocols.items()},
                "top_endpoints": [
                    {"ip": e.ip, "bytes": e.bytes_in + e.bytes_out, "packets": e.packets_in + e.packets_out}
                    for e in top
                ],
                "capture": {
                    "dropped_kernel": ev.capture.dropped_kernel,
                    "dropped_queue": ev.capture.dropped_queue,
                    "processed": ev.capture.processed,
                },
                "totals": {"packets": self.totals.packets, "bytes": self.totals.bytes},
            }
        )

    # ------------------------------------------------------------------ flush

    def take_batch(self, final: bool = False) -> dict[str, Any]:
        """Detaches everything pending (event-loop side, cheap)."""
        now = time.monotonic()
        write_tables = self._session_tables_dirty and (
            final or now - self._session_tables_flushed >= SESSION_TABLE_FLUSH_SECONDS
        )
        batch: dict[str, Any] = {
            "packets": self._packets,
            "samples": self._samples,
            "alerts": self._alerts,
            "devices": self._devices,
            "endpoints": self._endpoints,
            "hostnames": dict(self._hostnames),
            "totals": Totals(**vars(self.totals)),
            "link_type": self.hello.source.link_name if self.hello else None,
            "tables": None,
        }
        if write_tables:
            batch["tables"] = (
                dict(self._session_endpoints),
                dict(self._session_names),
                dict(self._session_convs),
            )
            self._session_tables_dirty = False
            self._session_tables_flushed = now
        self._packets = []
        self._samples = []
        self._alerts = []
        self._devices = {}
        self._endpoints = {}
        self.last_flush = now
        return batch

    def write_batch(self, batch: dict[str, Any]) -> list[dict[str, Any]]:
        """Writes one batch (worker thread). Returns new alerts to publish."""
        new_alerts: list[dict[str, Any]] = []
        with self._factory() as db:
            # Core inserts (one executemany per table). ORM bulk inserts group
            # rows by which columns are NULL, which splits a batch of packet
            # summaries into hundreds of statements (about 40x slower).
            if batch["packets"]:
                db.execute(PacketRecord.__table__.insert(), batch["packets"])
            if batch["samples"]:
                db.execute(TrafficSample.__table__.insert(), batch["samples"])
            self._write_session_row(db, batch)
            if batch["tables"] is not None:
                self._write_session_tables(db, *batch["tables"])
            device_alerts = self._upsert_devices(db, batch["devices"], batch["hostnames"])
            self._upsert_endpoints(db, batch["endpoints"], batch["hostnames"])
            for cand in [*batch["alerts"], *device_alerts]:
                alert = self._persist_alert(db, cand)
                if alert is not None:
                    new_alerts.append(alert)
            db.commit()
        return new_alerts

    def _write_session_row(self, db: Session, batch: dict[str, Any]) -> None:
        t: Totals = batch["totals"]
        row = db.get(CaptureSession, self.session_id)
        if row is None:
            return
        row.packets = t.packets
        row.bytes = t.bytes
        row.dropped_kernel = t.dropped_kernel
        row.dropped_queue = t.dropped_queue
        row.packets_stored = t.packets_stored
        row.packets_suppressed = t.packets_suppressed
        row.malformed = t.malformed
        row.first_packet_at = t.first_packet
        row.last_packet_at = t.last_packet
        if batch["link_type"]:
            row.link_type = batch["link_type"]

    def _write_session_tables(
        self,
        db: Session,
        endpoints: dict[str, list[int]],
        names: dict[tuple[str, str], int],
        convs: dict[tuple[str, str, int, int], list[int]],
    ) -> None:
        sid = self.session_id
        db.execute(delete(SessionEndpoint).where(SessionEndpoint.session_id == sid))
        db.execute(delete(SessionName).where(SessionName.session_id == sid))
        db.execute(delete(SessionConversation).where(SessionConversation.session_id == sid))
        if endpoints:
            db.execute(
                insert(SessionEndpoint),
                [
                    {
                        "session_id": sid,
                        "ip": ip,
                        "bytes_in": v[0],
                        "bytes_out": v[1],
                        "packets_in": v[2],
                        "packets_out": v[3],
                    }
                    for ip, v in endpoints.items()
                ],
            )
        if names:
            db.execute(
                insert(SessionName),
                [{"session_id": sid, "kind": k, "name": n, "count": c} for (k, n), c in names.items()],
            )
        if convs:
            db.execute(
                insert(SessionConversation),
                [
                    {
                        "session_id": sid,
                        "client": c,
                        "server": s,
                        "proto": p,
                        "port": port,
                        "packets": v[0],
                        "bytes": v[1],
                    }
                    for (c, s, p, port), v in convs.items()
                ],
            )

    def _upsert_devices(
        self, db: Session, devices: dict[str, DeviceObs], hostnames: dict[str, str]
    ) -> list[AlertCandidate]:
        if not devices:
            return []
        existing = {d.mac: d for d in db.scalars(select(Device).where(Device.mac.in_(list(devices))))}
        alerts: list[AlertCandidate] = []
        for mac, obs in devices.items():
            dev = existing.get(mac)
            first = obs.first or datetime.now(UTC)
            last = obs.last or first
            v4 = sorted(ip for ip in obs.ips if ":" not in ip)
            v6 = sorted(ip for ip in obs.ips if ":" in ip)
            hostname = obs.hostname or next((hostnames[ip] for ip in obs.ips if ip in hostnames), None)
            if dev is None:
                dev = Device(
                    mac=mac,
                    hostname=hostname,
                    ipv4=v4[0] if v4 else None,
                    ipv6=v6[0] if v6 else None,
                    addresses=sorted(obs.ips)[:32],
                    sources=sorted(obs.sources),
                    locally_administered=bool(int(mac[:2], 16) & 0x02),
                    first_seen=first,
                    last_seen=last,
                    first_session_id=self.session_id,
                    last_session_id=self.session_id,
                    packets=obs.packets,
                )
                db.add(dev)
                if self._new_device_alerts:
                    alerts.append(new_device_alert(mac, dev.ipv4 or dev.ipv6, hostname, first))
            else:
                if hostname:
                    dev.hostname = hostname
                if v4:
                    dev.ipv4 = v4[0]
                if v6:
                    dev.ipv6 = v6[0]
                dev.addresses = sorted(set(dev.addresses or []) | obs.ips)[:32]
                dev.sources = sorted(set(dev.sources or []) | obs.sources)
                dev.first_seen = min(dev.first_seen, first)
                dev.last_seen = max(dev.last_seen, last)
                dev.last_session_id = self.session_id
                dev.packets += obs.packets
        return alerts

    def _upsert_endpoints(self, db: Session, endpoints: dict[str, EndpointObs], hostnames: dict[str, str]) -> None:
        if not endpoints:
            return
        existing = {e.ip: e for e in db.scalars(select(Endpoint).where(Endpoint.ip.in_(list(endpoints))))}
        for ip, obs in endpoints.items():
            row = existing.get(ip)
            first = obs.first or datetime.now(UTC)
            last = obs.last or first
            if row is None:
                row = Endpoint(
                    ip=ip,
                    is_local=is_local_ip(ip),
                    first_seen=first,
                    last_seen=last,
                    bytes_in=0,
                    bytes_out=0,
                    packets_in=0,
                    packets_out=0,
                    sessions=0,
                )
                db.add(row)
            if row.last_session_id != self.session_id:
                row.sessions = (row.sessions or 0) + 1
                row.last_session_id = self.session_id
            row.bytes_in += obs.bytes_in
            row.bytes_out += obs.bytes_out
            row.packets_in += obs.packets_in
            row.packets_out += obs.packets_out
            row.first_seen = min(row.first_seen, first)
            row.last_seen = max(row.last_seen, last)
            if obs.mac:
                row.mac = obs.mac
            if ip in hostnames:
                row.hostname = hostnames[ip]

    def _persist_alert(self, db: Session, cand: AlertCandidate) -> dict[str, Any] | None:
        """Creates an alert, or folds a repeat (same rule and subject within the
        dedup window) into the existing one. Returns the new alert, if any."""
        key = (cand.rule, cand.subject)
        cached = self._alert_cache.get(key)
        if cached is not None and cand.observed_at - cached[1] <= ALERT_DEDUP_WINDOW:
            alert = db.get(Alert, cached[0])
            if alert is not None and alert.status == "open":
                alert.count += 1
                alert.last_seen = max(alert.last_seen, cand.observed_at)
                alert.evidence = cand.evidence
                self._alert_cache[key] = (alert.id, cand.observed_at)
                return None
        alert = Alert(
            session_id=self.session_id,
            rule=cand.rule,
            severity=cand.severity,
            subject=cand.subject[:128],
            title=cand.title[:255],
            description=cand.description,
            evidence=cand.evidence,
            created_at=datetime.now(UTC),
            first_seen=cand.observed_at,
            last_seen=cand.observed_at,
            count=1,
            status="open",
        )
        db.add(alert)
        db.flush()
        self._alert_cache[key] = (alert.id, cand.observed_at)
        return {
            "id": alert.id,
            "session_id": self.session_id,
            "rule": alert.rule,
            "severity": alert.severity,
            "subject": alert.subject,
            "title": alert.title,
            "description": alert.description,
            "first_seen": alert.first_seen.isoformat(),
        }


def device_baseline_exists(db: Session) -> bool:
    """New-device alerts need a baseline: devices learnt in an earlier session."""
    return (db.scalar(select(func.count()).select_from(Device)) or 0) > 0
