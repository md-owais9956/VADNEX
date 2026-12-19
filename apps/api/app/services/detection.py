"""Explainable, rule-based anomaly detection (Milestone 6).

Each rule looks at one engine stats window (normally one second) plus a little
state, and produces an AlertCandidate carrying a plain-language explanation,
the threshold that was crossed and the evidence. There is no machine learning
and no hidden scoring: every alert can be reproduced from its evidence.

Rules are deliberately conservative; thresholds are user-adjustable in
Settings (schemas/settings.py, DetectionSettings).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.schemas.engine_events import StatsEvent
from app.schemas.settings import DetectionSettings

SEVERITIES = ("info", "low", "medium", "high")

# A spike needs a warmed-up baseline (seconds of traffic seen).
BASELINE_MIN_WINDOWS = 30
BASELINE_ALPHA = 0.05  # EWMA weight of the newest window


@dataclass(frozen=True)
class AlertCandidate:
    rule: str
    severity: str
    subject: str
    title: str
    description: str
    evidence: dict[str, Any]
    observed_at: datetime


@dataclass
class DetectorState:
    baseline_bytes: float = 0.0
    baseline_windows: int = 0
    # ip -> (mac, source, first observed) from ARP / NDP only.
    bindings: dict[str, tuple[str, str]] = field(default_factory=dict)
    last_drops: int = 0


class Detector:
    def __init__(self, settings: DetectionSettings) -> None:
        self.settings = settings
        self.state = DetectorState()

    def evaluate(self, stats: StatsEvent) -> list[AlertCandidate]:
        s = self.settings
        at = datetime.fromtimestamp(stats.ts, UTC)
        out: list[AlertCandidate] = []
        window = f"{stats.duration:g} s" if stats.duration else "1 s"

        for ep in stats.endpoints:
            if ep.syn_ports >= s.port_scan_ports:
                out.append(
                    AlertCandidate(
                        rule="port_scan",
                        severity="high",
                        subject=ep.ip,
                        title=f"Port scan from {ep.ip}",
                        description=(
                            f"{ep.ip} sent TCP connection attempts (SYN) to {ep.syn_ports} distinct ports within "
                            f"{window}; the threshold is {s.port_scan_ports}. Legitimate clients rarely open "
                            "connections to many different ports at once, while port scanners do."
                        ),
                        evidence={
                            "distinct_ports": ep.syn_ports,
                            "syn_packets": ep.syn_out,
                            "threshold": s.port_scan_ports,
                            "mac": ep.mac,
                            "window_seconds": stats.duration,
                        },
                        observed_at=at,
                    )
                )
            if ep.probe_hosts >= s.host_sweep_hosts:
                out.append(
                    AlertCandidate(
                        rule="host_sweep",
                        severity="medium",
                        subject=ep.ip,
                        title=f"Host sweep from {ep.ip}",
                        description=(
                            f"{ep.ip} probed {ep.probe_hosts} distinct hosts (TCP SYN or ICMP echo) within {window}; "
                            f"the threshold is {s.host_sweep_hosts}. This matches network discovery scanning."
                        ),
                        evidence={
                            "distinct_hosts": ep.probe_hosts,
                            "threshold": s.host_sweep_hosts,
                            "mac": ep.mac,
                            "window_seconds": stats.duration,
                        },
                        observed_at=at,
                    )
                )
            if ep.arp_targets >= s.arp_scan_targets:
                out.append(
                    AlertCandidate(
                        rule="arp_scan",
                        severity="medium",
                        subject=ep.ip,
                        title=f"ARP scan from {ep.ip}",
                        description=(
                            f"{ep.ip} asked for the hardware address of {ep.arp_targets} different IP addresses "
                            f"within {window}; the threshold is {s.arp_scan_targets}. Tools that map a local network "
                            "do this; ordinary hosts resolve only the few neighbours they talk to."
                        ),
                        evidence={"distinct_targets": ep.arp_targets, "threshold": s.arp_scan_targets, "mac": ep.mac},
                        observed_at=at,
                    )
                )
            if ep.syn_out >= s.syn_flood_rate:
                out.append(
                    AlertCandidate(
                        rule="syn_flood",
                        severity="high",
                        subject=ep.ip,
                        title=f"SYN flood from {ep.ip}",
                        description=(
                            f"{ep.ip} sent {ep.syn_out} TCP SYN packets within {window}; the threshold is "
                            f"{s.syn_flood_rate}. Such a rate of new connection attempts can exhaust a server's "
                            "connection table (denial of service)."
                        ),
                        evidence={"syn_packets": ep.syn_out, "threshold": s.syn_flood_rate, "mac": ep.mac},
                        observed_at=at,
                    )
                )

        out.extend(self._traffic_spike(stats, at))

        if stats.dns.nxdomain >= s.dns_nxdomain_rate:
            out.append(
                AlertCandidate(
                    rule="dns_failures",
                    severity="low",
                    subject="dns",
                    title="Many failed DNS lookups",
                    description=(
                        f"{stats.dns.nxdomain} DNS responses within {window} said the name does not exist "
                        f"(NXDOMAIN); the threshold is {s.dns_nxdomain_rate}. Causes include misconfigured "
                        "software and malware that generates random domain names."
                    ),
                    evidence={
                        "nxdomain": stats.dns.nxdomain,
                        "responses": stats.dns.responses,
                        "threshold": s.dns_nxdomain_rate,
                    },
                    observed_at=at,
                )
            )

        malformed = sum(stats.malformed.values())
        if malformed >= s.malformed_rate:
            out.append(
                AlertCandidate(
                    rule="malformed_traffic",
                    severity="low",
                    subject="malformed",
                    title="Burst of malformed packets",
                    description=(
                        f"{malformed} packets within {window} had invalid headers; the threshold is "
                        f"{s.malformed_rate}. Possible causes: faulty hardware, fuzzing or evasion attempts."
                    ),
                    evidence={"malformed": malformed, "by_layer": dict(stats.malformed), "threshold": s.malformed_rate},
                    observed_at=at,
                )
            )

        if s.arp_conflict_alerts:
            out.extend(self._binding_conflicts(stats, at))

        if s.capture_drop_alerts:
            drops = stats.capture.dropped_kernel + stats.capture.dropped_queue
            if drops > self.state.last_drops:
                out.append(
                    AlertCandidate(
                        rule="capture_drops",
                        severity="low",
                        subject="capture",
                        title="Capture is dropping packets",
                        description=(
                            f"{drops - self.state.last_drops} packets were dropped before analysis "
                            f"(driver: {stats.capture.dropped_kernel}, engine queue: {stats.capture.dropped_queue} "
                            "in total). Statistics undercount traffic while this happens. Use a capture filter or "
                            "a less busy interface."
                        ),
                        evidence={
                            "dropped_kernel_total": stats.capture.dropped_kernel,
                            "dropped_queue_total": stats.capture.dropped_queue,
                            "new_drops": drops - self.state.last_drops,
                        },
                        observed_at=at,
                    )
                )
            self.state.last_drops = drops
        return out

    def _traffic_spike(self, stats: StatsEvent, at: datetime) -> list[AlertCandidate]:
        s = self.settings
        st = self.state
        rate = stats.bytes / stats.duration if stats.duration > 0 else float(stats.bytes)
        out: list[AlertCandidate] = []
        if (
            st.baseline_windows >= BASELINE_MIN_WINDOWS
            and rate >= s.traffic_spike_min_bytes
            and rate > st.baseline_bytes * s.traffic_spike_factor
        ):
            out.append(
                AlertCandidate(
                    rule="traffic_spike",
                    severity="medium",
                    subject="throughput",
                    title="Traffic spike",
                    description=(
                        f"Throughput reached {rate / 1e6:.2f} MB/s, {rate / max(st.baseline_bytes, 1):.1f}x the "
                        f"recent average of {st.baseline_bytes / 1e6:.2f} MB/s (threshold "
                        f"{s.traffic_spike_factor:g}x and at least {s.traffic_spike_min_bytes / 1e6:g} MB/s)."
                    ),
                    evidence={
                        "bytes_per_second": round(rate),
                        "baseline_bytes_per_second": round(st.baseline_bytes),
                        "factor_threshold": s.traffic_spike_factor,
                        "top_endpoints": [{"ip": e.ip, "bytes": e.bytes_in + e.bytes_out} for e in stats.endpoints[:5]],
                    },
                    observed_at=at,
                )
            )
        # Update the baseline after evaluating, so a spike does not hide itself.
        if st.baseline_windows == 0:
            st.baseline_bytes = rate
        else:
            st.baseline_bytes = (1 - BASELINE_ALPHA) * st.baseline_bytes + BASELINE_ALPHA * rate
        st.baseline_windows += 1
        return out

    def _binding_conflicts(self, stats: StatsEvent, at: datetime) -> list[AlertCandidate]:
        out: list[AlertCandidate] = []
        for n in stats.neighbors:
            if n.source not in ("arp", "ndp") or not n.ip:
                continue
            known = self.state.bindings.get(n.ip)
            if known is None:
                self.state.bindings[n.ip] = (n.mac, n.source)
                continue
            if known[0] != n.mac:
                out.append(
                    AlertCandidate(
                        rule="arp_conflict",
                        severity="high",
                        subject=n.ip,
                        title=f"Address conflict for {n.ip}",
                        description=(
                            f"{n.ip} was announced by {known[0]} earlier in this session and is now announced by "
                            f"{n.mac} ({n.source.upper()}). This can be a legitimate change (a replaced device, "
                            "a failover) or ARP/neighbour spoofing used for man-in-the-middle attacks."
                        ),
                        evidence={"ip": n.ip, "previous_mac": known[0], "new_mac": n.mac, "source": n.source},
                        observed_at=at,
                    )
                )
                self.state.bindings[n.ip] = (n.mac, n.source)
        return out


def new_device_alert(mac: str, ip: str | None, hostname: str | None, at: datetime) -> AlertCandidate:
    who = hostname or ip or mac
    return AlertCandidate(
        rule="new_device",
        severity="info",
        subject=mac,
        title=f"New device: {who}",
        description=(
            f"A device with hardware address {mac} appeared on the network for the first time"
            + (f", using {ip}" if ip else "")
            + (f" and calling itself '{hostname}'" if hostname else "")
            + ". Confirm that it is expected."
        ),
        evidence={"mac": mac, "ip": ip, "hostname": hostname},
        observed_at=at,
    )
