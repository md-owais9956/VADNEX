from __future__ import annotations

from typing import Any

from app.schemas.engine_events import StatsEvent
from app.schemas.settings import DetectionSettings
from app.services.detection import BASELINE_MIN_WINDOWS, Detector, new_device_alert


def stats(ts: int = 1_765_000_000, **overrides: Any) -> StatsEvent:
    base: dict[str, Any] = {
        "type": "stats",
        "ts": ts,
        "duration": 1.0,
        "packets": 100,
        "bytes": 50_000,
        "protocols": {},
        "transport": {},
    }
    base.update(overrides)
    return StatsEvent.model_validate(base)


def endpoint(ip: str = "10.0.0.5", **counts: int) -> dict[str, Any]:
    return {
        "ip": ip,
        "mac": "02:00:00:00:00:05",
        "bytes_in": 0,
        "bytes_out": 0,
        "packets_in": 0,
        "packets_out": 0,
        **counts,
    }


def test_quiet_traffic_raises_nothing() -> None:
    d = Detector(DetectionSettings())
    assert d.evaluate(stats(endpoints=[endpoint(syn_ports=3, probe_hosts=2, syn_out=5)])) == []


def test_each_threshold_is_inclusive_and_explained() -> None:
    s = DetectionSettings()
    d = Detector(s)
    alerts = d.evaluate(
        stats(
            endpoints=[
                endpoint(
                    syn_ports=s.port_scan_ports,
                    probe_hosts=s.host_sweep_hosts,
                    arp_targets=s.arp_scan_targets,
                    syn_out=s.syn_flood_rate,
                )
            ],
            dns={"nxdomain": s.dns_nxdomain_rate, "responses": 40},
            malformed={"ipv4": s.malformed_rate},
        )
    )
    by_rule = {a.rule: a for a in alerts}
    assert set(by_rule) == {"port_scan", "host_sweep", "arp_scan", "syn_flood", "dns_failures", "malformed_traffic"}
    for a in alerts:
        assert a.description and "threshold" in a.description
        assert a.evidence
    assert by_rule["port_scan"].severity == "high"
    assert by_rule["port_scan"].evidence["threshold"] == s.port_scan_ports


def test_just_below_threshold_is_quiet() -> None:
    s = DetectionSettings()
    d = Detector(s)
    alerts = d.evaluate(stats(endpoints=[endpoint(syn_ports=s.port_scan_ports - 1, syn_out=s.syn_flood_rate - 1)]))
    assert alerts == []


def test_traffic_spike_needs_a_warm_baseline() -> None:
    s = DetectionSettings(traffic_spike_factor=5, traffic_spike_min_bytes=100_000)
    d = Detector(s)
    # A huge first window is not a spike: there is no baseline yet.
    assert d.evaluate(stats(bytes=10_000_000)) == []
    d = Detector(s)
    for i in range(BASELINE_MIN_WINDOWS):
        assert d.evaluate(stats(ts=i, bytes=100_000)) == []
    spike = d.evaluate(stats(ts=100, bytes=1_000_000, endpoints=[endpoint(bytes_out=900_000)]))
    assert [a.rule for a in spike] == ["traffic_spike"]
    assert spike[0].evidence["top_endpoints"][0]["ip"] == "10.0.0.5"
    # Below the absolute minimum nothing fires, whatever the ratio.
    d2 = Detector(DetectionSettings(traffic_spike_min_bytes=10_000_000))
    for i in range(BASELINE_MIN_WINDOWS):
        d2.evaluate(stats(ts=i, bytes=1000))
    assert d2.evaluate(stats(ts=100, bytes=1_000_000)) == []


def test_binding_conflict_only_from_arp_or_ndp() -> None:
    d = Detector(DetectionSettings())
    first = {"mac": "02:00:00:00:00:01", "ip": "192.168.1.1", "source": "arp"}
    assert d.evaluate(stats(neighbors=[first])) == []
    ip_only = {"mac": "02:00:00:00:00:02", "ip": "192.168.1.1", "source": "ip"}
    assert d.evaluate(stats(neighbors=[ip_only])) == []  # routed traffic is not evidence
    spoof = {"mac": "02:00:00:00:00:03", "ip": "192.168.1.1", "source": "arp"}
    alerts = d.evaluate(stats(neighbors=[spoof]))
    assert [a.rule for a in alerts] == ["arp_conflict"]
    assert alerts[0].evidence["previous_mac"] == "02:00:00:00:00:01"
    disabled = Detector(DetectionSettings(arp_conflict_alerts=False))
    disabled.evaluate(stats(neighbors=[first]))
    assert disabled.evaluate(stats(neighbors=[spoof])) == []


def test_capture_drops_alert_on_increase_only() -> None:
    d = Detector(DetectionSettings())
    assert d.evaluate(stats(capture={"dropped_kernel": 0})) == []
    first = d.evaluate(stats(capture={"dropped_kernel": 5, "dropped_queue": 2}))
    assert [a.rule for a in first] == ["capture_drops"]
    assert first[0].evidence["new_drops"] == 7
    assert d.evaluate(stats(capture={"dropped_kernel": 5, "dropped_queue": 2})) == []


def test_new_device_alert_text() -> None:
    from datetime import UTC, datetime

    a = new_device_alert("02:00:00:00:00:01", "192.168.1.50", "printer", datetime.now(UTC))
    assert a.severity == "info"
    assert a.title == "New device: printer"
    assert "192.168.1.50" in a.description
