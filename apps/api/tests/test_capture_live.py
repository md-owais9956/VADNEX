"""Live capture lifecycle against a fake engine that speaks the IPC protocol.

The real engine cannot capture in CI (no capture driver, no privileges), so a
small Python program plays its part: it lists one interface, streams stats and
packet events, honours {"type":"stop"} on stdin and can be told to misbehave.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from tests.conftest import make_fake_engine, wait_for_idle

FAKE_ENGINE = r"""
import json, sys, threading, time

MODE = {mode!r}
args = sys.argv[1:]

def emit(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

if args == ["--health"]:
    emit({{"name": "netscope-engine", "version": "1.0.0", "ipc_protocol_version": 2,
          "build": {{"compiler": "fake", "platform": "test", "architecture": "x86_64", "cxx_standard": 202002,
                    "build_type": "debug"}},
          "capabilities": {{"pcap_backend": "npcap", "pcap_version": "fake 1.0", "live_capture": True,
                           "live_capture_detail": None, "offline_capture": True}}}})
    sys.exit(0)

if args == ["--list-interfaces"]:
    emit({{"pcap_backend": "npcap", "pcap_version": "fake 1.0", "interfaces": [
        {{"name": "fake0", "description": "Fake Ethernet",
         "addresses": [{{"address": "192.168.1.10", "prefix_length": 24}}],
         "loopback": False, "up": True, "running": True, "wireless": False}}]}})
    sys.exit(0)

assert args[0] == "--capture" and args[1] == "fake0", args
with open({argv_file!r}, "w") as f:
    json.dump(args, f)

stop = threading.Event()
def control():
    for line in sys.stdin:
        msg = json.loads(line)
        if msg.get("type") == "stop":
            stop.set()
threading.Thread(target=control, daemon=True).start()

emit({{"type": "hello", "protocol": 2, "engine_version": "1.0.0",
      "source": {{"kind": "live", "name": "fake0", "link_type": 1, "link_name": "ethernet", "snaplen": 65535}}}})
if MODE == "crash":
    time.sleep(0.3)
    sys.stderr.write("simulated driver failure\n")
    sys.exit(4)
if MODE == "garbage":
    sys.stdout.write("this is not json\n")
    emit({{"type": "stats", "ts": "not-a-number"}})

ts = int(time.time())
n = 0
while not stop.is_set() and n < 600:
    mac = "02:00:00:00:00:99" if (MODE == "spoof" and n >= 3) else "02:00:00:00:00:01"
    emit({{"type": "stats", "ts": ts + n, "duration": 1.0, "packets": 10, "bytes": 1000, "truncated": 0,
          "protocols": {{"DNS": {{"packets": 4, "bytes": 400}}, "TLS": {{"packets": 6, "bytes": 600}}}},
          "transport": {{"UDP": {{"packets": 4, "bytes": 400}}, "TCP": {{"packets": 6, "bytes": 600}}}},
          "malformed": {{}},
          "endpoints": [{{"ip": "192.168.1.10", "mac": "02:00:00:00:00:01", "bytes_in": 500, "bytes_out": 500,
                         "packets_in": 5, "packets_out": 5}}],
          "conversations": [{{"client": "192.168.1.10", "server": "192.168.1.1", "proto": 17, "port": 53,
                             "packets": 4, "bytes": 400}}],
          "neighbors": [{{"mac": mac, "ip": "192.168.1.1", "hostname": None, "source": "arp", "packets": 1}}],
          "dns": {{"queries": 2, "responses": 2, "nxdomain": 0, "top_queries": [{{"name": "example.com", "count": 2}}],
                  "answers": [{{"name": "example.com", "ip": "93.184.216.34"}}]}},
          "tls_sni": [], "http_hosts": [],
          "capture": {{"received": 10 * (n + 1), "processed": 10 * (n + 1), "dropped_kernel": 0, "dropped_queue": 0}}}})
    emit({{"type": "packets", "items": [
        {{"ts_us": (ts + n) * 1000000, "len": 100, "caplen": 100, "proto": "DNS", "network": "IPv4", "transport": "UDP",
         "app": "DNS", "src": "192.168.1.10", "dst": "192.168.1.1", "sport": 50000, "dport": 53,
         "info": "Query A example.com", "malformed": None, "truncated": False}}]}})
    n += 1
    time.sleep(0.05)
emit({{"type": "bye", "reason": "stopped",
      "totals": {{"processed": 10 * n, "packets_suppressed": 7, "output_dropped": 5}}}})
"""


def fake_engine(tmp_path: Path, mode: str = "normal") -> tuple[Path, Path]:
    argv_file = tmp_path / "argv.json"
    exe = make_fake_engine(tmp_path, FAKE_ENGINE.format(mode=mode, argv_file=str(argv_file)), "fake_live")
    return exe, argv_file


@pytest.fixture
def live_client(settings: Settings, tmp_path: Path, make_client) -> TestClient:
    exe, _ = fake_engine(tmp_path)
    return make_client(settings, engine_path=exe)


def wait_running(c: TestClient, min_packets: int = 1, timeout: float = 20) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = c.get("/api/v1/capture/status").json()
        if st["active"] and st["live"] and st["live"]["packets"] >= min_packets:
            return st
        time.sleep(0.1)
    raise AssertionError("capture did not start producing data")


def test_interfaces_listed_from_engine(live_client: TestClient) -> None:
    body = live_client.get("/api/v1/interfaces").json()
    assert body["available"] is True
    assert body["pcap_version"] == "fake 1.0"
    assert body["interfaces"][0]["name"] == "fake0"
    assert body["interfaces"][0]["addresses"][0] == {"address": "192.168.1.10", "prefix_length": 24}


def test_start_stream_and_stop_live_capture(settings: Settings, tmp_path: Path, make_client) -> None:
    exe, argv_file = fake_engine(tmp_path)
    c = make_client(settings, engine_path=exe)
    resp = c.post(
        "/api/v1/capture/start",
        json={"interface": "fake0", "filter": "udp port 53", "promiscuous": True, "duration_seconds": 600},
        headers={"Origin": "http://localhost:3000"},
    )
    assert resp.status_code == 202, resp.text
    session_id = resp.json()["id"]

    # The engine got a fixed argument vector built from validated input.
    st = wait_running(c, min_packets=30)
    argv = json.loads(argv_file.read_text())
    assert argv[:2] == ["--capture", "fake0"]
    assert argv[argv.index("--filter") + 1] == "udp port 53"
    assert "--promisc" in argv
    assert argv[argv.index("--duration") + 1] == "600"
    assert argv[argv.index("--packet-rate") + 1] == "200"
    assert st["session"]["status"] == "running"

    # A second session cannot start while one is running.
    again = c.post("/api/v1/capture/start", json={"interface": "fake0"})
    assert again.status_code == 409
    assert again.json()["detail"]["code"] == "capture_running"

    # Live events reach WebSocket subscribers.
    with c.websocket_connect("/ws/live") as ws:
        hello = ws.receive_json()
        assert hello["capture"] == {"active": True, "session_id": session_id}
        seen: set[str] = set()
        while not {"stats", "packets"} <= seen:
            msg = ws.receive_json()
            seen.add(msg["type"])
            if msg["type"] == "stats":
                assert msg["session_id"] == session_id
                assert msg["protocols"]["DNS"]["packets"] == 4

    stopped = c.post("/api/v1/capture/stop")
    assert stopped.status_code == 200
    wait_for_idle(c)
    session = c.get(f"/api/v1/sessions/{session_id}").json()
    assert session["status"] == "stopped"
    assert session["end_reason"] == "stopped"
    assert session["packets"] >= 30
    # The fake engine sends one 10-packet window plus one packet summary per step;
    # everything it sent before stopping was stored.
    assert session["packets"] == session["packets_stored"] * 10
    assert session["kind"] == "live"
    assert session["source_label"] == "Fake Ethernet"
    # Summaries over the rate limit plus those the engine's output dropped
    # under backpressure are both reported as not stored.
    assert session["packets_suppressed"] == 12

    history = c.get("/api/v1/traffic/history", params={"session_id": session_id, "last_seconds": 10}).json()
    assert 1 <= len(history["points"]) <= 10
    assert c.post("/api/v1/capture/stop").status_code == 409  # nothing running any more


def test_engine_crash_marks_session_failed(settings: Settings, tmp_path: Path, make_client) -> None:
    exe, _ = fake_engine(tmp_path, mode="crash")
    c = make_client(settings, engine_path=exe)
    session_id = c.post("/api/v1/capture/start", json={"interface": "fake0"}).json()["id"]
    wait_for_idle(c)
    session = c.get(f"/api/v1/sessions/{session_id}").json()
    assert session["status"] == "failed"
    assert session["end_reason"] == "engine_exit"
    assert "code 4" in session["error"]
    assert "simulated driver failure" in session["error"]


def test_invalid_engine_output_is_ignored(settings: Settings, tmp_path: Path, make_client) -> None:
    exe, _ = fake_engine(tmp_path, mode="garbage")
    c = make_client(settings, engine_path=exe)
    session_id = c.post("/api/v1/capture/start", json={"interface": "fake0"}).json()["id"]
    wait_running(c, min_packets=20)
    c.post("/api/v1/capture/stop")
    wait_for_idle(c)
    assert c.get(f"/api/v1/sessions/{session_id}").json()["status"] == "stopped"


def test_arp_conflict_alert(settings: Settings, tmp_path: Path, make_client) -> None:
    exe, _ = fake_engine(tmp_path, mode="spoof")
    c = make_client(settings, engine_path=exe)
    session_id = c.post("/api/v1/capture/start", json={"interface": "fake0"}).json()["id"]
    wait_running(c, min_packets=80)
    c.post("/api/v1/capture/stop")
    wait_for_idle(c)
    alerts = c.get("/api/v1/alerts", params={"session_id": session_id}).json()["items"]
    conflict = [a for a in alerts if a["rule"] == "arp_conflict"]
    assert len(conflict) == 1  # repeats are folded into one alert, not one per second
    assert conflict[0]["evidence"] == {
        "ip": "192.168.1.1",
        "previous_mac": "02:00:00:00:00:01",
        "new_mac": "02:00:00:00:00:99",
        "source": "arp",
    }


def test_new_device_alert_needs_a_baseline(settings: Settings, tmp_path: Path, make_client) -> None:
    exe, _ = fake_engine(tmp_path)
    c = make_client(settings, engine_path=exe)
    # First session builds the baseline: no "new device" alerts.
    c.post("/api/v1/capture/start", json={"interface": "fake0"})
    wait_running(c, min_packets=10)
    c.post("/api/v1/capture/stop")
    wait_for_idle(c)
    assert all(a["rule"] != "new_device" for a in c.get("/api/v1/alerts").json()["items"])
    assert c.get("/api/v1/devices").json()["total"] >= 1


def test_start_validation(live_client: TestClient) -> None:
    c = live_client
    assert c.post("/api/v1/capture/start", json={"interface": "nope0"}).json()["detail"]["code"] == "unknown_interface"
    assert c.post("/api/v1/capture/start", json={"interface": "fake0", "filter": "tcp\nport 1"}).status_code == 422
    assert c.post("/api/v1/capture/start", json={"interface": ""}).status_code == 422
    assert c.post("/api/v1/capture/start", json={"interface": "fake0", "extra": 1}).status_code == 422
    assert c.post("/api/v1/capture/start", json={"interface": "fake0", "duration_seconds": 0}).status_code == 422
