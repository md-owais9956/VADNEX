"""Validated shapes of the engine's NDJSON event stream (IPC protocol 2).

See docs/packet-engine.md for the protocol. Lists are bounded so a faulty
engine cannot make the API allocate without limit.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

Str64 = Annotated[str, Field(max_length=64)]
Name = Annotated[str, Field(max_length=255)]
NonNeg = Annotated[int, Field(ge=0)]


class _Event(BaseModel):
    model_config = ConfigDict(extra="ignore")


class SourceInfo(_Event):
    kind: Literal["live", "file"]
    name: Annotated[str, Field(max_length=1024)]
    link_type: NonNeg
    link_name: Str64
    snaplen: NonNeg


class HelloEvent(_Event):
    type: Literal["hello"]
    protocol: int
    engine_version: Str64
    source: SourceInfo


class Counter(_Event):
    packets: NonNeg
    bytes: NonNeg


class EndpointStat(_Event):
    ip: Str64
    mac: Str64 | None = None
    bytes_in: NonNeg
    bytes_out: NonNeg
    packets_in: NonNeg
    packets_out: NonNeg
    syn_out: NonNeg = 0
    syn_ports: NonNeg = 0
    probe_hosts: NonNeg = 0
    arp_targets: NonNeg = 0


class ConversationStat(_Event):
    client: Str64
    server: Str64
    proto: Annotated[int, Field(ge=0, le=255)]
    port: Annotated[int, Field(ge=0, le=65535)]
    packets: NonNeg
    bytes: NonNeg


class Neighbor(_Event):
    mac: Str64
    ip: Str64 | None = None
    hostname: Name | None = None
    source: Str64
    packets: NonNeg = 0


class NameCount(_Event):
    name: Name
    count: NonNeg


class DnsAnswer(_Event):
    name: Name
    ip: Str64


class DnsStats(_Event):
    queries: NonNeg = 0
    responses: NonNeg = 0
    nxdomain: NonNeg = 0
    top_queries: Annotated[list[NameCount], Field(max_length=1000)] = []
    answers: Annotated[list[DnsAnswer], Field(max_length=4000)] = []


class CaptureCounters(_Event):
    received: NonNeg = 0
    processed: NonNeg = 0
    bytes: NonNeg = 0
    dropped_kernel: NonNeg = 0
    dropped_queue: NonNeg = 0
    queue_high_water: NonNeg = 0
    filtered_out: NonNeg = 0
    packets_emitted: NonNeg = 0
    packets_suppressed: NonNeg = 0
    output_dropped: NonNeg = 0


class StatsEvent(_Event):
    type: Literal["stats"]
    ts: int
    duration: Annotated[float, Field(ge=0)]
    packets: NonNeg
    bytes: NonNeg
    truncated: NonNeg = 0
    protocols: dict[Str64, Counter]
    transport: dict[Str64, Counter]
    malformed: dict[Str64, NonNeg] = {}
    endpoints: Annotated[list[EndpointStat], Field(max_length=20_000)] = []
    endpoints_total: NonNeg = 0
    conversations: Annotated[list[ConversationStat], Field(max_length=2000)] = []
    neighbors: Annotated[list[Neighbor], Field(max_length=20_000)] = []
    dns: DnsStats = DnsStats()
    tls_sni: Annotated[list[NameCount], Field(max_length=1000)] = []
    http_hosts: Annotated[list[NameCount], Field(max_length=1000)] = []
    capture: CaptureCounters = CaptureCounters()


class PacketSummary(_Event):
    ts_us: NonNeg
    len: NonNeg
    caplen: NonNeg
    proto: Str64
    network: Str64 = ""
    transport: Str64 | None = None
    app: Str64 | None = None
    src_mac: Str64 | None = None
    dst_mac: Str64 | None = None
    src: Str64 | None = None
    dst: Str64 | None = None
    sport: Annotated[int, Field(ge=0, le=65535)] | None = None
    dport: Annotated[int, Field(ge=0, le=65535)] | None = None
    ttl: Annotated[int, Field(ge=0, le=255)] | None = None
    flags: Annotated[str, Field(max_length=8)] | None = None
    vlan: Annotated[int, Field(ge=0, le=4095)] | None = None
    name: Name | None = None
    info: Annotated[str, Field(max_length=2048)]
    malformed: Str64 | None = None
    truncated: bool = False


class PacketsEvent(_Event):
    type: Literal["packets"]
    items: Annotated[list[PacketSummary], Field(max_length=10_000)]


class ErrorEvent(_Event):
    type: Literal["error"]
    code: Str64
    message: Annotated[str, Field(max_length=4096)]


class ByeEvent(_Event):
    type: Literal["bye"]
    reason: Str64
    totals: CaptureCounters = CaptureCounters()


class PongEvent(_Event):
    type: Literal["pong"]


EngineEvent = Annotated[
    HelloEvent | StatsEvent | PacketsEvent | ErrorEvent | ByeEvent | PongEvent, Field(discriminator="type")
]
engine_event_adapter: TypeAdapter[EngineEvent] = TypeAdapter(EngineEvent)


class InterfaceAddress(_Event):
    address: Str64
    prefix_length: int | None = None


class InterfaceInfo(_Event):
    name: Annotated[str, Field(max_length=1024)]
    description: Annotated[str, Field(max_length=1024)] = ""
    addresses: list[InterfaceAddress] = []
    loopback: bool = False
    up: bool = False
    running: bool = False
    wireless: bool = False


class InterfaceList(_Event):
    pcap_backend: Str64
    pcap_version: Annotated[str, Field(max_length=256)] | None = None
    interfaces: Annotated[list[InterfaceInfo], Field(max_length=1000)]
