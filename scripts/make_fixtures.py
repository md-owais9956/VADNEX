"""Generates the synthetic capture fixtures in tests/fixtures/pcap.

The packets are built byte by byte with correct IPv4/TCP/UDP checksums, so
other tools (Wireshark, tcpdump) decode them the same way NetScope does. The
output is deterministic: re-running the script must not change the files.

These are TEST fixtures only. NetScope never shows synthetic traffic as real
traffic; the dashboard displays only what the engine captured or read from a
file the user chose.

Usage:  python scripts/make_fixtures.py
"""

from __future__ import annotations

import struct
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "pcap"

BASE_TS = 1_765_000_000  # 2025-12-06T05:46:40Z

MAC_HOST = bytes.fromhex("020000000001")  # locally administered, never a real vendor
MAC_ROUTER = bytes.fromhex("020000000002")
MAC_PRINTER = bytes.fromhex("020000000003")
MAC_SCANNER = bytes.fromhex("020000000066")
BROADCAST = b"\xff" * 6
IP_HOST = bytes([192, 168, 1, 10])
IP_ROUTER = bytes([192, 168, 1, 1])
IP_PRINTER = bytes([192, 168, 1, 20])
IP_SCANNER = bytes([192, 168, 1, 66])
IP_WEB = bytes([93, 184, 216, 34])  # example.com (documentation use)
IP_DNS = bytes([192, 168, 1, 1])
IP6_HOST = bytes.fromhex("fe800000000000000000000000000001")
IP6_ROUTER = bytes.fromhex("fe800000000000000000000000000002")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ether(dst: bytes, src: bytes, ethertype: int, payload: bytes, vlan: int | None = None) -> bytes:
    if vlan is not None:
        return dst + src + struct.pack("!HHH", 0x8100, vlan, ethertype) + payload
    return dst + src + struct.pack("!H", ethertype) + payload


def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, ttl: int = 64, ihl: int = 5, ident: int = 1) -> bytes:
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total, ident, 0x4000, ttl, proto, 0, src, dst)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def ipv6(src: bytes, dst: bytes, next_header: int, payload: bytes, hop_limit: int = 64) -> bytes:
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header, hop_limit, src, dst) + payload


def pseudo4(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    return src + dst + struct.pack("!BBH", 0, proto, length)


def pseudo6(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    return src + dst + struct.pack("!I3xB", length, proto)


def udp(src: bytes, dst: bytes, sport: int, dport: int, payload: bytes, v6: bool = False) -> bytes:
    length = 8 + len(payload)
    seg = struct.pack("!HHHH", sport, dport, length, 0) + payload
    pseudo = pseudo6(src, dst, 17, length) if v6 else pseudo4(src, dst, 17, length)
    csum = checksum(pseudo + seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", csum) + seg[8:]


def tcp(src: bytes, dst: bytes, sport: int, dport: int, flags: int, payload: bytes = b"", seq: int = 1000,
        ack: int = 0) -> bytes:
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + payload
    csum = checksum(pseudo4(src, dst, 6, len(seg)) + seg)
    return seg[:16] + struct.pack("!H", csum) + seg[18:]


def icmp_echo(kind: int, ident: int, seq: int) -> bytes:
    body = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + b"netscope"
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def icmpv6(src: bytes, dst: bytes, body: bytes) -> bytes:
    csum = checksum(pseudo6(src, dst, 58, len(body)) + body)
    return body[:2] + struct.pack("!H", csum) + body[4:]


def arp(op: int, sha: bytes, spa: bytes, tha: bytes, tpa: bytes) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, sha, spa, tha, tpa)


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def dns_query(ident: int, name: str, qtype: int) -> bytes:
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(ident: int, name: str, qtype: int, addresses: list[bytes], rcode: int = 0) -> bytes:
    header = struct.pack("!HHHHHH", ident, 0x8180 | rcode, 1, len(addresses), 0, 0)
    question = dns_name(name) + struct.pack("!HH", qtype, 1)
    answers = b""
    for addr in addresses:
        rtype = 1 if len(addr) == 4 else 28
        # 0xC00C: compression pointer to the question name at offset 12.
        answers += struct.pack("!HHHIH", 0xC00C, rtype, 1, 300, len(addr)) + addr
    return header + question + answers


def tls_client_hello(sni: str) -> bytes:
    host = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    versions = struct.pack("!HHB", 43, 5, 4) + struct.pack("!HH", 0x0304, 0x0303)
    extensions = sni_ext + versions
    body = (
        struct.pack("!H", 0x0303)
        + bytes(range(32))  # random
        + b"\x00"  # session id
        + struct.pack("!HHH", 4, 0x1301, 0x1302)  # cipher suites
        + b"\x01\x00"  # compression: null
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake


def dhcp_request(client_mac: bytes, hostname: str, xid: int) -> bytes:
    fixed = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4,
                        b"\0" * 4, b"\0" * 4, client_mac + b"\0" * 10, b"", b"")
    options = (
        b"\x63\x82\x53\x63"
        + b"\x35\x01\x03"  # message type: request
        + b"\x32\x04" + IP_HOST  # requested address
        + b"\x0c" + bytes([len(hostname)]) + hostname.encode()
        + b"\xff"
    )
    return fixed + options


def dhcp_ack(client_mac: bytes, yiaddr: bytes, xid: int) -> bytes:
    fixed = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0, b"\0" * 4, yiaddr, IP_ROUTER,
                        b"\0" * 4, client_mac + b"\0" * 10, b"", b"")
    return fixed + b"\x63\x82\x53\x63" + b"\x35\x01\x05" + b"\xff"


def ndp_ns(src: bytes, target: bytes, src_mac: bytes) -> bytes:
    body = struct.pack("!BBHI16s", 135, 0, 0, 0, target) + struct.pack("!BB6s", 1, 1, src_mac)
    return body


def ndp_na(target: bytes, target_mac: bytes) -> bytes:
    return struct.pack("!BBHI16s", 136, 0, 0, 0x60000000, target) + struct.pack("!BB6s", 2, 1, target_mac)


def mixed_packets() -> list[tuple[float, bytes, int | None]]:
    """(time offset, frame, captured length or None for the whole frame)."""
    pkts: list[tuple[float, bytes, int | None]] = []

    def add(t: float, frame: bytes, caplen: int | None = None) -> None:
        pkts.append((t, frame, caplen))

    # Second 0: ARP, DHCP, DNS
    add(0.000, ether(BROADCAST, MAC_HOST, 0x0806, arp(1, MAC_HOST, IP_HOST, b"\0" * 6, IP_ROUTER)))
    add(0.001, ether(MAC_HOST, MAC_ROUTER, 0x0806, arp(2, MAC_ROUTER, IP_ROUTER, MAC_HOST, IP_HOST)))
    add(0.010, ether(BROADCAST, MAC_HOST, 0x0800,
                     ipv4(b"\0\0\0\0", b"\xff\xff\xff\xff", 17,
                          udp(b"\0\0\0\0", b"\xff\xff\xff\xff", 68, 67, dhcp_request(MAC_HOST, "lab-laptop", 0x1234)))))
    add(0.020, ether(MAC_HOST, MAC_ROUTER, 0x0800,
                     ipv4(IP_ROUTER, IP_HOST, 17, udp(IP_ROUTER, IP_HOST, 67, 68, dhcp_ack(MAC_HOST, IP_HOST, 0x1234)))))
    q = dns_query(0xBEEF, "example.com", 1)
    add(0.100, ether(MAC_ROUTER, MAC_HOST, 0x0800, ipv4(IP_HOST, IP_DNS, 17, udp(IP_HOST, IP_DNS, 50000, 53, q))))
    r = dns_response(0xBEEF, "example.com", 1, [IP_WEB])
    add(0.120, ether(MAC_HOST, MAC_ROUTER, 0x0800, ipv4(IP_DNS, IP_HOST, 17, udp(IP_DNS, IP_HOST, 53, 50000, r))))
    nx = dns_response(0xBEF0, "nonexistent.example", 1, [], rcode=3)
    add(0.130, ether(MAC_HOST, MAC_ROUTER, 0x0800, ipv4(IP_DNS, IP_HOST, 17, udp(IP_DNS, IP_HOST, 53, 50001, nx))))

    # Second 1: TCP handshake + TLS ClientHello, HTTP request
    add(1.000, ether(MAC_ROUTER, MAC_HOST, 0x0800, ipv4(IP_HOST, IP_WEB, 6, tcp(IP_HOST, IP_WEB, 51000, 443, 0x02))))
    add(1.020, ether(MAC_HOST, MAC_ROUTER, 0x0800,
                     ipv4(IP_WEB, IP_HOST, 6, tcp(IP_WEB, IP_HOST, 443, 51000, 0x12, seq=5000, ack=1001), ttl=56)))
    add(1.021, ether(MAC_ROUTER, MAC_HOST, 0x0800,
                     ipv4(IP_HOST, IP_WEB, 6, tcp(IP_HOST, IP_WEB, 51000, 443, 0x10, seq=1001, ack=5001))))
    add(1.022, ether(MAC_ROUTER, MAC_HOST, 0x0800,
                     ipv4(IP_HOST, IP_WEB, 6, tcp(IP_HOST, IP_WEB, 51000, 443, 0x18, tls_client_hello("example.com"),
                                                   seq=1001, ack=5001))))
    http = b"GET /index.html?token=secret HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: test\r\n\r\n"
    add(1.500, ether(MAC_ROUTER, MAC_HOST, 0x0800,
                     ipv4(IP_HOST, IP_WEB, 6, tcp(IP_HOST, IP_WEB, 51001, 80, 0x18, http, seq=7000, ack=1))))

    # Second 2: ICMP, IPv6 neighbour discovery, VLAN, malformed, truncated
    add(2.000, ether(MAC_ROUTER, MAC_HOST, 0x0800, ipv4(IP_HOST, IP_ROUTER, 1, icmp_echo(8, 1, 1))))
    add(2.001, ether(MAC_HOST, MAC_ROUTER, 0x0800, ipv4(IP_ROUTER, IP_HOST, 1, icmp_echo(0, 1, 1))))
    ns = icmpv6(IP6_HOST, IP6_ROUTER, ndp_ns(IP6_HOST, IP6_ROUTER, MAC_HOST))
    add(2.100, ether(bytes.fromhex("333300000002"), MAC_HOST, 0x86DD, ipv6(IP6_HOST, IP6_ROUTER, 58, ns, 255)))
    na = icmpv6(IP6_ROUTER, IP6_HOST, ndp_na(IP6_ROUTER, MAC_ROUTER))
    add(2.101, ether(MAC_HOST, MAC_ROUTER, 0x86DD, ipv6(IP6_ROUTER, IP6_HOST, 58, na, 255)))
    add(2.200, ether(MAC_HOST, MAC_PRINTER, 0x0800,
                     ipv4(IP_PRINTER, IP_HOST, 17, udp(IP_PRINTER, IP_HOST, 5353, 5353, b"\0" * 12)), vlan=42))
    bad = bytearray(ipv4(IP_HOST, IP_ROUTER, 17, udp(IP_HOST, IP_ROUTER, 1234, 9999, b"x")))
    bad[0] = 0x43  # IHL 3: below the 20-byte minimum
    add(2.300, ether(MAC_ROUTER, MAC_HOST, 0x0800, bytes(bad)))
    big = ether(MAC_ROUTER, MAC_HOST, 0x0800,
                ipv4(IP_HOST, IP_WEB, 6, tcp(IP_HOST, IP_WEB, 51002, 443, 0x18, b"\x17\x03\x03" + b"A" * 1200)))
    add(2.400, big, 64)  # captured with a 64-byte snap length
    return pkts


EXPECTED_MIXED_PACKETS = 19


def portscan_packets() -> list[tuple[float, bytes, int | None]]:
    pkts: list[tuple[float, bytes, int | None]] = []
    # 100 SYNs to 100 ports of one host within 0.5 s, then a ping sweep of 20 hosts.
    for i, port in enumerate(range(1, 101)):
        frame = ether(MAC_PRINTER, MAC_SCANNER, 0x0800,
                      ipv4(IP_SCANNER, IP_PRINTER, 6, tcp(IP_SCANNER, IP_PRINTER, 40000, port, 0x02, seq=i)))
        pkts.append((i * 0.005, frame, None))
    for i in range(20):
        target = bytes([192, 168, 1, 100 + i])
        frame = ether(BROADCAST, MAC_SCANNER, 0x0800, ipv4(IP_SCANNER, target, 1, icmp_echo(8, 7, i)))
        pkts.append((0.6 + i * 0.01, frame, None))
    return pkts


def write_pcap(path: Path, packets: list[tuple[float, bytes, int | None]], *, big_endian: bool = False,
               nanoseconds: bool = False, snaplen: int = 65535) -> None:
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    out = bytearray(struct.pack(f"{e}IHHiIII", magic, 2, 4, 0, 0, snaplen, 1))
    for t, frame, caplen in packets:
        sec = BASE_TS + int(t)
        frac_us = round((t - int(t)) * 1_000_000)
        frac = frac_us * 1000 if nanoseconds else frac_us
        data = frame[:caplen] if caplen else frame
        out += struct.pack(f"{e}IIII", sec, frac, len(data), len(frame)) + data
    path.write_bytes(bytes(out))


def write_pcapng(path: Path, packets: list[tuple[float, bytes, int | None]], *, big_endian: bool = True) -> None:
    e = ">" if big_endian else "<"

    def block(btype: int, body: bytes) -> bytes:
        body += b"\0" * ((4 - len(body) % 4) % 4)
        total = 12 + len(body)
        return struct.pack(f"{e}II", btype, total) + body + struct.pack(f"{e}I", total)

    shb = block(0x0A0D0D0A, struct.pack(f"{e}IHHq", 0x1A2B3C4D, 1, 0, -1))
    # if_tsresol = 9 (nanoseconds), then opt_endofopt.
    idb_opts = struct.pack(f"{e}HH", 9, 1) + b"\x09\0\0\0" + struct.pack(f"{e}HH", 0, 0)
    idb = block(1, struct.pack(f"{e}HHI", 1, 0, 65535) + idb_opts)
    # A name-resolution block that the reader must skip.
    nrb = block(4, struct.pack(f"{e}HH", 0, 0))
    out = bytearray(shb + idb + nrb)
    for t, frame, caplen in packets:
        ts = (BASE_TS * 1_000_000 + round(t * 1_000_000)) * 1000
        data = frame[:caplen] if caplen else frame
        body = struct.pack(f"{e}IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), len(frame)) + data
        out += block(6, body)
    path.write_bytes(bytes(out))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    mixed = mixed_packets()
    assert len(mixed) == EXPECTED_MIXED_PACKETS
    write_pcap(OUT / "mixed.pcap", mixed)
    write_pcap(OUT / "mixed-be-ns.pcap", mixed, big_endian=True, nanoseconds=True)
    write_pcapng(OUT / "mixed.pcapng", mixed)
    write_pcap(OUT / "portscan.pcap", portscan_packets())
    corrupt = bytearray((OUT / "mixed.pcap").read_bytes())
    struct.pack_into("<I", corrupt, 24 + 8, 0x7FFFFFFF)  # first record claims a 2 GiB packet
    (OUT / "corrupt.pcap").write_bytes(bytes(corrupt))
    for p in sorted(OUT.iterdir()):
        print(f"{p.name:20} {p.stat().st_size:7} bytes")


if __name__ == "__main__":
    main()
