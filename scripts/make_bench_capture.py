"""Writes a large synthetic capture for benchmarks (docs/benchmarks.md).

    python scripts/make_bench_capture.py OUT.pcap [--packets 1000000] [--seconds 600]

Repeats the frames of tests/fixtures/pcap/mixed.pcap (see make_fixtures.py)
with timestamps spread evenly over --seconds of traffic. The result is a
BENCHMARK INPUT ONLY: never present numbers from it as real network traffic.
Do not commit the output (about 110 MB for the defaults).
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

FIXTURE = (
    Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "pcap" / "mixed.pcap"
)
BASE_TS = 1_765_000_000  # 2025-12-06, fixed so runs are comparable


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out", type=Path)
    ap.add_argument("--packets", type=int, default=1_000_000)
    ap.add_argument("--seconds", type=float, default=600.0)
    args = ap.parse_args()

    src = FIXTURE.read_bytes()
    header, records, off = src[:24], [], 24
    while off < len(src):
        _ts, _us, incl, orig = struct.unpack("<IIII", src[off : off + 16])
        records.append((incl, orig, src[off + 16 : off + 16 + incl]))
        off += 16 + incl

    with args.out.open("wb") as out:
        out.write(header)
        for i in range(args.packets):
            incl, orig, data = records[i % len(records)]
            t = i * args.seconds / args.packets
            out.write(
                struct.pack("<IIII", BASE_TS + int(t), int((t % 1) * 1e6), incl, orig)
            )
            out.write(data)
    print(
        f"wrote {args.out} ({args.out.stat().st_size / 1e6:.1f} MB, {args.packets} packets)"
    )


if __name__ == "__main__":
    main()
