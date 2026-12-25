#!/usr/bin/env python3
"""Seeded generator of a synthetic tree of .csv, .json, .jsonl and .log files for timing
chunk C2 (field-aware files and record output) against the Python edition.

Synthetic data only: private 10/8 addresses, documentation IPv6 (2001:db8::/32),
locally administered MACs, example.org hosts and mail addresses. Usage:

    python3 -I tools/gen_structured_tree.py OUT_DIR [--files N] [--rows N] [--seed N]
"""

import argparse
import json
import random
from pathlib import Path


def values(rng):
    ip = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
    ip6 = f"2001:db8::{rng.randrange(1, 0xffff):x}"
    mac = "02:" + ":".join(f"{rng.randrange(256):02x}" for _ in range(5))
    host = f"srv-{rng.randrange(10000):04d}.example.org"
    mail = f"user{rng.randrange(10000)}@example.org"
    return ip, ip6, mac, host, mail


def stamp(rng, i):
    return f"2026-0{1 + i % 9}-1{i % 10}T0{i % 10}:1{i % 6}:2{i % 10}Z"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--files", type=int, default=40)
    ap.add_argument("--rows", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20261221)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    for f in range(a.files):
        d = out / f"site{f % 5}"
        d.mkdir(exist_ok=True)
        rows = []
        for i in range(a.rows):
            ip, ip6, mac, host, mail = values(rng)
            rows.append((stamp(rng, i), ip, ip6, mac, host, mail, rng.randrange(10**6)))
        with open(d / f"inventory{f}.csv", "w", newline="") as fh:
            fh.write("ts,ip,ip6,mac,host,mail,n\r\n")
            for r in rows:
                fh.write(",".join(str(x) for x in r) + "\r\n")
        docs = [{"ts": r[0], "peer": {"ip": r[1], "ip6": r[2]}, "mac": r[3],
                 "tags": [r[4], r[5]], "n": r[6], "ok": i % 2 == 0, "x": None}
                for i, r in enumerate(rows)]
        (d / f"events{f}.json").write_text(json.dumps({"events": docs}, indent=2) + "\n")
        with open(d / f"stream{f}.jsonl", "w") as fh:
            for doc in docs:
                fh.write(json.dumps(doc) + "\n")
        with open(d / f"syslog{f}.log", "w") as fh:
            for r in rows:
                fh.write(f"{r[0]} {r[4]} sshd: accepted from {r[1]} mac {r[3]} for {r[5]}\n")
    total = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"{a.files * 4} files, {total} bytes in {out}")


if __name__ == "__main__":
    main()
