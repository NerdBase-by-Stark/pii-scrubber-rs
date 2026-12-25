"""Archives for the timing tree of the C4 integration: seeded, synthetic values only
(private 10/8 addresses, example.com and example.org names). Writes into OUT:
zips (stored and deflated), tar, tar.gz, tar.bz2, tar.xz, single .gz, .bz2 and .xz
files, and a tar.gz nested in a zip, each holding generated log, CSV and JSON members.

    python3 -I tools/gen_archive_tree.py OUT --copies N --lines L
"""
import argparse
import bz2
import gzip
import io
import lzma
import os
import random
import tarfile
import zipfile

MTIME = 1767225600


def members(r, lines):
    ip = lambda: "10.%d.%d.%d" % (r.randrange(40), r.randrange(256), r.randrange(1, 255))  # noqa: E731
    mail = lambda: "u%d.x@mail%d.example.com" % (r.randrange(600), r.randrange(20))  # noqa: E731
    host = lambda: "srv-%04x.site%d.example.org" % (r.randrange(65536), r.randrange(30))  # noqa: E731
    log = "".join(
        "2026-12-21T10:%02d:%02dZ accepted %s for %s via %s\n" % (i // 60 % 60, i % 60, ip(), mail(), host())
        for i in range(lines)
    ).encode()
    csv = ("ip,host,state\n" + "".join("%s,%s,up\n" % (ip(), host()) for _ in range(lines // 4))).encode()
    js = ("[" + ",".join('{"peer": "%s", "mail": "%s"}' % (ip(), mail()) for _ in range(lines // 4)) + "]").encode()
    return [("logs/app.log", log), ("data/peers.csv", csv), ("data/peers.json", js)]


def zip_bytes(ms, method):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", compression=method) as z:
        for name, data in ms:
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data, compress_type=method)
    return b.getvalue()


def tar_bytes(ms, mode):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=mode) as t:
        for name, data in ms:
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), MTIME
            t.addfile(info, io.BytesIO(data))
    return b.getvalue()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("out")
    a.add_argument("--copies", type=int, default=4)
    a.add_argument("--lines", type=int, default=400)
    args = a.parse_args()
    r = random.Random(20261221)
    os.makedirs(args.out, exist_ok=True)
    for k in range(args.copies):
        ms = members(r, args.lines)
        out = {
            f"z{k}-stored.zip": zip_bytes(ms, zipfile.ZIP_STORED),
            f"z{k}-deflated.zip": zip_bytes(ms, zipfile.ZIP_DEFLATED),
            f"t{k}.tar": tar_bytes(ms, "w"),
            f"t{k}.tar.gz": tar_bytes(ms, "w:gz"),
            f"t{k}.tar.bz2": tar_bytes(ms, "w:bz2"),
            f"t{k}.tar.xz": tar_bytes(ms, "w:xz"),
            f"s{k}.log.gz": gzip.compress(ms[0][1], mtime=0),
            f"s{k}.log.bz2": bz2.compress(ms[0][1]),
            f"s{k}.log.xz": lzma.compress(ms[0][1]),
            f"n{k}.zip": zip_bytes([("inner.tar.gz", tar_bytes(ms, "w:gz")), ms[1]], zipfile.ZIP_DEFLATED),
        }
        for name, data in out.items():
            with open(os.path.join(args.out, name), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main()
