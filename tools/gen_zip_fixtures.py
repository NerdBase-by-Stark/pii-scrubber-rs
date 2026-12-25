"""Write the clean zip fixtures that itests/archives.rs reads (routed item 2 of the C4
integration): zips as the Python standard library and the Info-ZIP `zip` program write
them, ZIP64 and LZMA included. Every value is synthetic (private 10/8 addresses, the
example.org domain). Run from the repository root:

    python3 -I tools/gen_zip_fixtures.py itests/fixtures/zip

The files are committed, so the tests do not need either writer. Info-ZIP output
depends on the zip program's version; the tests check only what any version writes.
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

MTIME = (2026, 1, 1, 0, 0, 0)
A = b"host 10.20.30.40 mail ops@example.org\n"
B = b"peer 10.20.30.41 says hi\n" * 40


def py(path, method, comment=b"", zip64=False):
    old = (zipfile.ZIP_FILECOUNT_LIMIT, zipfile.ZIP64_LIMIT)
    try:
        if zip64:
            # as the standard library's own tests do: small limits make it write the
            # zip64 end record, locator and extra fields for a small archive
            zipfile.ZIP_FILECOUNT_LIMIT = 1
            zipfile.ZIP64_LIMIT = 1
        with zipfile.ZipFile(path, "w", compression=method) as z:
            z.comment = comment
            z.writestr(zipfile.ZipInfo("a.log", MTIME), A, compress_type=method)
            d = zipfile.ZipInfo("dir/", MTIME)
            d.external_attr = 0o40755 << 16 | 0x10
            z.writestr(d, b"")
            info = zipfile.ZipInfo("dir/b.log", MTIME)
            if zip64:
                with z.open(info, "w", force_zip64=True) as f:
                    f.write(B)
            else:
                z.writestr(info, B, compress_type=method)
    finally:
        zipfile.ZIP_FILECOUNT_LIMIT, zipfile.ZIP64_LIMIT = old


def py_nested(path):
    """A zip stored (not compressed) as the last member of another, as Python's
    default ZIP_STORED writes it: the inner zip's end record sits in the outer zip's
    last 64 KiB."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr(zipfile.ZipInfo("deep.log", MTIME), A)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(zipfile.ZipInfo("first.log", MTIME), B)
        z.writestr(zipfile.ZipInfo("inner.zip", MTIME), inner.getvalue())


def infozip(path, extra_args, work):
    src = os.path.join(work, "tree")
    shutil.rmtree(src, ignore_errors=True)
    os.makedirs(os.path.join(src, "dir"))
    for name, data in (("a.log", A), ("dir/b.log", B)):
        p = os.path.join(src, name)
        with open(p, "wb") as f:
            f.write(data)
        os.utime(p, (1767225600, 1767225600))
    os.utime(os.path.join(src, "dir"), (1767225600, 1767225600))
    out = os.path.abspath(path)
    if os.path.exists(out):
        os.remove(out)
    env = dict(os.environ, TZ="UTC")
    subprocess.run(["zip", "-q", "-X", "-r", *extra_args, out, "a.log", "dir"],
                   cwd=src, check=True, env=env)


def main():
    dst = sys.argv[1]
    os.makedirs(dst, exist_ok=True)
    py(os.path.join(dst, "py-stored.zip"), zipfile.ZIP_STORED, comment=b"made for a test")
    py(os.path.join(dst, "py-deflated.zip"), zipfile.ZIP_DEFLATED)
    py(os.path.join(dst, "py-bzip2.zip"), zipfile.ZIP_BZIP2)
    py(os.path.join(dst, "py-lzma.zip"), zipfile.ZIP_LZMA)
    py(os.path.join(dst, "py-zip64.zip"), zipfile.ZIP_DEFLATED, zip64=True)
    py(os.path.join(dst, "py-zip64-lzma.zip"), zipfile.ZIP_LZMA, zip64=True)
    py_nested(os.path.join(dst, "py-nested-stored.zip"))
    work = tempfile.mkdtemp(prefix="zipfix-", dir=os.path.join(os.getcwd(), "work"))
    try:
        infozip(os.path.join(dst, "infozip.zip"), [], work)
        infozip(os.path.join(dst, "infozip-stored.zip"), ["-0"], work)
        infozip(os.path.join(dst, "infozip-zip64.zip"), ["-fz"], work)
        # a script before the zip with its offsets adjusted (`zip -A`), as a
        # self-extracting archive is written
        sfx = os.path.join(dst, "infozip-prefixed.zip")
        infozip(sfx, [], work)
        with open(sfx, "rb") as f:
            body = f.read()
        with open(sfx, "wb") as f:
            f.write(b"#!/bin/sh\necho unpack me\nexit 0\n" + body)
        subprocess.run(["zip", "-q", "-A", sfx], check=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for name in sorted(os.listdir(dst)):
        p = os.path.join(dst, name)
        r = subprocess.run(["unzip", "-tq", p], capture_output=True, text=True)
        print(f"{name}: {os.path.getsize(p)} bytes, unzip -t: {r.stdout.strip() or r.stderr.strip()}")


if __name__ == "__main__":
    main()
