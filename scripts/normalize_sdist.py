# -*- coding: utf-8 -*-
"""Rewrite a source distribution as a byte-reproducible tar.gz.

``python -m build`` produces a byte-identical wheel across two builds with the
same ``SOURCE_DATE_EPOCH``, but setuptools' sdist carries build-time mtimes in
its PAX headers and gzip header. This script rewrites the archive with every
member's mtime set to ``SOURCE_DATE_EPOCH``, uid/gid 0, empty owner names,
members sorted by name, and a zero gzip mtime, so two builds of the same tree
hash identically.

Usage: python scripts/normalize_sdist.py <in.tar.gz> <out.tar.gz> <epoch>
"""
from __future__ import annotations

import gzip
import io
import sys
import tarfile


def normalize(source: str, destination: str, epoch: int) -> None:
    with tarfile.open(source, "r:gz") as archive:
        members = sorted(archive.getmembers(), key=lambda member: member.name)
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w", format=tarfile.PAX_FORMAT) as out:
            for member in members:
                info = tarfile.TarInfo(member.name)
                info.type = member.type
                info.mode = member.mode
                info.mtime = epoch
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                if member.isfile():
                    data = archive.extractfile(member).read()
                    info.size = len(data)
                    out.addfile(info, io.BytesIO(data))
                else:
                    out.addfile(info)
    with open(destination, "wb") as handle:
        with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=0) as stream:
            stream.write(payload.getvalue())


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        sys.stderr.write("usage: normalize_sdist.py <in.tar.gz> <out.tar.gz> <epoch>\n")
        return 2
    normalize(argv[1], argv[2], int(argv[3]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
