"""Decode string literals for the fingerprinted CNRELWin1.0.0 client, offline.

The table and cipher are transcribed from RVA 0x142f0 and 0x46b90.
No game process, account data, or network access is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from functools import lru_cache
from pathlib import Path

METADATA_SHA256 = "b6cebea72626387e88a52c01fac93507fa394334bc49933161f7427cc6ccc746"
BINARY_SHA256 = "bc5d46f0529ee7047328dcdb46a279bfe8342990a185554d011ef3c2a8120487"
MASK = (1 << 64) - 1
TABLE = 0x7781E8
DATA = 0xE35468


def crypt(index: int, data: bytes) -> bytes:
    key = (((index * 0xF4112B3C97C003B0 + 0x1CB0B57B4484F104) & MASK)
           ^ 0x7E9EAEC353646C40)
    key = ((key * 0x44DA7C676D741149) & MASK) ^ 0x66B56308264FF8C8
    result = bytearray()
    for offset in range(0, len(data), 8):
        block = data[offset:offset + 8]
        result.extend(a ^ b for a, b in zip(block, struct.pack("<Q", key)))
        key = (key + 0x2DC0120E7475151C) & MASK
    return bytes(result)


class Literals:
    def __init__(self, client: Path, verify_binary=True):
        self.client = Path(client)
        self.data = (self.client / "PetitPlanet_Data/il2cpp_data/Metadata/global-metadata.dat").read_bytes()
        if hashlib.sha256(self.data).hexdigest() != METADATA_SHA256:
            raise ValueError("Unsupported metadata fingerprint")
        if verify_binary and hashlib.file_digest((self.client / "GameAssembly.dll").open("rb"), "sha256").hexdigest() != BINARY_SHA256:
            raise ValueError("Unsupported GameAssembly fingerprint")
        self.rows = []
        expected = 0
        for pos in range(TABLE, DATA - 7, 8):
            offset, length = struct.unpack_from("<II", self.data, pos)
            offset = (offset + 0xF16CE815) & 0xFFFFFFFF
            length = (length + 0xC4589261) & 0xFFFFFFFF
            if offset != expected or DATA + offset + length > len(self.data):
                break
            self.rows.append((offset, length))
            expected = offset + length
        if not self.rows:
            raise ValueError("Empty literal table")

    @lru_cache(maxsize=None)
    def raw(self, index):
        offset, length = self.rows[index]
        return crypt(index, self.data[DATA + offset:DATA + offset + length])

    def text(self, index):
        return self.raw(index).decode("utf-8", errors="strict")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    literals = Literals(args.client)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    records = []
    for index in range(len(literals.rows)):
        raw = literals.raw(index)
        try:
            value = raw.decode("utf-8")
        except UnicodeError:
            continue
        records.append(dict(index=index, value=value))
    args.out.write_text(json.dumps(dict(metadata_sha256=METADATA_SHA256,
        binary_sha256=BINARY_SHA256, literal_count=len(literals.rows), literals=records),
        ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(dict(literal_count=len(literals.rows), utf8_count=len(records),
        literal_bytes=sum(n for _, n in literals.rows), report=str(args.out))))


if __name__ == "__main__":
    main()
