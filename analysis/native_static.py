"""Static PE/x64 inspection of owned local client files. Never reads a process."""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
from pathlib import Path


class PE:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        d = self.data
        if d[:2] != b'MZ':
            raise ValueError('Not a PE file')
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        if d[pe:pe + 4] != b'PE\0\0':
            raise ValueError('Invalid PE signature')
        count = struct.unpack_from('<H', d, pe + 6)[0]
        optional_size = struct.unpack_from('<H', d, pe + 20)[0]
        self.optional = pe + 24
        if struct.unpack_from('<H', d, self.optional)[0] != 0x20b:
            raise ValueError('Only PE32+ is supported')
        self.image_base = struct.unpack_from('<Q', d, self.optional + 24)[0]
        self.sections = []
        for index in range(count):
            pos = self.optional + optional_size + 40 * index
            name = d[pos:pos + 8].rstrip(b'\0').decode('ascii', errors='replace')
            vsize, rva, size, raw = struct.unpack_from('<4I', d, pos + 8)
            flags = struct.unpack_from('<I', d, pos + 36)[0]
            self.sections.append(dict(name=name, rva=rva, virtual_size=vsize,
                                      raw_size=size, raw_offset=raw, flags=flags))
        rva, size = struct.unpack_from('<II', d, self.optional + 112 + 3 * 8)
        self.functions = []
        if rva and size:
            pos = self.offset(rva)
            self.functions = [struct.unpack_from('<III', d, pos + i) for i in range(0, size - 11, 12)]
            self.functions.sort()
        self.starts = [row[0] for row in self.functions]

    def offset(self, rva):
        for section in self.sections:
            delta = rva - section['rva']
            if 0 <= delta < section['raw_size']:
                return section['raw_offset'] + delta
        raise ValueError(f'RVA 0x{rva:x} has no file data')

    def rva(self, offset):
        for section in self.sections:
            delta = offset - section['raw_offset']
            if 0 <= delta < section['raw_size']:
                return section['rva'] + delta
        raise ValueError(f'File offset 0x{offset:x} has no section')

    def read(self, rva, size):
        offset = self.offset(rva)
        return self.data[offset:offset + size]

    def u32(self, rva):
        return struct.unpack('<I', self.read(rva, 4))[0]

    def u64(self, rva):
        return struct.unpack('<Q', self.read(rva, 8))[0]

    def function_range(self, rva):
        index = bisect.bisect_right(self.starts, rva) - 1
        if index >= 0:
            begin, end, unwind = self.functions[index]
            if begin <= rva < end:
                return begin, end
        return rva, rva + 512

    def disassemble(self, rva, max_bytes=4096):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        begin, end = self.function_range(rva)
        end = min(end, begin + max_bytes)
        engine = Cs(CS_ARCH_X86, CS_MODE_64)
        return dict(requested_rva=hex(rva), begin_rva=hex(begin), end_rva=hex(end),
                    instructions=[dict(rva=hex(i.address - self.image_base), bytes=i.bytes.hex(),
                                       mnemonic=i.mnemonic, operands=i.op_str)
                                  for i in engine.disasm(self.read(begin, end - begin), self.image_base + begin)])

    def rip_xrefs(self, targets):
        targets = set(targets)
        matches = []
        for section in self.sections:
            if not section['flags'] & 0x20000000:
                continue
            start, size = section['raw_offset'], section['raw_size']
            code = self.data[start:start + size]
            pattern = rb'[\x48\x4c]?[\x8d\x8b\x63][\x05\x0d\x15\x1d\x25\x2d\x35\x3d][\x00-\xff]{4}'
            for match in re.finditer(pattern, code):
                rva = section['rva'] + match.start()
                length = len(match.group())
                target = rva + length + struct.unpack_from('<i', code, match.end() - 4)[0]
                if target in targets:
                    begin, end = self.function_range(rva)
                    matches.append(dict(instruction_rva=hex(rva), target_rva=hex(target),
                                        function_rva=hex(begin)))
        return matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--function-rva', action='append', default=[], type=lambda s: int(s, 0))
    parser.add_argument('--needle', action='append', default=[])
    parser.add_argument('--max-bytes', type=int, default=4096)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    pe = PE(args.binary)
    needles = []
    for needle in args.needle:
        raw = needle.encode('utf-8')
        offsets = [m.start() for m in re.finditer(re.escape(raw), pe.data)]
        needles.append(dict(needle=needle, offsets=offsets,
                            rvas=[pe.rva(o) for o in offsets]))
    targets = [rva for item in needles for rva in item['rvas']]
    xrefs = pe.rip_xrefs(targets) if targets else []
    functions = sorted(set(args.function_rva + [int(x['function_rva'], 0) for x in xrefs]))
    result = dict(binary=str(args.binary.resolve()), sha256=hashlib.sha256(pe.data).hexdigest(),
                  image_base=hex(pe.image_base), needles=needles, xrefs=xrefs,
                  functions=[pe.disassemble(rva, args.max_bytes) for rva in functions])
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    for function in result['functions']:
        print('FUNCTION', function['begin_rva'], 'END', function['end_rva'])
        for i in function['instructions']:
            print(i['rva'], i['mnemonic'], i['operands'])
    print('XREFS', json.dumps(xrefs))


if __name__ == '__main__':
    main()
