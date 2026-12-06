"""Bounded, read-only UnityFS and serialized TextAsset inspection.

Supports the unencrypted SDK resource bundle shipped with this client. This
does not handle the game's custom BLK files or execute Unity code.
"""
from __future__ import annotations

import io
import struct
from pathlib import Path

LIMIT = 256 * 1024 * 1024


def lz4_block(data, expected):
    if not 0 <= expected <= LIMIT:
        raise ValueError('Unsupported decompressed size')
    output = bytearray()
    position = 0

    def length(initial):
        nonlocal position
        if initial == 15:
            while True:
                if position >= len(data):
                    raise ValueError('Truncated LZ4 length')
                byte = data[position]
                position += 1
                initial += byte
                if initial > expected:
                    raise ValueError('LZ4 length exceeds output bound')
                if byte != 255:
                    break
        return initial

    while position < len(data):
        token = data[position]
        position += 1
        count = length(token >> 4)
        if position + count > len(data) or len(output) + count > expected:
            raise ValueError('Invalid LZ4 literal length')
        output.extend(data[position:position + count])
        position += count
        if position == len(data):
            break
        if position + 2 > len(data):
            raise ValueError('Truncated LZ4 distance')
        distance = int.from_bytes(data[position:position + 2], 'little')
        position += 2
        count = length(token & 15) + 4
        if not distance or distance > len(output) or len(output) + count > expected:
            raise ValueError('Invalid LZ4 match')
        # Repeating a bounded previous window also handles overlapping matches.
        window = output[-distance:]
        output.extend((window * ((count + distance - 1) // distance))[:count])
    if len(output) != expected:
        raise ValueError('LZ4 output length mismatch')
    return bytes(output)


class Reader:
    def __init__(self, data, endian='<'):
        self.stream = io.BytesIO(data)
        self.endian = endian

    def read(self, count):
        if count < 0 or count > LIMIT:
            raise ValueError('Unsupported read length')
        value = self.stream.read(count)
        if len(value) != count:
            raise ValueError('Truncated Unity data')
        return value

    def unpack(self, format):
        return struct.unpack(self.endian + format, self.read(struct.calcsize(self.endian + format)))

    def align(self, size=4):
        self.read((-self.stream.tell()) % size)

    def string(self):
        count, = self.unpack('i')
        value = self.read(count).decode('utf-8')
        self.align()
        return value

    def cstring(self):
        data = bytearray()
        while (byte := self.read(1)) != b'\0':
            data.extend(byte)
            if len(data) > 16384:
                raise ValueError('Unbounded Unity string')
        return data.decode('utf-8')

    def count(self, maximum=100000):
        count, = self.unpack('i')
        if not 0 <= count <= maximum:
            raise ValueError('Invalid Unity table count')
        return count


def decompress(data, expected, flags):
    mode = flags & 63
    if mode == 0 and len(data) == expected:
        return data
    if mode in (2, 3):
        return lz4_block(data, expected)
    raise ValueError(f'Unsupported UnityFS compression: {mode}')


def bundle_files(path):
    data = Path(path).read_bytes()
    if len(data) > LIMIT:
        raise ValueError('UnityFS bundle exceeds inspection bound')
    reader = Reader(data, '>')
    if reader.cstring() != 'UnityFS':
        raise ValueError('Not an unencrypted UnityFS bundle')
    version, = reader.unpack('I')
    if version not in (6, 7, 8, 9):
        raise ValueError('Unsupported UnityFS version')
    reader.cstring()
    reader.cstring()
    size, compressed_size, raw_size, flags = reader.unpack('QIII')
    if size != len(data) or raw_size > LIMIT:
        raise ValueError('UnityFS size mismatch')
    if version >= 7:
        reader.align(16)
    if flags & 128:
        compressed = data[len(data) - compressed_size:]
    else:
        compressed = reader.read(compressed_size)
    info = Reader(decompress(compressed, raw_size, flags), '>')
    info.read(16)
    blocks = [info.unpack('IIH') for _ in range(info.count())]
    files = []
    for _ in range(info.count()):
        offset, length, file_flags = info.unpack('QQI')
        files.append((info.cstring(), offset, length, file_flags))
    if flags & 512:
        reader.align(16)
    output = bytearray()
    for raw, compressed, block_flags in blocks:
        if len(output) + raw > LIMIT:
            raise ValueError('UnityFS output exceeds inspection bound')
        output.extend(decompress(reader.read(compressed), raw, block_flags))
    result = {}
    for name, offset, length, _ in files:
        if name in result or offset + length > len(output):
            raise ValueError('Invalid UnityFS directory entry')
        result[name] = bytes(output[offset:offset + length])
    return result


def serialized_objects(data):
    header = Reader(data, '>')
    metadata_size, file_size, version, data_offset = header.unpack('4I')
    endian, = header.unpack('B')
    header.read(3)
    if not 17 <= version <= 22:
        raise ValueError('Unsupported serialized file version')
    if version >= 22:
        metadata_size, file_size, data_offset, _ = header.unpack('IQQQ')
    if file_size != len(data) or not data_offset <= file_size:
        raise ValueError('Serialized file size mismatch')
    reader = Reader(data, '>' if endian else '<')
    reader.read(header.stream.tell())
    unity_version = reader.cstring()
    reader.unpack('i')
    tree, = reader.unpack('?')
    classes = []
    for _ in range(reader.count()):
        class_id, stripped, script_index = reader.unpack('i?h')
        classes.append(class_id)
        if class_id == 114:
            reader.read(16)
        reader.read(16)
        if tree:
            nodes, strings = reader.unpack('2i')
            if not 0 <= nodes <= 100000 or not 0 <= strings <= LIMIT:
                raise ValueError('Invalid type-tree sizes')
            reader.read(nodes * (32 if version >= 19 else 24))
            reader.read(strings)
        if version >= 21 and tree:
            reader.read(4 * reader.count())
    objects = []
    for _ in range(reader.count()):
        reader.align()
        path_id, = reader.unpack('q')
        offset, = reader.unpack('Q' if version >= 22 else 'I')
        length, type_index = reader.unpack('Ii')
        if not 0 <= type_index < len(classes) or data_offset + offset + length > len(data):
            raise ValueError('Invalid serialized object extent')
        objects.append(dict(path_id=path_id, class_id=classes[type_index],
                            data=data[data_offset + offset:data_offset + offset + length]))
    return unity_version, objects


def text_assets(data):
    _, objects = serialized_objects(data)
    result = []
    for entry in objects:
        if entry['class_id'] != 49:
            continue
        reader = Reader(entry['data'])
        name = reader.string()
        content = reader.read(reader.count(LIMIT))
        result.append(dict(name=name, content=content, path_id=entry['path_id']))
    return result


def lz4_literals(data):
    """Encode a valid literal-only LZ4 block for deterministic offline staging."""
    size = len(data)
    header = bytearray([min(size, 15) << 4])
    if size >= 15:
        extra = size - 15
        while extra >= 255:
            header.append(255)
            extra -= 255
        header.append(extra)
    return bytes(header) + data


def repack_bundle(source, files):
    """Repack the pinned SDK bundle without changing flags or directory names."""
    data = Path(source).read_bytes()
    reader = Reader(data, '>')
    if reader.cstring() != 'UnityFS':
        raise ValueError('Unsupported bundle signature')
    version, = reader.unpack('I')
    if version not in (6, 9):
        raise ValueError('Only this SDK bundle version is supported for staging')
    reader.cstring()
    reader.cstring()
    prefix = data[:reader.stream.tell()]
    _, compressed, raw, flags = reader.unpack('QIII')
    if (version, flags) not in ((6, 0x43), (9, 0xa43)):
        raise ValueError('Unsupported SDK bundle flags')
    if version >= 7:
        reader.align(16)
    original = Reader(decompress(reader.read(compressed), raw, flags), '>')
    block_hash = original.read(16)
    original.read(original.count() * 10)
    entries = []
    for _ in range(original.count()):
        _, _, entry_flags = original.unpack('QQI')
        entries.append((original.cstring(), entry_flags))
    if set(files) != {name for name, _ in entries}:
        raise ValueError('Bundle directory entries changed')
    joined = bytearray()
    directory = bytearray(struct.pack('>I', len(entries)))
    for name, entry_flags in entries:
        content = files[name]
        directory.extend(struct.pack('>QQI', len(joined), len(content), entry_flags))
        directory.extend(name.encode('utf-8') + b'\0')
        joined.extend(content)
    if len(joined) > LIMIT:
        raise ValueError('Repacked bundle exceeds inspection bound')
    blocks = [bytes(joined[i:i + 131072]) for i in range(0, len(joined), 131072)]
    # Unity's archive reader rejects compressed info/blocks that are larger
    # than their advertised raw buffer. Literal-only LZ4 passed our permissive
    # decoder but exceeded that buffer for the 1.0.0 SDK archive.
    import lz4.block
    encoded = []
    compression_flags = []
    for block in blocks:
        compressed_block = lz4.block.compress(block, mode='high_compression', store_size=False)
        use_compression = len(compressed_block) < len(block)
        encoded.append(compressed_block if use_compression else block)
        compression_flags.append(3 if use_compression else 0)
    info = block_hash + struct.pack('>I', len(blocks))
    info += b''.join(struct.pack('>IIH', len(block), len(compressed), compression)
                     for block, compressed, compression in zip(blocks, encoded, compression_flags))
    info += directory
    encoded_info = lz4.block.compress(info, mode='high_compression', store_size=False)
    if len(encoded_info) >= len(info):
        encoded_info = info
        flags &= ~63
    start = len(prefix) + 20
    padding = bytes((-start) % 16) if version >= 7 else b''
    data_padding = bytes((-(start + len(padding) + len(encoded_info))) % 16) if flags & 512 else b''
    size = start + len(padding) + len(encoded_info) + len(data_padding) + sum(map(len, encoded))
    return (prefix + struct.pack('>QIII', size, len(encoded_info), len(info), flags)
            + padding + encoded_info + data_padding + b''.join(encoded))
