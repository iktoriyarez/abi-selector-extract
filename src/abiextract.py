'''Core ABI parsing and Keccak-256 helpers.'''

from __future__ import annotations

from typing import Any

MASK = (1 << 64) - 1

ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f1600(state: list[int]) -> None:
    for rc in RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for index in range(25):
            state[index] ^= d[index % 5]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                lane = x + 5 * y
                state[lane] = (b[lane] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])) & MASK
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for index in range(rate // 8):
            state[index] ^= int.from_bytes(block[index * 8:(index + 1) * 8], 'little')
        _keccak_f1600(state)
    return b''.join(lane.to_bytes(8, 'little') for lane in state[:4])


def _canonical_type(param: dict[str, Any]) -> str:
    type_name = str(param.get('type', ''))
    if type_name.startswith('tuple'):
        suffix = type_name[5:]
        components = param.get('components') or []
        inner = ','.join(_canonical_type(component) for component in components)
        return f'({inner}){suffix}'
    base = type_name
    suffix = ''
    if '[' in type_name:
        base, rest = type_name.split('[', 1)
        suffix = '[' + rest
    if base in ('uint', 'int'):
        base = f'{base}256'
    return base + suffix


def signature_for(item: dict[str, Any]) -> str:
    inputs = item.get('inputs') or []
    types = ','.join(_canonical_type(param) for param in inputs)
    name = str(item.get('name', ''))
    return f'{name}({types})'


def extract_entries(abi: Any) -> list[dict[str, str]]:
    if not isinstance(abi, list):
        raise ValueError('ABI must be a JSON array')
    entries = []
    for item in abi:
        if not isinstance(item, dict):
            continue
        kind = item.get('type')
        if kind not in ('function', 'event'):
            continue
        name = item.get('name')
        if not isinstance(name, str) or not name:
            continue
        signature = signature_for(item)
        digest = keccak256(signature.encode('utf-8')).hex()
        identifier = '0x' + (digest[:8] if kind == 'function' else digest)
        entries.append({'kind': kind, 'name': name, 'signature': signature, 'identifier': identifier})
    return entries
