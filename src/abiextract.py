'''Extract Ethereum ABI function selectors and event topics.'''

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from selector_store import load_entries, save_entries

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='abiextract', description='Extract selectors and event topics from ABI JSON.')
    parser.add_argument('abi', nargs='?', help='Path to an ABI JSON file')
    parser.add_argument('--selectors', action='store_true', help='Show function selectors')
    parser.add_argument('--events', action='store_true', help='Show event topic hashes')
    parser.add_argument('--json', action='store_true', help='Emit JSON')
    parser.add_argument('--store', type=Path, help='SQLite cache path')
    parser.add_argument('--list', action='store_true', help='List cached entries')
    return parser


def _emit(entries: list[dict[str, str]], as_json: bool) -> None:
    if as_json:
        print(json.dumps(entries, indent=2))
        return
    for entry in entries:
        ident = entry['identifier']
        kind = entry['kind']
        signature = entry['signature']
        print(f'{ident}  {kind:<8} {signature}')


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list:
        if not args.store:
            print('abiextract: --list requires --store', file=sys.stderr)
            return 2
        _emit(load_entries(args.store), args.json)
        return 0
    if not args.abi:
        parser.error('an ABI file is required unless --list is used')
    try:
        abi = json.loads(Path(args.abi).read_text(encoding='utf-8'))
    except OSError as exc:
        print(f'abiextract: cannot read {args.abi}: {exc}', file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f'abiextract: invalid JSON: {exc}', file=sys.stderr)
        return 1
    try:
        entries = extract_entries(abi)
    except ValueError as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 1
    if args.store:
        save_entries(args.store, entries, str(args.abi))
    if args.selectors or args.events:
        kinds = set()
        if args.selectors:
            kinds.add('function')
        if args.events:
            kinds.add('event')
        entries = [entry for entry in entries if entry['kind'] in kinds]
    _emit(entries, args.json)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
