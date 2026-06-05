import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

import abiextract
from selector_store import load_entries, save_entries

TRANSFER_ABI = [
    {'type': 'function', 'name': 'transfer', 'inputs': [
        {'name': 'to', 'type': 'address'},
        {'name': 'amount', 'type': 'uint256'},
    ]},
    {'type': 'event', 'name': 'Transfer', 'inputs': [
        {'name': 'from', 'type': 'address'},
        {'name': 'to', 'type': 'address'},
        {'name': 'amount', 'type': 'uint256'},
    ]},
]

TUPLE_ABI = [
    {'type': 'function', 'name': 'submit', 'inputs': [
        {'name': 'items', 'type': 'tuple[]', 'components': [
            {'name': 'owner', 'type': 'address'},
            {'name': 'amount', 'type': 'uint256'},
        ]},
    ]},
]


class KeccakTest(unittest.TestCase):
    def test_empty_digest(self):
        self.assertEqual(
            abiextract.keccak256(b'').hex(),
            'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
        )


class ExtractionTest(unittest.TestCase):
    def test_transfer_selector_and_topic(self):
        entries = abiextract.extract_entries(TRANSFER_ABI)
        lookup = {entry['signature']: entry['identifier'] for entry in entries}
        self.assertEqual(lookup['transfer(address,uint256)'], '0xa9059cbb')
        self.assertEqual(
            lookup['Transfer(address,address,uint256)'],
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )

    def test_tuple_signature(self):
        entries = abiextract.extract_entries(TUPLE_ABI)
        self.assertEqual(entries[0]['signature'], 'submit((address,uint256)[])')

    def test_invalid_abi_shape(self):
        with self.assertRaises(ValueError):
            abiextract.extract_entries({'not': 'a list'})


class StoreTest(unittest.TestCase):
    def test_sqlite_round_trip(self):
        entries = abiextract.extract_entries(TRANSFER_ABI)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'cache.db'
            save_entries(db_path, entries, 'token.abi.json')
            loaded = load_entries(db_path)
            self.assertEqual(len(loaded), len(entries))
            self.assertEqual({row['signature'] for row in loaded}, {entry['signature'] for entry in entries})

    def test_upsert_replaces_source(self):
        entries = abiextract.extract_entries(TRANSFER_ABI)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'cache.db'
            save_entries(db_path, entries, 'first.json')
            save_entries(db_path, entries, 'second.json')
            self.assertEqual(len(load_entries(db_path)), len(entries))
