import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

import abiextract

EVENT_ABI = [
    {'type': 'event', 'name': 'Transfer', 'inputs': [
        {'name': 'from', 'type': 'address'},
        {'name': 'to', 'type': 'address'},
        {'name': 'amount', 'type': 'uint256'},
    ]},
    {'type': 'function', 'name': 'balanceOf', 'inputs': [
        {'name': 'owner', 'type': 'address'},
    ]},
]


class EventTopicTest(unittest.TestCase):
    def test_transfer_topic_is_full_hash(self):
        entries = abiextract.extract_entries(EVENT_ABI)
        topics = [entry['identifier'] for entry in entries if entry['kind'] == 'event']
        self.assertIn('0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef', topics)

    def test_selector_is_four_bytes(self):
        entries = abiextract.extract_entries(EVENT_ABI)
        selectors = [entry['identifier'] for entry in entries if entry['kind'] == 'function']
        self.assertEqual(selectors, ['0x70a08231'])
