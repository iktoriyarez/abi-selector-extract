'''SQLite persistence for extracted ABI entries.'''

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = '''
CREATE TABLE IF NOT EXISTS abi_entries (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    signature TEXT NOT NULL,
    identifier TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (kind, signature)
)
'''


def _connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    if str(path) != ':memory:' and path.parent != Path('.'):
        path.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(str(db_path))


def save_entries(db_path: str | Path, entries: list[dict[str, str]], source: str) -> None:
    rows = [
        (entry['kind'], entry['name'], entry['signature'], entry['identifier'], source)
        for entry in entries
    ]
    with _connect(db_path) as connection:
        connection.execute(SCHEMA)
        connection.executemany(
            'INSERT INTO abi_entries(kind, name, signature, identifier, source) '
            'VALUES(?, ?, ?, ?, ?) '
            'ON CONFLICT(kind, signature) DO UPDATE SET '
            'name = excluded.name, identifier = excluded.identifier, source = excluded.source',
            rows,
        )


def load_entries(db_path: str | Path) -> list[dict[str, str]]:
    path = Path(db_path)
    if str(path) != ':memory:' and not path.exists():
        return []
    with _connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(SCHEMA)
        rows = connection.execute(
            'SELECT kind, name, signature, identifier FROM abi_entries ORDER BY kind, signature'
        ).fetchall()
    return [dict(row) for row in rows]
