# abi-selector-extract

Extract Ethereum ABI function selectors and event topic hashes from a JSON file.
Results can be printed, emitted as JSON, or cached in SQLite for later queries.

## Quick start

```bash
python -m abiextract token.abi.json --selectors
```

Typical output:

```text
0xa9059cbb  function transfer(address,uint256)
0x70a08231  function balanceOf(address)
```

Event topics use the same command with --events:

```bash
python -m abiextract token.abi.json --events
0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef  event Transfer(address,address,uint256)
```

## How it works

The extractor canonicalizes ABI input types, builds the Solidity signature,
and hashes it with a small pure-Python Keccak-256 implementation.
Function identifiers keep the first four bytes; event identifiers keep the full 32-byte hash.

Tuple components and array suffixes are preserved, so `(address,uint256)[]` produces
a stable signature before hashing.

## Options

| Flag | Purpose |
| --- | --- |
| `abi` | ABI JSON file to read |
| `--selectors` | Print function selectors only |
| `--events` | Print event topic hashes only |
| `--json` | Emit a JSON array instead of text |
| `--store PATH` | Write extracted entries to a SQLite database |
| `--list` | Read entries from the database named by `--store` |

Passing neither `--selectors` nor `--events` prints functions and events.

## Output and cache

Text output is one line per entry: identifier, kind, and canonical signature.
JSON output contains `kind`, `name`, `signature`, and `identifier` keys.

The SQLite cache uses a single table:

```sql
CREATE TABLE abi_entries (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    signature TEXT NOT NULL,
    identifier TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (kind, signature)
);
```

## Project layout

- `src/abiextract.py` contains hashing, type canonicalization, extraction, and the CLI.
- `src/selector_store.py` owns the SQLite schema and read/write helpers.
- `tests/test_abiextract.py` covers known hashes, selector extraction, and cache round trips.

## Development

```bash
python -m unittest discover -s tests -v
python -m py_compile src/abiextract.py src/selector_store.py
```

## Limitations

The tool reads ABI JSON only; it does not fetch ABIs from a chain or block explorer.
Keccak-256 is implemented locally to keep the runtime dependency-free.

## License

MIT
