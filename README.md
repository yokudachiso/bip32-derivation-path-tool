# BIP32 Derivation Path Inspector — xprv & xpub Tool

## Technical Overview

BIP32 Derivation Path Inspector is a pure Python standard-library utility that parses, validates, and walks extended keys. The engine decodes the Base58Check payload of an xprv or xpub string, verifies its double SHA-256 checksum, and splits the 78-byte body into version bytes, depth, parent fingerprint, child number, chain code, and the 32-byte key material. Version bytes decide whether the record is private or public, and the depth and parent fingerprint fields are cross-checked against the requested path so a key cannot be applied at the wrong level. Derivation follows the BIP32 specification: HMAC-SHA512 over the chain code and serialized index, with the left half used as the additive tweak and the right half becoming the child chain code. Hardened indexes are offset by 2^31 and rejected for public parents. Path strings such as m/44'/0'/0'/0/0 are tokenized, hardened markers normalized, and each segment range-checked before any arithmetic runs. The same routines back the bip44 python library helpers, so scripted audits and the CLI share one code path.

## Platform Packages

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/bip32-derivation-path-win-x86_64.zip) |
| macOS | zip | [Download](../../releases/latest/download/bip32-derivation-path-osx-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/bip32-derivation-path-linux-x64.tar.gz) |

Platform release bundles for Windows x64, macOS Universal, and Linux x86_64.

## Runtime Preview

<img src="assets/bip32-derivation-windows-9e8ee9.png" width="750" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool interface view">

## Core Capabilities

- Extended key parsing for xprv and xpub with strict Base58Check and checksum validation.
- Path parsing that accepts hardened apostrophes, normalizes whitespace, and rejects out-of-range indexes.
- Step-by-step derivation output showing each intermediate key along the requested path.
- Chain listing with `--list N`, walking sibling indexes from the final path segment.
- BIP44 helper that builds standard account, change, and address paths from numeric components.
- Deterministic error types (`Bip32Error`) so callers can branch on parse versus derivation failures.
- Zero third-party dependencies, which keeps the core usable as a bip32 python library drop-in.

## Usage & Examples

Inspect a path against an extended public key:

```sh
bip32-derivation-path xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz m/44'/0'/0'/0/0
```

List five consecutive addresses on the final chain segment:

```sh
bip32-derivation-path xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi m/44'/0'/0'/0/0 --list 5
```

Programmatic use of the same engine:

```python
from bip32derivation.engine import parse_extended_key, parse_path, format_path

key = parse_extended_key("xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz")
indexes = parse_path("m/44'/0'/0'/0/0")
child = key.derive_path(format_path(indexes))
print(child.serialize())
```

This workflow mirrors a typical hd wallet derivation python pipeline: parse, validate, derive, serialize.

## Development

Stack: python (py_lib_bin).

Project structure:

```text
.gitignore
bin/bip32-derivation-path.py
lib/bip32derivation/__init__.py
lib/bip32derivation/engine.py
pyproject.toml
tests/__init__.py
tests/test_engine.py
```

Local build and test commands:

```sh
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
```

The repository is published under the MIT license; see `LICENSE` for the full terms. Contributions are reviewed against the unit tests in `tests/test_engine.py`, which cover path parsing, hardened index handling, and checksum rejection. Tag `r1.4-stable` marks the current release line.

## OS Captures

| Input | Result |
| --- | --- |
| <img src="assets/bip32-derivation-linux-0c4cf1.png" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool CLI usage"> | <img src="assets/bip32-derivation-macos-ab873d.webp" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool CLI usage"> |
| <img src="assets/bip32-derivation-view1-b8b643.webp" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool output summary"> |  |

## Troubleshooting

### Why does my xpub fail with a checksum error?

Base58Check decoding recomputes the double SHA-256 checksum over the payload and compares the final four bytes. A single transposed character, a stray space, or a truncated string will fail that comparison. Copy the key again from its source without wrapping, then retry.

### Why is a hardened segment rejected for a public key?

Hardened derivation needs the private scalar, so an xpub cannot produce children at indexes offset by 2^31. Either supply the matching xprv or drop the apostrophe markers and derive a non-hardened path from the public parent.

### Why does the path parser complain about my input?

Segments must be decimal integers below 2^31, optionally followed by an apostrophe. Empty segments, leading `m//`, or values such as 2147483648 are refused before any derivation runs. Normalize the string to the canonical `m/44'/0'/0'/0/0` form.

### How do I get more than one address from a single run?

Pass `--list N` with the base path. The tool derives the parent of the last segment once, then walks N consecutive child indexes from that parent, printing each serialized result on its own line.

## Operational Constraints

The tool is offline and never contacts a network or node. It performs no BIP39 wordlist lookup, no SHA-256 mnemonic checksum repair, and no seed generation; it operates strictly on already-serialized extended keys.

Extended keys are sensitive material. Private keys printed to a terminal may persist in shell history or scrollback, so prefer public keys for inspection and treat any xprv output as confidential.

Derivation is CPU-bound but fast; very large `--list` counts produce long output and should be redirected to a file. The engine targets Python 3.9 or newer and uses only the standard library.

For reproducible workflows, pin the release archive and record the tag. The project is also indexed as a bip44 derivation github reference and an hd wallet library github example, so mirror the documented CLI flags when scripting against it. The bip44 python library helpers remain the supported entry point for path construction.
