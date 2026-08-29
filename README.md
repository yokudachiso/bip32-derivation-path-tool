# BIP32 Derivation Path Inspector — xprv & xpub Tool

Inspect BIP32 extended keys, walk account and change chains, and print the derivation path for every address. This small Python library and positional CLI parses xprv and xpub strings, validates base58check checksums, and exposes BIP44 helpers for deterministic wallet inspection on the command line.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/bip32-derivation-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/bip32-derivation-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/bip32-derivation-linux-x86_64.tar.gz) |

Prebuilt binaries for Windows, macOS, and Linux.

## Preview

<img src="assets/bip32-derivation-windows-9e8ee9.png" width="750" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool interface view">

## Features

- Parse mainnet and testnet xprv/xpub keys with base58check validation.
- Derive hardened and non-hardened children using secp256k1 arithmetic.
- Build BIP44 paths with account, change, and address index components.
- Walk a path and print the serialized key at every step.
- List consecutive addresses along a final chain from the CLI.
- Standard library only, with deterministic unit tests.

## Getting Started

Run the positional CLI with an extended key and a derivation path:

```bash
python3 bin/bip32-derivation-path.py <xprv-or-xpub> "m/44'/0'/0'/0/0"
```

Add `--list 5` to print five consecutive addresses along the final chain. Errors are reported on stderr with exit code 2. The same logic is importable as a BIP44 Python library, so scripts can call the path parser and derivation helpers directly without shelling out.

## Screenshots

| Input | Result |
| --- | --- |
| <img src="assets/bip32-derivation-linux-0c4cf1.png" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool CLI usage"> | <img src="assets/bip32-derivation-macos-ab873d.webp" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool CLI usage"> |
| <img src="assets/bip32-derivation-view1-b8b643.webp" width="350" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool output summary"> |  |

<details>
<summary>Secondary capture</summary>

Additional output summary captured during a derivation run.

</details>

## Development

```text
pyproject.toml
lib/bip32derivation/__init__.py
lib/bip32derivation/engine.py
bin/bip32-derivation-path.py
tests/test_engine.py
```

Run the standard-library test suite and compile check locally:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
```

The package is a BIP44 Python library focused on derivation path inspection; tests cover path parsing, BIP44 validation, and checksum rejection.

## Limitations

This tool is for inspection and education. It does not provide mnemonic-to-seed generation, address encoding for every coin, or wallet storage. Always verify keys and paths in a trusted environment before use.
