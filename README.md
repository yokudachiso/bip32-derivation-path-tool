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
