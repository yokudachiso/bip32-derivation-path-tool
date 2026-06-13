# BIP32 Derivation Path Inspector — xprv & xpub Tool

## Technical Overview

BIP32 Derivation Path Inspector is a pure Python standard-library utility that parses, validates, and walks extended keys. The engine decodes the Base58Check payload of an xprv or xpub string, verifies its double SHA-256 checksum, and splits the 78-byte body into version bytes, depth, parent fingerprint, child number, chain code, and the 32-byte key material. Version bytes decide whether the record is private or public, and the depth and parent fingerprint fields are cross-checked against the requested path so a key cannot be applied at the wrong level. Derivation follows the BIP32 specification: HMAC-SHA512 over the chain code and serialized index, with the left half used as the additive tweak and the right half becoming the child chain code. Hardened indexes are offset by 2^31 and rejected for public parents. Path strings such as m/44'/0'/0'/0/0 are tokenized, hardened markers normalized, and each segment range-checked before any arithmetic runs. The same routines back the bip44 python library helpers, so scripted audits and the CLI share one code path.

## Runtime Preview

<img src="assets/bip32-derivation-windows-9e8ee9.png" width="750" alt="BIP32 Derivation Path Inspector — xprv & xpub Tool interface view">

