"""BIP32 extended key parsing, child derivation and BIP44 path helpers.

Curve arithmetic for secp256k1 is implemented with the Python standard
library only, using decimal constants instead of long hex literals.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import List, Optional, Tuple

FIELD_PRIME = 2 ** 256 - 2 ** 32 - 977
CURVE_ORDER = 115792089237316195423570985008687907852837564279074904382605163141518161494337
GENERATOR_X = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GENERATOR_Y = 32670510020758816978083085130507043184471273380659243275938904335757337482424
HARDENED_OFFSET = 2 ** 31

XPRV_VERSIONS = {bytes.fromhex("0488ade4"): "mainnet", bytes.fromhex("04358394"): "testnet"}
XPUB_VERSIONS = {bytes.fromhex("0488b21e"): "mainnet", bytes.fromhex("043587cf"): "testnet"}

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Bip32Error(ValueError):
    """Base error for BIP32 operations."""


class KeyError(Bip32Error):
    """Raised when an extended key cannot be parsed."""


class DerivationError(Bip32Error):
    """Raised when a child key cannot be derived."""


@dataclass(frozen=True)
class ExtendedKey:
    """A parsed BIP32 extended private or public key."""

    version: bytes
    depth: int
    parent_fingerprint: bytes
    child_number: int
    chain_code: bytes
    key_data: bytes
    network: str
    is_private: bool

    def child(self, index: int) -> "ExtendedKey":
        if index < 0 or index >= 2 ** 32:
            raise DerivationError("child index out of range")
        hardened = index >= HARDENED_OFFSET
        if hardened and not self.is_private:
            raise DerivationError("cannot derive hardened child from a public key")
        data = self._serialize_for_hmac(index, hardened)
        digest = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        left, right = digest[:32], digest[32:]
        tweak = int.from_bytes(left, "big")
        if tweak >= CURVE_ORDER:
            raise DerivationError("invalid child tweak")
        if self.is_private:
            parent_scalar = int.from_bytes(self.key_data, "big")
            child_scalar = (parent_scalar + tweak) % CURVE_ORDER
            if child_scalar == 0:
                raise DerivationError("invalid child scalar")
            child_key = child_scalar.to_bytes(32, "big")
        else:
            point = _point_add(_scalar_mult(tweak, _generator()), _decode_point(self.key_data))
            if point is None:
                raise DerivationError("invalid child point")
            child_key = _encode_point(point)
        return ExtendedKey(
            version=self.version,
            depth=self.depth + 1,
            parent_fingerprint=self.fingerprint(),
            child_number=index,
            chain_code=right,
            key_data=child_key,
            network=self.network,
            is_private=self.is_private,
        )

    def _serialize_for_hmac(self, index: int, hardened: bool) -> bytes:
        index_bytes = index.to_bytes(4, "big")
        if hardened:
            prefix = b"\x00" + self.key_data
        else:
            prefix = self.public_key_bytes() if self.is_private else self.key_data
        return prefix + index_bytes

    def public_key_bytes(self) -> bytes:
        if self.is_private:
            scalar = int.from_bytes(self.key_data, "big")
            return _encode_point(_scalar_mult(scalar, _generator()))
        return self.key_data

    def fingerprint(self) -> bytes:
        digest = hashlib.new("ripemd160", hashlib.sha256(self.public_key_bytes()).digest()).digest()
        return digest[:4]

    def serialize(self) -> str:
        key_bytes = (b"\x00" + self.key_data) if self.is_private else self.key_data
        payload = (
            self.version
            + bytes([self.depth])
            + self.parent_fingerprint
            + self.child_number.to_bytes(4, "big")
            + self.chain_code
            + key_bytes
        )
        checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        return _base58_encode(payload + checksum)

    def neutered(self) -> "ExtendedKey":
        if not self.is_private:
            return self
        version = bytes.fromhex("0488b21e") if self.network == "mainnet" else bytes.fromhex("043587cf")
        return ExtendedKey(
            version=version,
            depth=self.depth,
            parent_fingerprint=self.parent_fingerprint,
            child_number=self.child_number,
            chain_code=self.chain_code,
            key_data=self.public_key_bytes(),
            network=self.network,
            is_private=False,
        )

    def derive_path(self, path: str) -> "ExtendedKey":
        key = self
        for index in parse_path(path):
            key = key.child(index)
        return key


def parse_path(path: str) -> List[int]:
    """Parse a BIP32 path such as m/44'/0'/0'/0/0 into child indexes."""
    cleaned = path.strip()
    if not cleaned:
        raise DerivationError("empty derivation path")
    parts = cleaned.split("/")
    if parts[0] in ("m", "M"):
        parts = parts[1:]
    indexes: List[int] = []
    for part in parts:
        if not part:
            raise DerivationError("empty path segment")
        hardened = part.endswith("'")
        digits = part[:-1] if hardened else part
        if not digits.isdigit():
            raise DerivationError(f"invalid path segment: {part}")
        value = int(digits)
        if value >= HARDENED_OFFSET:
            raise DerivationError(f"segment out of range: {part}")
        indexes.append(value + (HARDENED_OFFSET if hardened else 0))
    return indexes


def format_path(indexes: List[int], root: str = "m") -> str:
    parts = [root]
    for index in indexes:
        if index >= HARDENED_OFFSET:
            parts.append(f"{index - HARDENED_OFFSET}'")
        else:
            parts.append(str(index))
    return "/".join(parts)


def bip44_path(coin_type: int, account: int, change: int, address_index: int) -> str:
    """Build a BIP44 path for the given account, change chain and address index."""
    if account < 0 or change not in (0, 1) or address_index < 0:
        raise DerivationError("invalid BIP44 component")
    return f"m/44'/{coin_type}'/{account}'/{change}/{address_index}"


def parse_extended_key(text: str) -> ExtendedKey:
    """Decode a base58check xprv or xpub string into an ExtendedKey."""
    raw = _base58_decode(text.strip())
    if len(raw) != 82:
        raise KeyError("extended key must be 82 bytes")
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise KeyError("checksum mismatch")
    version = payload[:4]
    if version in XPRV_VERSIONS:
        network, is_private = XPRV_VERSIONS[version], True
    elif version in XPUB_VERSIONS:
        network, is_private = XPUB_VERSIONS[version], False
    else:
        raise KeyError("unknown extended key version")
    key_data = payload[45:78]
    if is_private:
        if key_data[0] != 0:
            raise KeyError("private key prefix must be zero")
        key_data = key_data[1:]
    else:
        if key_data[0] not in (2, 3):
            raise KeyError("public key must be compressed")
    return ExtendedKey(
        version=version,
        depth=payload[4],
        parent_fingerprint=payload[5:9],
        child_number=int.from_bytes(payload[9:13], "big"),
        chain_code=payload[13:45],
        key_data=key_data,
        network=network,
        is_private=is_private,
    )


def _base58_encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + encoded


def _base58_decode(text: str) -> bytes:
    number = 0
    for char in text:
        position = BASE58_ALPHABET.find(char)
        if position < 0:
            raise KeyError(f"invalid base58 character: {char}")
        number = number * 58 + position
    leading = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading + body


def _generator() -> Tuple[int, int]:
    return GENERATOR_X, GENERATOR_Y


def _inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, modulus - 2, modulus)


def _point_add(p: Optional[Tuple[int, int]], q: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % FIELD_PRIME == 0:
        return None
    if p == q:
        slope = (3 * x1 * x1) * _inverse(2 * y1, FIELD_PRIME) % FIELD_PRIME
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, FIELD_PRIME) % FIELD_PRIME
    x3 = (slope * slope - x1 - x2) % FIELD_PRIME
    y3 = (slope * (x1 - x3) - y1) % FIELD_PRIME
    return x3, y3


def _scalar_mult(scalar: int, point: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    result: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _encode_point(point: Optional[Tuple[int, int]]) -> bytes:
    if point is None:
        raise DerivationError("point at infinity")
    x, y = point
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def _decode_point(data: bytes) -> Tuple[int, int]:
    if len(data) != 33 or data[0] not in (2, 3):
        raise DerivationError("invalid compressed point")
    x = int.from_bytes(data[1:], "big")
    rhs = (pow(x, 3, FIELD_PRIME) + 7) % FIELD_PRIME
    y = pow(rhs, (FIELD_PRIME + 1) // 4, FIELD_PRIME)
    if (y * y) % FIELD_PRIME != rhs:
        raise DerivationError("point is not on the curve")
    if y % 2 != data[0] % 2:
        y = FIELD_PRIME - y
    return x, y
