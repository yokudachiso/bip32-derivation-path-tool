import unittest

from bip32derivation.engine import (
    DerivationError,
    KeyError,
    bip44_path,
    format_path,
    parse_extended_key,
    parse_path,
)


class PathTests(unittest.TestCase):
    def test_parse_and_format_roundtrip(self) -> None:
        indexes = parse_path("m/44'/0'/0'/0/5")
