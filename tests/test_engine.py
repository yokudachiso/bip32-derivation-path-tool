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
        self.assertEqual(indexes[:3], [44 + 2 ** 31, 2 ** 31, 2 ** 31])
        self.assertEqual(format_path(indexes), "m/44'/0'/0'/0/5")

    def test_bip44_path_rejects_bad_change(self) -> None:
        self.assertEqual(bip44_path(0, 0, 1, 3), "m/44'/0'/0'/1/3")
        with self.assertRaises(DerivationError):
            bip44_path(0, 0, 2, 0)

    def test_extended_key_checksum_rejected(self) -> None:
        with self.assertRaises(KeyError):
            parse_extended_key("not-a-valid-extended-key")


if __name__ == "__main__":
    unittest.main()
