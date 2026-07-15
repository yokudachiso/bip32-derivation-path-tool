#!/usr/bin/env python3
"""Command line inspector for BIP32 extended keys and BIP44 paths."""

from __future__ import annotations

import argparse
import sys
from typing import List

from bip32derivation.engine import (
    Bip32Error,
    ExtendedKey,
    bip44_path,
    format_path,
    parse_extended_key,
    parse_path,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bip32-derivation-path")
    parser.add_argument("key", help="xprv or xpub extended key")
    parser.add_argument("path", help="derivation path such as m/44'/0'/0'/0/0")
    parser.add_argument("--list", type=int, default=0, metavar="N", help="list N addresses along the final chain")
    return parser


def walk(key: ExtendedKey, path: str, count: int) -> List[str]:
    indexes = parse_path(path)
    base = key
    lines: List[str] = []
