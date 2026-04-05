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
    for position, index in enumerate(indexes):
        base = base.child(index)
        lines.append(f"{format_path(indexes[: position + 1])} -> {base.serialize()}")
    if count > 0:
        parent_indexes = indexes[:-1]
        parent = key.derive_path(format_path(parent_indexes))
        last = indexes[-1] if indexes else 0
        for offset in range(count):
            child_index = last + offset
            child = parent.child(child_index)
            lines.append(f"{format_path(parent_indexes + [child_index])} -> {child.serialize()}")
    return lines


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        key = parse_extended_key(args.key)
        lines = walk(key, args.path, args.list)
    except Bip32Error as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(f"network: {key.network}")
    print(f"root: {key.serialize()}")
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
