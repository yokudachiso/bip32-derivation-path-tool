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
