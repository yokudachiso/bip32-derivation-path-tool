#!/usr/bin/env python3
"""Command line inspector for BIP32 extended keys and BIP44 paths."""

from __future__ import annotations

import argparse
import sys
from typing import List

from bip32derivation.engine import (
