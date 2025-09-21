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
