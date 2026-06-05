"""BIP32 extended key parsing, child derivation and BIP44 path helpers.

Curve arithmetic for secp256k1 is implemented with the Python standard
library only, using decimal constants instead of long hex literals.
"""

from __future__ import annotations

