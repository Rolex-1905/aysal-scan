"""Facts that can be read straight out of a credential, with no network call."""
from __future__ import annotations

import base64
import binascii
from typing import Optional


def aws_account_id(key_id: str) -> Optional[str]:
    """The 12-digit AWS account number encoded inside an access key id (``AKIA...`` / ``ASIA...``).

    After the 4-letter prefix, the id is base32 text whose first 6 bytes hold the account number
    shifted left by 7 bits. This is an offline decode (no AWS call, nothing is verified): it tells
    the owner WHICH account to rotate the key in, even for keys that can no longer be checked.
    Returns None when the text is not valid base32 (so it is not a real key id).
    """
    if len(key_id) != 20 or key_id[:4] not in ("AKIA", "ASIA"):
        return None
    try:
        raw = base64.b32decode(key_id[4:])
    except (binascii.Error, ValueError):
        return None
    account = (int.from_bytes(raw[:6], "big") & 0x7FFFFFFFFF80) >> 7
    return f"{account:012d}"
