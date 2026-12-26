"""Second factor: time-based one-time codes (RFC 6238) and recovery codes. Standard library only.

The secret has to be readable by the server to check a code, so it is stored as it is.
Recovery codes are random and stored only as SHA-256.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from typing import Optional
from urllib.parse import quote

ISSUER = "FirmScope"
STEP_S = 30
DRIFT = 1  # steps accepted before and after now, for clocks that are slightly off
RECOVERY_CODES = 10
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # without i, l, o, 0 and 1


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def setup_uri(secret: str, username: str) -> str:
    return f"otpauth://totp/{ISSUER}:{quote(username)}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits=6&period={STEP_S}"


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_step(secret: str, code: str, now: float) -> Optional[int]:
    """The time step a code belongs to, or None. Every candidate is compared, in constant time."""
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    current, found = int(now // STEP_S), None
    for step in range(current - DRIFT, current + DRIFT + 1):
        if hmac.compare_digest(code_at(secret, step), code):
            found = step
    return found


def new_recovery_codes() -> list[str]:
    """50 bits each: far more than the limit on wrong codes lets anyone try."""
    raw = ("".join(secrets.choice(_ALPHABET) for _ in range(10)) for _ in range(RECOVERY_CODES))
    return [f"{code[:5]}-{code[5:]}" for code in raw]


def recovery_hash(user_id: str, code: str) -> str:
    plain = re.sub(r"[\s-]", "", code).lower()
    return hashlib.sha256(f"{user_id} {plain}".encode("utf-8", "replace")).hexdigest()
