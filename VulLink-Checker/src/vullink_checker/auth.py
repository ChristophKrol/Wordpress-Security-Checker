"""Bearer tokens. The server only knows SHA-256 hashes of the tokens (CHECKER_TOKENS), never the tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Tuple

TOKEN_PREFIX = "vlc_"


def new_token() -> Tuple[str, str]:
    """(token, sha256 hex). The token is shown once; only the hash goes into the configuration."""
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_for(header: Optional[str], tokens: Dict[str, str]) -> Optional[str]:
    """Client name for an 'Authorization: Bearer <token>' header, or None."""
    if not header or not header.startswith("Bearer "):
        return None
    digest = hash_token(header[7:].strip())
    for known, name in tokens.items():          # constant-time comparison against every configured hash
        if hmac.compare_digest(known, digest):
            return name
    return None


class RateLimiter:
    """Sliding window: at most `per_minute` requests per client in any 60 seconds."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[client]
            while hits and now - hits[0] > 60:
                hits.popleft()
            if len(hits) >= self.per_minute:
                return False
            hits.append(now)
            return True
