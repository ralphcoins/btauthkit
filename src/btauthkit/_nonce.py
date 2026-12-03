"""Nonce/replay stores.

The default is an in-process store with O(1) amortised expiry (a set plus a
deque, the same shape as the SDK's). A multi-process server should back the
same interface with shared storage: Redis ``SET key NX EX ttl`` is exactly the
required shape, where ``key`` is a stable encoding of ``(hotkey, nonce)``.
"""

import threading
import time
from collections import deque


class NonceStore:
    """Replay store consulted only after the signature has verified."""

    def check_and_store(self, hotkey_ss58: str, nonce_ns: int) -> bool:
        """Return True and record the pair if it is new, else False."""
        raise NotImplementedError


class InMemoryNonceStore(NonceStore):
    def __init__(self, retention: float = 60.0):
        self.retention = retention
        self._seen: set[tuple[str, int]] = set()
        self._expiry: deque[tuple[float, tuple[str, int]]] = deque()
        self._lock = threading.Lock()

    def check_and_store(self, hotkey_ss58: str, nonce_ns: int) -> bool:
        key = (hotkey_ss58, nonce_ns)
        now = time.monotonic()
        with self._lock:
            while self._expiry and self._expiry[0][0] <= now:
                self._seen.discard(self._expiry.popleft()[1])
            if key in self._seen:
                return False
            self._seen.add(key)
            self._expiry.append((now + self.retention, key))
            return True
