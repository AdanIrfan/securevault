"""In-memory vault for private keys of logged-in sessions.

After login the user's decrypted private keys must be available to decrypt and
sign files without asking for the password on every action. Storing them in
the (client-readable) cookie or the database would be unsafe, so we split the
secret:

* the server keeps the PKCS#8 keys *encrypted* with a random per-session
  wrap key, indexed by a random token;
* the wrap key and token live only in the user's signed session cookie.

Neither the server memory nor the cookie alone yields the keys. Entries expire
with the session and are erased on logout. Memory is per-process, so after a
restart users simply re-enter their password on the "unlock" page.
"""
import os
import secrets
import threading
import time
from dataclasses import dataclass

from . import crypto_aes


@dataclass
class _Entry:
    user_public_id: str
    sealed: dict[str, bytes]
    expires_at: float


class KeyVault:
    def __init__(self):
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def put(self, user_public_id: str, keys_der: dict[str, bytes], ttl_seconds: int) -> tuple[str, bytes]:
        token = secrets.token_urlsafe(32)
        wrap_key = os.urandom(32)
        sealed = {name: crypto_aes.seal(wrap_key, der, f"{token}:{name}".encode()) for name, der in keys_der.items()}
        with self._lock:
            self._purge()
            self._entries[token] = _Entry(user_public_id, sealed, time.monotonic() + ttl_seconds)
        return token, wrap_key

    def get(self, token: str, wrap_key: bytes, user_public_id: str, ttl_seconds: int) -> dict[str, bytes] | None:
        with self._lock:
            entry = self._entries.get(token)
            if not entry or entry.expires_at < time.monotonic() or entry.user_public_id != user_public_id:
                return None
            entry.expires_at = time.monotonic() + ttl_seconds  # sliding expiry, like the session
        try:
            return {name: crypto_aes.open_sealed(wrap_key, blob, f"{token}:{name}".encode())
                    for name, blob in entry.sealed.items()}
        except crypto_aes.DecryptionError:
            return None

    def drop(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._entries.pop(token, None)

    def drop_user(self, user_public_id: str) -> None:
        """Invalidate every session of a user (e.g. after deactivation)."""
        with self._lock:
            for token in [t for t, e in self._entries.items() if e.user_public_id == user_public_id]:
                del self._entries[token]

    def _purge(self) -> None:
        now = time.monotonic()
        for token in [t for t, e in self._entries.items() if e.expires_at < now]:
            del self._entries[token]

    def __len__(self) -> int:
        return len(self._entries)


vault = KeyVault()
