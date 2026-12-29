"""Lecture limitée d'une clé binaire depuis un descripteur déjà ouvert."""
from __future__ import annotations

import os


def read_encryption_key(fd: int) -> bytes:
    """Lit 32 octets sans utiliser argv, les variables d'environnement ou stdin."""
    if fd < 3:
        raise ValueError("Le descripteur de clé doit être au moins 3.")
    parts = bytearray()
    try:
        while len(parts) < 32:
            data = os.read(fd, 32 - len(parts))
            if not data:
                raise ValueError("La clé de chiffrement doit contenir 32 octets.")
            parts.extend(data)
    except OSError as exc:
        raise ValueError("Impossible de lire le descripteur de clé.") from exc
    return bytes(parts)
