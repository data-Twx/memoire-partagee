"""Journal local minimal : aucune donnée fournie par le client n'est enregistrée."""
from __future__ import annotations

import fcntl
import json
import os
import stat
from datetime import datetime, timezone


class AuditError(RuntimeError):
    """Le journal n'est pas disponible ou n'est pas sûr."""


class AuditLog:
    def __init__(self, path: str | os.PathLike):
        self.path = os.fspath(path)
        fd = self._open()
        os.close(fd)

    def _open(self) -> int:
        fd = None
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                         os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise AuditError("Journal d'audit non sûr ou indisponible.")
            return fd
        except Exception as exc:
            if fd is not None:
                os.close(fd)
            raise AuditError("Journal d'audit non sûr ou indisponible.") from exc

    def write(self, operation: str, phase: str, request_id: str | None = None) -> None:
        # operation et phase proviennent exclusivement de listes fermées côté serveur.
        event = {"timestamp": datetime.now(timezone.utc).isoformat(),
                  "operation": operation, "phase": phase}
        if request_id is not None:
            event["request_id"] = request_id
        data = (json.dumps(event, separators=(",", ":")) + "\n").encode()
        fd = self._open()
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("écriture incomplète")
                view = view[written:]
            os.fsync(fd)
        except Exception as exc:
            raise AuditError("Journal d'audit non sûr ou indisponible.") from exc
        finally:
            os.close(fd)
