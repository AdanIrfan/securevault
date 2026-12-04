"""Encrypted blob storage on the local filesystem (outside the web root)."""
import os
from pathlib import Path

from flask import current_app

from ..security.validators import safe_storage_path


def _dir() -> Path:
    return Path(current_app.config["STORAGE_DIR"])


def path_for(storage_name: str) -> Path:
    return safe_storage_path(_dir(), storage_name)


def write_blob(storage_name: str, data: bytes) -> None:
    path = path_for(storage_name)
    tmp = path.with_suffix(".tmp")
    # Owner-only permissions; atomic rename so a crash never leaves a half-written blob.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def read_blob(storage_name: str) -> bytes:
    return path_for(storage_name).read_bytes()


def delete_blob(storage_name: str) -> None:
    try:
        path_for(storage_name).unlink()
    except FileNotFoundError:
        pass


def exists(storage_name: str) -> bool:
    return path_for(storage_name).exists()
