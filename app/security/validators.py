"""Upload validation: allowlisted types, size limits, content sniffing, safe names."""
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

MIME_TYPES = {
    "txt": "text/plain", "md": "text/markdown", "csv": "text/csv", "json": "application/json",
    "log": "text/plain", "pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg",
    "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "odt": "application/vnd.oasis.opendocument.text", "zip": "application/zip",
}
TEXT_TYPES = {"txt", "md", "csv", "json", "log"}
ZIP_TYPES = {"docx", "xlsx", "pptx", "odt", "zip"}
# Types that are safe to render inline in a sandboxed response
PREVIEWABLE = {"png", "jpg", "jpeg", "gif", "webp", "pdf", "txt", "md", "csv", "json", "log"}


class UploadRejected(ValueError):
    pass


@dataclass
class ValidatedUpload:
    filename: str
    extension: str
    mime_type: str
    data: bytes


def _magic_ok(ext: str, data: bytes) -> bool:
    """Check that the content matches the claimed extension (defeats simple renaming)."""
    if ext == "pdf":
        return data.startswith(b"%PDF-")
    if ext == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in ("jpg", "jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == "gif":
        return data[:6] in (b"GIF87a", b"GIF89a")
    if ext == "webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext in ZIP_TYPES:
        return data.startswith(b"PK\x03\x04")
    if ext in TEXT_TYPES:
        # Text may be UTF-8 or a legacy 8-bit encoding (e.g. Excel's Windows-1252 CSV
        # exports), so we only reject content that is clearly binary.
        head = data[:8192]
        if b"\x00" in head:
            return False
        control = sum(1 for b in head if b < 32 and b not in (9, 10, 12, 13, 27))
        return control <= len(head) * 0.01
    return False


_UNSAFE_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


def safe_display_name(name: str) -> str:
    """Sanitise a filename for display and download.

    Unicode letters are kept (so Urdu/Arabic/accented names survive), but any path
    component, control character and characters reserved on common filesystems are
    removed. The name is only ever metadata: blobs are stored under random UUIDs.
    """
    name = unicodedata.normalize("NFC", name or "")
    name = re.split(r"[/\\]", name)[-1]          # drop any directory part (both separators)
    name = _UNSAFE_CHARS.sub("", name)
    # Remove invisible format characters such as U+202E RIGHT-TO-LEFT OVERRIDE, which
    # can make "evil\u202etxt.exe" display as "evilexe.txt".
    name = "".join(ch for ch in name if unicodedata.category(ch) != "Cf")
    name = re.sub(r"\s+", " ", name).strip(" .")   # no leading dots (hidden files, '..')
    if "." in name:
        stem, ext = name.rsplit(".", 1)
        stem = stem.strip(" .") or "file"
        name = f"{stem[:190]}.{ext[:10]}"
    return name[:200]


def validate_upload(file_storage, allowed: set[str], max_bytes: int) -> ValidatedUpload:
    if file_storage is None or not file_storage.filename:
        raise UploadRejected("No file was selected.")
    filename = safe_display_name(file_storage.filename)
    if not filename or "." not in filename:
        raise UploadRejected("The file needs a name with an extension.")
    ext = filename.rsplit(".", 1)[1].lower()
    if ext not in allowed or ext not in MIME_TYPES:
        raise UploadRejected(f"File type '.{ext}' is not allowed.")
    data = file_storage.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UploadRejected(f"File exceeds the {max_bytes // (1024 * 1024)} MB limit.")
    if not data:
        raise UploadRejected("The file is empty.")
    if not _magic_ok(ext, data):
        raise UploadRejected(f"File content does not match the '.{ext}' type.")
    return ValidatedUpload(filename, ext, MIME_TYPES[ext], data)


STORAGE_NAME_RE = re.compile(r"^[0-9a-f]{32}\.enc$")


def safe_storage_path(storage_dir: Path, storage_name: str) -> Path:
    """Resolve a blob path and guarantee it stays inside STORAGE_DIR (path traversal guard)."""
    if not STORAGE_NAME_RE.fullmatch(storage_name or ""):
        raise ValueError("invalid storage name")
    base = Path(storage_dir).resolve()
    path = (base / storage_name).resolve()
    if path.parent != base:
        raise ValueError("path escapes storage directory")
    return path


def escape_like(value: str) -> str:
    """Escape SQL LIKE wildcards so user input is matched literally (use with escape='\\')."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
