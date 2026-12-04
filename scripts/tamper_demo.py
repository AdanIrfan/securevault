#!/usr/bin/env python
"""Integrity demonstration: flip one bit of a file's stored ciphertext.

Usage:
    python scripts/tamper_demo.py                 # list files and their ids
    python scripts/tamper_demo.py <file-public-id>  # toggle tampering on/off

The same bit is XOR-ed each time, so running the command twice restores the
original blob. After tampering, "Verify" or "Download" in the web UI fails
because the AES-GCM authentication tag no longer matches.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import File  # noqa: E402
from app.services import storage  # noqa: E402


def main() -> int:
    app = create_app()
    with app.app_context():
        if len(sys.argv) < 2:
            files = db.session.execute(db.select(File).order_by(File.created_at.desc())).scalars().all()
            if not files:
                print("No files uploaded yet.")
            for f in files:
                print(f"{f.public_id}  {f.owner.username:<12} {f.original_filename}")
            return 0
        file = db.session.execute(db.select(File).filter_by(public_id=sys.argv[1])).scalar_one_or_none()
        if file is None:
            print("Unknown file id.")
            return 1
        path = storage.path_for(file.storage_name)
        data = bytearray(path.read_bytes())
        offset = len(data) // 2
        before = data[offset]
        data[offset] ^= 0x01
        path.write_bytes(bytes(data))
        print(f"File:   {file.original_filename}")
        print(f"Blob:   {path}")
        print(f"Byte {offset}: 0x{before:02x} -> 0x{data[offset]:02x} (one bit flipped)")
        print("Now click 'Verify' in SecureVault: AES-GCM authentication will fail.")
        print("Run this command again to restore the original ciphertext.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
