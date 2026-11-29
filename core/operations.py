"""High-level file and folder operations, with audit logging.

Progress callbacks receive (files_done, files_total, current_name) and are
used by the GUI to drive the progress bar; the CLI simply passes None.
"""

import os
from pathlib import Path
from typing import Callable, Optional

from . import audit, crypto
from .crypto import VAULT_SUFFIX, VaultError

ProgressCallback = Optional[Callable[[int, int, str], None]]


def encrypt_file(path: str | Path, password: str, delete_original: bool = False) -> Path:
    """Encrypt one file to '<name>.vault' next to it. Returns the vault path."""
    src = Path(path)
    dst = src.with_name(src.name + VAULT_SUFFIX)
    try:
        if not src.is_file():
            raise VaultError(f"Not a file: {src}")
        if src.suffix == VAULT_SUFFIX:
            raise VaultError(f"Already encrypted: {src.name}")
        if dst.exists():
            raise VaultError(f"Output already exists: {dst.name}")
        size = src.stat().st_size
        crypto.encrypt_file(str(src), str(dst), password)
        if delete_original:
            secure_delete(src)
        audit.log_event("encrypt", src.name, True, f"{size} bytes")
        return dst
    except Exception as exc:
        audit.log_event("encrypt", src.name, False, str(exc))
        raise


def decrypt_file(path: str | Path, password: str) -> Path:
    """Decrypt one '.vault' file back to its original name. Returns that path."""
    src = Path(path)
    try:
        if not src.is_file():
            raise VaultError(f"Not a file: {src}")
        if src.suffix != VAULT_SUFFIX:
            raise VaultError(f"Not a {VAULT_SUFFIX} file: {src.name}")
        dst = src.with_name(src.stem)
        if dst.exists():
            raise VaultError(f"Output already exists: {dst.name}")
        crypto.decrypt_file(str(src), str(dst), password)
        audit.log_event("decrypt", src.name, True)
        return dst
    except Exception as exc:
        audit.log_event("decrypt", src.name, False, str(exc))
        raise


def _walk_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file())


def encrypt_folder(folder: str | Path, password: str, delete_original: bool = False,
                   progress: ProgressCallback = None) -> list[Path]:
    """Encrypt every file inside a folder tree, keeping the structure.

    Each file becomes '<name>.vault' in the same location. Files that are
    already vaults are skipped. Returns the list of created vault files.
    """
    root = Path(folder)
    if not root.is_dir():
        raise VaultError(f"Not a folder: {root}")
    targets = [p for p in _walk_files(root) if p.suffix != VAULT_SUFFIX]
    created = []
    for i, path in enumerate(targets, start=1):
        created.append(encrypt_file(path, password, delete_original))
        if progress:
            progress(i, len(targets), path.name)
    audit.log_event("encrypt_folder", root.name, True, f"{len(created)} files")
    return created


def decrypt_folder(folder: str | Path, password: str,
                   progress: ProgressCallback = None) -> list[Path]:
    """Decrypt every '.vault' file inside a folder tree. Returns output paths."""
    root = Path(folder)
    if not root.is_dir():
        raise VaultError(f"Not a folder: {root}")
    targets = [p for p in _walk_files(root) if p.suffix == VAULT_SUFFIX]
    restored = []
    for i, path in enumerate(targets, start=1):
        restored.append(decrypt_file(path, password))
        if progress:
            progress(i, len(targets), path.name)
    audit.log_event("decrypt_folder", root.name, True, f"{len(restored)} files")
    return restored


def secure_delete(path: str | Path, passes: int = 2) -> None:
    """Overwrite a file's contents before deleting it (educational only).

    Pass 1..n-1 write random bytes, the final pass writes zeros. This does
    NOT guarantee unrecoverable deletion on SSDs, flash media, journaling
    filesystems, snapshots, or cloud-synced folders (see README).
    """
    target = Path(path)
    size = target.stat().st_size
    try:
        with open(target, "r+b") as f:
            for p in range(passes):
                f.seek(0)
                remaining = size
                pattern_random = p < passes - 1
                while remaining > 0:
                    chunk = min(remaining, 65536)
                    f.write(os.urandom(chunk) if pattern_random else b"\x00" * chunk)
                    remaining -= chunk
                f.flush()
                os.fsync(f.fileno())
        target.unlink()
        audit.log_event("secure_delete", target.name, True, f"{passes} passes")
    except Exception as exc:
        audit.log_event("secure_delete", target.name, False, str(exc))
        raise
