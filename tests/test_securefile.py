"""Tests for SecureFile Lite (run with: pytest)."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import audit, crypto, operations
from core.crypto import DecryptionError, InvalidVaultError, VaultError

PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def isolated_log(tmp_path, monkeypatch):
    """Point the audit log at a temporary file for every test."""
    monkeypatch.setenv("SECUREFILE_LITE_LOG", str(tmp_path / "audit.jsonl"))


def make_file(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_encrypt_decrypt_round_trip(tmp_path):
    src = make_file(tmp_path / "notes.txt", b"top secret notes\n" * 50)
    original = src.read_bytes()
    vault = operations.encrypt_file(src, PASSWORD)
    assert vault.name == "notes.txt.vault"
    assert vault.read_bytes() != original  # actually encrypted
    src.unlink()
    restored = operations.decrypt_file(vault, PASSWORD)
    assert restored.read_bytes() == original


def test_wrong_password_rejected(tmp_path):
    src = make_file(tmp_path / "a.txt", b"hello")
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    with pytest.raises(DecryptionError):
        operations.decrypt_file(vault, "wrong-password")
    assert not (tmp_path / "a.txt").exists()  # no partial output written


def test_tampered_ciphertext_rejected(tmp_path):
    src = make_file(tmp_path / "b.txt", b"integrity matters")
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    blob = bytearray(vault.read_bytes())
    blob[-1] ^= 0xFF  # flip one bit in the ciphertext/tag
    vault.write_bytes(bytes(blob))
    with pytest.raises(DecryptionError):
        operations.decrypt_file(vault, PASSWORD)


def test_invalid_vault_rejected(tmp_path):
    fake = make_file(tmp_path / "fake.vault", b"this is not a vault at all")
    with pytest.raises(InvalidVaultError):
        operations.decrypt_file(fake, PASSWORD)


def test_empty_file_round_trip(tmp_path):
    src = make_file(tmp_path / "empty.dat", b"")
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    restored = operations.decrypt_file(vault, PASSWORD)
    assert restored.read_bytes() == b""


def test_binary_file_round_trip(tmp_path):
    data = os.urandom(100_000)
    src = make_file(tmp_path / "image.bin", data)
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    restored = operations.decrypt_file(vault, PASSWORD)
    assert restored.read_bytes() == data


def test_same_file_encrypts_differently():
    data = b"identical plaintext"
    blob1 = crypto.encrypt_bytes(data, PASSWORD)
    blob2 = crypto.encrypt_bytes(data, PASSWORD)
    assert blob1 != blob2  # fresh random salt and nonce every time
    assert crypto.decrypt_bytes(blob1, PASSWORD) == data
    assert crypto.decrypt_bytes(blob2, PASSWORD) == data


def test_file_checksum_preserved(tmp_path):
    src = make_file(tmp_path / "doc.pdf", os.urandom(4096))
    checksum_before = crypto.file_sha256(str(src))
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    restored = operations.decrypt_file(vault, PASSWORD)
    assert crypto.file_sha256(str(restored)) == checksum_before


def test_folder_encrypt_and_decrypt(tmp_path):
    folder = tmp_path / "project"
    (folder / "sub" / "deep").mkdir(parents=True)
    files = {
        folder / "readme.txt": b"hello",
        folder / "sub" / "data.bin": os.urandom(2048),
        folder / "sub" / "deep" / "nested.txt": b"nested content",
    }
    for path, data in files.items():
        make_file(path, data)

    created = operations.encrypt_folder(folder, PASSWORD, delete_original=True)
    assert len(created) == 3
    assert all(p.suffix == ".vault" for p in created)
    assert not any(p.exists() for p in files)  # originals securely deleted
    assert (folder / "sub" / "deep" / "nested.txt.vault").exists()  # structure kept

    restored = operations.decrypt_folder(folder, PASSWORD)
    assert len(restored) == 3
    for path, data in files.items():
        assert path.read_bytes() == data


def test_folder_encrypt_skips_existing_vaults(tmp_path):
    folder = tmp_path / "mixed"
    folder.mkdir()
    make_file(folder / "plain.txt", b"plain")
    operations.encrypt_folder(folder, PASSWORD, delete_original=True)
    # Second run finds only the .vault file and must not double-encrypt it.
    created = operations.encrypt_folder(folder, PASSWORD)
    assert created == []


def test_audit_log_records_events(tmp_path):
    src = make_file(tmp_path / "logged.txt", b"data")
    vault = operations.encrypt_file(src, PASSWORD)
    src.unlink()
    with pytest.raises(DecryptionError):
        operations.decrypt_file(vault, "bad password")
    events = audit.read_events()
    actions = [(e["action"], e["success"]) for e in events]
    assert ("encrypt", True) in actions
    assert ("decrypt", False) in actions
    assert not any(PASSWORD in str(e) for e in events)  # secrets never logged


def test_audit_log_clear(tmp_path):
    audit.log_event("encrypt", "x.txt", True)
    assert audit.read_events()
    audit.clear_log()
    assert audit.read_events() == []


def test_secure_delete_removes_file(tmp_path):
    src = make_file(tmp_path / "shredme.txt", b"sensitive" * 100)
    operations.secure_delete(src)
    assert not src.exists()


def test_encrypt_refuses_double_encryption(tmp_path):
    src = make_file(tmp_path / "c.txt", b"data")
    vault = operations.encrypt_file(src, PASSWORD)
    with pytest.raises(VaultError):
        operations.encrypt_file(vault, PASSWORD)  # already a .vault file
