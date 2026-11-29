"""Cryptographic primitives for SecureFile Lite.

Encrypted file layout (.vault):

    | MAGIC (4) | VERSION (1) | SALT (16) | NONCE (12) | CIPHERTEXT + GCM TAG |

The magic bytes and version are also authenticated as associated data,
so tampering with the header is detected during decryption.
"""

import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SFLT"
VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256-bit AES key
PBKDF2_ITERATIONS = 310_000
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + NONCE_SIZE
VAULT_SUFFIX = ".vault"


class VaultError(Exception):
    """Base error for all vault operations."""


class InvalidVaultError(VaultError):
    """The file is not a valid SecureFile Lite vault."""


class DecryptionError(VaultError):
    """Authentication failed: wrong password or corrupted/tampered data."""


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    """Encrypt raw bytes and return a complete vault blob (header + ciphertext)."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + bytes([VERSION]) + salt + nonce
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, MAGIC + bytes([VERSION]))
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    """Decrypt a vault blob produced by encrypt_bytes and return the plaintext."""
    if len(blob) < HEADER_SIZE or not blob.startswith(MAGIC):
        raise InvalidVaultError("Not a valid SecureFile Lite vault")
    version = blob[len(MAGIC)]
    if version != VERSION:
        raise InvalidVaultError(f"Unsupported vault version: {version}")
    offset = len(MAGIC) + 1
    salt = blob[offset:offset + SALT_SIZE]
    nonce = blob[offset + SALT_SIZE:HEADER_SIZE]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, blob[HEADER_SIZE:], MAGIC + bytes([version]))
    except InvalidTag:
        raise DecryptionError("Wrong password, or the file was modified/corrupted") from None


def encrypt_file(src: str, dst: str, password: str) -> None:
    """Encrypt the file at src and write the vault to dst."""
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(encrypt_bytes(data, password))


def decrypt_file(src: str, dst: str, password: str) -> None:
    """Decrypt the vault at src and write the plaintext to dst.

    On failure nothing is written, so a bad password never leaves
    a partial or empty output file behind.
    """
    with open(src, "rb") as f:
        blob = f.read()
    plaintext = decrypt_bytes(blob, password)
    with open(dst, "wb") as f:
        f.write(plaintext)


def file_sha256(path: str) -> str:
    """Return the SHA-256 hex digest of a file (streamed in chunks)."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
