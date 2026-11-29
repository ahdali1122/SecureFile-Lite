# SecureFile Lite

SecureFile Lite is a small desktop application that encrypts and decrypts
files with a password. It was built as a university Computer Science
**Mini Project** to demonstrate practical cryptography, file handling, a
PyQt6 GUI, audit logging and automated testing.

> **Disclaimer:** this is an educational project. It has not been
> independently audited and should not be treated as production security
> software.

## Features

- Password-based encryption of any file type using **AES-256-GCM**
- Key derivation with **PBKDF2-HMAC-SHA256** (310,000 iterations, random salt)
- Automatic detection of a wrong password and of modified/corrupted data
  (GCM authentication)
- Folder encryption/decryption that preserves the directory structure
- PyQt6 GUI with an *Encrypt / Decrypt* tab and an *Audit Log* tab
- JSON-lines audit log (timestamp, action, filename, result)
- Optional educational secure-delete of originals after encryption
- Small CLI for scripted use
- Pytest test suite

## Project structure

```
securefile_lite/
├── main.py                 # CLI entry point
├── requirements.txt
├── README.md
├── core/
│   ├── crypto.py           # AES-GCM + PBKDF2, vault file format
│   ├── operations.py       # file/folder operations, secure delete
│   └── audit.py            # JSON-lines audit log
├── gui/
│   └── app.py              # PyQt6 application
└── tests/
    └── test_securefile.py
```

## Installation

Requires Python 3.10+.

```
pip install -r requirements.txt
```

## Usage

Launch the GUI:

```
python main.py gui
```

Command line:

```
python main.py encrypt secret.pdf           # creates secret.pdf.vault
python main.py encrypt secret.pdf --delete  # also shreds the original
python main.py encrypt my_folder            # encrypts every file inside
python main.py decrypt secret.pdf.vault     # restores secret.pdf
python main.py decrypt my_folder            # decrypts all .vault files inside
python main.py log                          # prints the audit log
```

The password is requested interactively and never appears in the command
line, the log, or the encrypted file.

## Cryptographic design

1. A 256-bit AES key is derived from the password with
   PBKDF2-HMAC-SHA256, using a fresh random 16-byte salt and 310,000
   iterations.
2. The file content is encrypted with AES-256-GCM using a fresh random
   12-byte nonce. Because the salt (and therefore the key) and the nonce
   are random per operation, a nonce is never reused with the same key,
   and encrypting the same file twice produces different ciphertext.
3. GCM is *authenticated* encryption: decryption verifies an integrity
   tag, so a wrong password and any modification of the encrypted file
   are both detected and reported instead of producing garbage output.

## Encrypted file format (`.vault`)

| Field      | Size     | Description                          |
|------------|----------|--------------------------------------|
| Magic      | 4 bytes  | `SFLT`                               |
| Version    | 1 byte   | Format version (currently 1)         |
| Salt       | 16 bytes | Random PBKDF2 salt                   |
| Nonce      | 12 bytes | Random AES-GCM nonce                 |
| Ciphertext | rest     | AES-256-GCM output incl. 16-byte tag |

The magic bytes and version are authenticated as GCM associated data, so
tampering with the header is also detected. Everything needed for
decryption is stored in the file — except the password.

## Security limitations

- **Secure delete is best-effort only.** Overwriting a file before
  deletion does **not** guarantee unrecoverable erasure on SSDs and flash
  storage (wear levelling), journaling filesystems, filesystems with
  snapshots, or cloud-synced folders. Treat it as an educational feature.
- Security depends entirely on password strength; a weak password can be
  brute-forced offline.
- Files are processed in memory, so extremely large files are limited by
  available RAM.
- Plaintext may remain in OS caches, swap, or temporary copies made by
  other programs.
- The audit log is a plain local file and is not tamper-proof.

## Running the tests

```
pytest
```

The suite (14 tests) covers encrypt/decrypt round trips, wrong passwords,
tampered ciphertext, empty and binary files, ciphertext randomness,
checksums, nested folder encryption/decryption, audit logging and secure
deletion.
