"""SecureFile Lite - command-line entry point.

Commands:
    python main.py gui                    Launch the desktop application
    python main.py encrypt <file|folder>  Encrypt a file or folder
    python main.py decrypt <file|folder>  Decrypt a .vault file or folder
    python main.py log                    Print the audit log
"""

import argparse
import getpass
import sys
from pathlib import Path

from core import audit, operations
from core.crypto import VaultError


def _ask_password(confirm: bool) -> str:
    password = getpass.getpass("Password: ")
    if not password:
        sys.exit("Error: password must not be empty.")
    if confirm and getpass.getpass("Confirm password: ") != password:
        sys.exit("Error: passwords do not match.")
    return password


def _print_progress(done: int, total: int, name: str) -> None:
    print(f"  [{done}/{total}] {name}")


def cmd_encrypt(args: argparse.Namespace) -> None:
    path = Path(args.path)
    password = _ask_password(confirm=True)
    if path.is_dir():
        created = operations.encrypt_folder(path, password, args.delete, _print_progress)
        print(f"Encrypted {len(created)} file(s) in {path}")
    else:
        out = operations.encrypt_file(path, password, args.delete)
        print(f"Encrypted -> {out}")


def cmd_decrypt(args: argparse.Namespace) -> None:
    path = Path(args.path)
    password = _ask_password(confirm=False)
    if path.is_dir():
        restored = operations.decrypt_folder(path, password, _print_progress)
        print(f"Decrypted {len(restored)} file(s) in {path}")
    else:
        out = operations.decrypt_file(path, password)
        print(f"Decrypted -> {out}")


def cmd_log(_: argparse.Namespace) -> None:
    events = audit.read_events()
    if not events:
        print("Audit log is empty.")
        return
    for event in events:
        result = "OK    " if event.get("success") else "FAILED"
        detail = f" ({event['detail']})" if event.get("detail") else ""
        print(f"{event.get('timestamp', '?'):25} {result} "
              f"{event.get('action', '?'):15} {event.get('filename', '?')}{detail}")


def cmd_gui(_: argparse.Namespace) -> None:
    from gui.app import run_gui  # imported lazily so CLI works without PyQt6
    sys.exit(run_gui())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securefile-lite",
                                     description="Encrypt and decrypt files with a password.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("gui", help="launch the desktop GUI").set_defaults(func=cmd_gui)

    enc = sub.add_parser("encrypt", help="encrypt a file or folder")
    enc.add_argument("path", help="file or folder to encrypt")
    enc.add_argument("--delete", action="store_true",
                     help="securely delete originals after encryption")
    enc.set_defaults(func=cmd_encrypt)

    dec = sub.add_parser("decrypt", help="decrypt a .vault file or folder")
    dec.add_argument("path", help=".vault file or folder to decrypt")
    dec.set_defaults(func=cmd_decrypt)

    sub.add_parser("log", help="print the audit log").set_defaults(func=cmd_log)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        args.func(args)
    except (VaultError, FileNotFoundError, PermissionError) as exc:
        sys.exit(f"Error: {exc}")
    except KeyboardInterrupt:
        sys.exit("\nCancelled.")


if __name__ == "__main__":
    main()
