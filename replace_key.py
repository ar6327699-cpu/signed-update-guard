"""
Trusted signing key replacement (key rotation) tool.

Usage:
    python replace_key.py new      -> switch to the NEW signing key (keys/replacement/)
    python replace_key.py old      -> switch back to the OLD signing key (backups)
    python replace_key.py status   -> show which key is currently trusted

Switching replaces both the installer's trusted public key (keys/public_key.pem)
and the developer's signing key (keys/private_key.pem), so after switching:
  * updates signed with the other key are rejected by verifier.py
  * signer.py signs new updates with the active key
The old key pair is backed up before the first switch so it can be restored.
"""

import shutil
import sys
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization

BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "keys"
LOG_FILE = BASE_DIR / "logs" / "security.log"

ACTIVE_PUBLIC = KEYS_DIR / "public_key.pem"
ACTIVE_PRIVATE = KEYS_DIR / "private_key.pem"

OLD_PUBLIC = KEYS_DIR / "old_public_key_backup.pem"
OLD_PRIVATE = KEYS_DIR / "old_private_key_backup.pem"

NEW_PUBLIC = KEYS_DIR / "replacement" / "new_public_key.pem"
NEW_PRIVATE = KEYS_DIR / "replacement" / "new_private_key.pem"


def raw_public(path):
    key = serialization.load_pem_public_key(path.read_bytes())
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_public_of_private(path):
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def check_pair(private_path, public_path):
    if raw_public_of_private(private_path) != raw_public(public_path):
        raise ValueError(f"{private_path.name} does not match {public_path.name}.")


def current_key():
    active = raw_public(ACTIVE_PUBLIC)
    if NEW_PUBLIC.is_file() and active == raw_public(NEW_PUBLIC):
        return "new"
    if OLD_PUBLIC.is_file() and active == raw_public(OLD_PUBLIC):
        return "old"
    return "unknown"


def write_log(message):
    LOG_FILE.parent.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(f"[{timestamp}] {message}\n")


def backup_old_keys():
    """Save the currently active (old) key pair before the first switch."""

    if current_key() == "new":
        return

    if not OLD_PUBLIC.exists():
        shutil.copy2(ACTIVE_PUBLIC, OLD_PUBLIC)

    if raw_public(OLD_PUBLIC) != raw_public(ACTIVE_PUBLIC):
        raise ValueError(
            "Active public key is neither the old backup nor the new key. "
            "Refusing to overwrite it."
        )

    if not OLD_PRIVATE.exists():
        check_pair(ACTIVE_PRIVATE, ACTIVE_PUBLIC)
        shutil.copy2(ACTIVE_PRIVATE, OLD_PRIVATE)


def activate(private_src, public_src, label):
    check_pair(private_src, public_src)
    shutil.copy2(public_src, ACTIVE_PUBLIC)
    shutil.copy2(private_src, ACTIVE_PRIVATE)
    check_pair(ACTIVE_PRIVATE, ACTIVE_PUBLIC)
    write_log(f"KEY REPLACEMENT: trusted signing key switched to {label} key.")
    print(f"Trusted signing key is now the {label.upper()} key.")


def switch_to_new():
    if not NEW_PUBLIC.is_file() or not NEW_PRIVATE.is_file():
        raise FileNotFoundError("New key pair missing in keys/replacement/.")

    if current_key() == "new":
        print("Already using the NEW key.")
        return

    backup_old_keys()
    activate(NEW_PRIVATE, NEW_PUBLIC, "new")
    print("Updates signed with the old key will now be REJECTED.")


def switch_to_old():
    if not OLD_PUBLIC.is_file() or not OLD_PRIVATE.is_file():
        raise FileNotFoundError(
            "Old key backup missing. Run 'python replace_key.py new' first."
        )

    if current_key() == "old":
        print("Already using the OLD key.")
        return

    activate(OLD_PRIVATE, OLD_PUBLIC, "old")
    print("Updates signed with the new key will now be REJECTED.")


if __name__ == "__main__":

    command = sys.argv[1].lower() if len(sys.argv) > 1 else "status"

    try:
        if command == "new":
            switch_to_new()
        elif command == "old":
            switch_to_old()
        elif command == "status":
            print(f"Currently trusted signing key: {current_key().upper()}")
        else:
            print("Usage: python replace_key.py [new | old | status]")
    except Exception as error:
        print("Key replacement failed:", error)
