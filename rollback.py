"""
Emergency rollback authorization (ADMIN TOOL).

The administrator signs a one-time authorization with the ADMIN private key
(a different key from the update-signing key). The admin private key is
ENCRYPTED with the admin password, so it is useless without that password,
even to someone who copies the key file. The installer only VERIFIES the
authorization with the admin public key before allowing a downgrade.

Usage:  python rollback.py
        1 = create authorization, 2 = verify it, 3 = change admin password
"""
import json
from pathlib import Path

import getpass

from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


class WrongAdminPassword(Exception):
    pass

BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "keys"

STATE_FILE = BASE_DIR / "version_state.json"
ADMIN_PRIVATE_KEY = KEYS_DIR / "admin_private_key.pem"
ADMIN_PUBLIC_KEY = KEYS_DIR / "admin_public_key.pem"

AUTH_FILE = BASE_DIR / "rollback_authorization.json"
SIGNATURE_FILE = BASE_DIR / "rollback_authorization.sig"

def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

def load_version():

    if not STATE_FILE.exists():
        raise FileNotFoundError("Version state file missing.")

    with open(STATE_FILE, "r") as file:
        data = json.load(file)

    version = data.get("highest_accepted_version")

    if type(version) is not int or version < 0:
        raise ValueError("Invalid version state.")

    return version

def load_admin_private_key(password):

    if not isinstance(password, str) or not password:
        raise WrongAdminPassword("Admin password is required.")

    try:
        with open(ADMIN_PRIVATE_KEY, "rb") as file:
            return serialization.load_pem_private_key(
                file.read(),
                password=password.encode("utf-8")
            )
    except (ValueError, TypeError):
        raise WrongAdminPassword("Wrong admin password.")


def change_admin_password(old_password, new_password):

    if not isinstance(new_password, str) or len(new_password) < 6:
        raise ValueError("New password must be at least 6 characters.")

    private_key = load_admin_private_key(old_password)

    encrypted = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            new_password.encode("utf-8")
        )
    )

    temp_file = ADMIN_PRIVATE_KEY.with_suffix(".tmp")
    temp_file.write_bytes(encrypted)
    temp_file.replace(ADMIN_PRIVATE_KEY)

def load_admin_public_key():

    with open(ADMIN_PUBLIC_KEY, "rb") as file:
        return serialization.load_pem_public_key(file.read())

def create_rollback_authorization(target_version, reason, password):

    highest = load_version()

    if type(target_version) is not int or target_version < 1:
        raise ValueError("Invalid rollback version.")

    if target_version >= highest:
        raise ValueError("Rollback target must be older than current version.")

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Rollback reason is required.")

    # Create authorization data
    authorization = {
        "target_version": target_version,
        "highest_version": highest,
        "reason": reason.strip()
    }

    # Admin unlocks the private key with the admin password and signs
    private_key = load_admin_private_key(password)

    signature = private_key.sign(canonical_json(authorization))

    # Save authorization
    AUTH_FILE.write_bytes(canonical_json(authorization))
    SIGNATURE_FILE.write_bytes(signature)

    print("\nRollback authorization created successfully!")
    print("Target version:", target_version)
    print("Previous highest version:", highest)

def verify_rollback_authorization():

    try:
        if not AUTH_FILE.is_file() or not SIGNATURE_FILE.is_file():
            return False, "Rollback authorization files missing."

        authorization = json.loads(AUTH_FILE.read_bytes())

        if not isinstance(authorization, dict):
            return False, "Invalid authorization format."

        if set(authorization) != {
            "target_version", "highest_version", "reason"
        }:
            return False, "Invalid authorization fields."

        target = authorization["target_version"]
        authorized_highest = authorization["highest_version"]
        reason = authorization["reason"]

        if type(target) is not int or target < 1:
            return False, "Invalid target version."

        if type(authorized_highest) is not int or authorized_highest < 1:
            return False, "Invalid authorized version."

        if not isinstance(reason, str) or not reason.strip():
            return False, "Invalid rollback reason."

        current_highest = load_version()

        if authorized_highest != current_highest:
            return False, "Authorization does not match current version state."

        if target >= current_highest:
            return False, "Target is not an older version."

        # Verify separate admin signature
        public_key = load_admin_public_key()

        public_key.verify(
            SIGNATURE_FILE.read_bytes(),
            canonical_json(authorization)
        )

        return True, (
            f"Admin authorization verified. "
            f"Rollback to version {target} is permitted."
        )

    except InvalidSignature:
        return False, "Invalid admin signature."

    except Exception as error:
        return False, f"Authorization failed: {error}"

if __name__ == "__main__":

    print("\n===== EMERGENCY ROLLBACK =====")

    print("Current highest version:", load_version())

    print("\n1. Create admin authorization")
    print("2. Verify admin authorization")
    print("3. Change admin password")

    choice = input("\nEnter choice: ").strip()

    if choice == "1":

        try:
            target = int(input("Enter rollback target version: "))
            reason = input("Enter emergency reason: ")
            password = getpass.getpass("Enter admin password: ")

            create_rollback_authorization(target, reason, password)

        except Exception as error:
            print("Error:", error)

    elif choice == "2":

        success, message = verify_rollback_authorization()

        print("\n", message)

        if success:
            print("RESULT: ROLLBACK AUTHORIZED")
        else:
            print("RESULT: ROLLBACK REJECTED")

    elif choice == "3":

        try:
            old_password = getpass.getpass("Current admin password: ")
            new_password = getpass.getpass("New admin password: ")
            confirm = getpass.getpass("Confirm new password: ")

            if new_password != confirm:
                print("Error: passwords do not match.")
            else:
                change_admin_password(old_password, new_password)
                print("Admin password changed successfully!")

        except Exception as error:
            print("Error:", error)

    else:
        print("Invalid choice.")