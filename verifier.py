
import json
import hashlib

from pathlib import Path
from cryptography.exceptions import InvalidSignature
from key_manager import load_public_key


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def verify_update(update_folder):

    folder = Path(update_folder).resolve()

    manifest_path = folder / "manifest.json"
    signature_path = folder / "manifest.sig"

    if not folder.is_dir():
        return False, "Update folder does not exist."

    if not manifest_path.is_file() or not signature_path.is_file():
        return False, "Manifest or signature missing."

    try:
        # Read manifest and signature
        manifest_bytes = manifest_path.read_bytes()
        signature = signature_path.read_bytes()

        # Load trusted public key
        public_key = load_public_key()

        # Verify digital signature
        public_key.verify(signature, manifest_bytes)

        # Read manifest
        manifest = json.loads(manifest_bytes)

        if manifest.get("algorithm") != "SHA-256":
            return False, "Unsupported hashing algorithm."

        if type(manifest.get("version")) is not int or manifest["version"] < 1:
            return False, "Invalid update version."

        files = manifest.get("files")

        if not isinstance(files, list) or not files:
            return False, "Invalid file manifest."

        checked_files = set()

        # Verify every application file
        for item in files:

            if not isinstance(item, dict):
                return False, "Invalid file entry."

            relative_path = item.get("path")
            expected_hash = item.get("sha256")

            if not isinstance(relative_path, str) or not relative_path:
                return False, "Invalid file path."

            if not isinstance(expected_hash, str):
                return False, "Invalid file hash."

            relative = Path(relative_path)

            if relative.is_absolute() or ".." in relative.parts:
                return False, "Unsafe file path detected."

            file_path = (folder / relative).resolve()

            if not file_path.is_relative_to(folder):
                return False, "File path outside update folder."

            if file_path in checked_files:
                return False, "Duplicate file entry."

            checked_files.add(file_path)

            if not file_path.is_file():
                return False, f"Missing file: {relative_path}"

            actual_hash = calculate_hash(file_path)

            if actual_hash != expected_hash:
                return False, f"File modified: {relative_path}"

        return True, "Signature and file integrity verified."

    except InvalidSignature:
        return False, "Digital signature is INVALID."

    except Exception as error:
        return False, f"Verification failed: {error}"


if __name__ == "__main__":

    folder = input("Enter update folder path: ").strip().strip('"')

    success, message = verify_update(folder)

    print("\n========== VERIFICATION RESULT ==========")
    print(message)

    if success:
        print("RESULT: UPDATE VERIFIED")
    else:
        print("RESULT: UPDATE REJECTED")

    print("=========================================")
