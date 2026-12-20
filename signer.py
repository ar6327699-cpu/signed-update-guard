
import os
import json
import hashlib
import base64

from pathlib import Path
from key_manager import load_private_key


def calculate_hash(file_path):
    """Calculate SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_manifest(update_folder, version):

    folder = Path(update_folder).resolve()

    if not folder.is_dir():
        raise ValueError("Invalid update folder.")

    if not isinstance(version, int) or version < 1:
        raise ValueError("Version must be a positive integer.")

    files = []

    for file_path in sorted(folder.rglob("*")):

        if file_path.is_symlink():
            raise ValueError("Symbolic links are not allowed.")

        if not file_path.is_file():
            continue

        relative_path = file_path.relative_to(folder).as_posix()

        if relative_path in ("manifest.json", "manifest.sig"):
            continue

        files.append({
            "path": relative_path,
            "sha256": calculate_hash(file_path)
        })

    if not files:
        raise ValueError("Update folder contains no application files.")

    manifest = {
        "version": version,
        "algorithm": "SHA-256",
        "files": files
    }

    return manifest


def sign_update(update_folder, version):

    folder = Path(update_folder).resolve()

    # Create manifest
    manifest = create_manifest(folder, version)

    # Convert manifest into consistent JSON bytes
    manifest_bytes = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    # Load developer's private key
    private_key = load_private_key()

    # Digitally sign manifest
    signature = private_key.sign(manifest_bytes)

    # Save manifest
    manifest_path = folder / "manifest.json"

    with open(manifest_path, "wb") as file:
        file.write(manifest_bytes)

    # Save digital signature
    signature_path = folder / "manifest.sig"

    with open(signature_path, "wb") as file:
        file.write(signature)

    print("\n========== UPDATE SIGNED ==========")
    print("Version:", version)
    print("Files:", len(manifest["files"]))
    print("Manifest: manifest.json")
    print("Signature: manifest.sig")
    print("Status: SUCCESS")
    print("===================================")


if __name__ == "__main__":

    try:
        update_path = input("Enter update folder path: ").strip().strip('"')

        version_number = int(input("Enter update version: "))

        sign_update(update_path, version_number)

    except Exception as error:
        print("\nSigning failed:", error)
