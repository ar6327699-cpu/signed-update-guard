
import os
import getpass

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives import serialization

def generate_admin_keys():

    os.makedirs("keys", exist_ok=True)

    private_path = "keys/admin_private_key.pem"
    public_path = "keys/admin_public_key.pem"

    if os.path.exists(private_path) or os.path.exists(public_path):
        print("Admin keys already exist. Not overwriting.")
        return

    password = getpass.getpass("Set admin password (min 6 characters): ")

    if len(password) < 6 or password != getpass.getpass("Confirm admin password: "):
        print("Passwords too short or do not match. Keys not generated.")
        return

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            password.encode("utf-8")
        )
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(private_path, "xb") as f:
        f.write(private_bytes)

    with open(public_path, "xb") as f:
        f.write(public_bytes)

    print("Admin keys generated successfully!")
    print("Admin Private Key:", private_path)
    print("Admin Public Key:", public_path)

if __name__ == "__main__":
    generate_admin_keys()