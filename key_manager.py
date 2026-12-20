
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

KEYS_DIR = "keys"

PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")

def generate_keys():

    os.makedirs(KEYS_DIR, exist_ok=True)

    # Prevent accidental replacement of existing keys
    if os.path.exists(PRIVATE_KEY_PATH) or os.path.exists(PUBLIC_KEY_PATH):
        raise FileExistsError(
            "Keys already exist. Existing keys will not be overwritten."
        )

    # Generate private key
    private_key = Ed25519PrivateKey.generate()

    # Get corresponding public key
    public_key = private_key.public_key()

    # Save private key
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open(PRIVATE_KEY_PATH, "xb") as file:
        file.write(private_bytes)

    # Save public key
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(PUBLIC_KEY_PATH, "xb") as file:
        file.write(public_bytes)

    print("Digital keys generated successfully!")
    print("Private Key:", PRIVATE_KEY_PATH)
    print("Public Key:", PUBLIC_KEY_PATH)

def load_private_key():

    with open(PRIVATE_KEY_PATH, "rb") as file:
        return serialization.load_pem_private_key(
            file.read(),
            password=None
        )

def load_public_key():

    with open(PUBLIC_KEY_PATH, "rb") as file:
        return serialization.load_pem_public_key(file.read())

if __name__ == "__main__":
    try:
        generate_keys()
    except FileExistsError as error:
        print(error)