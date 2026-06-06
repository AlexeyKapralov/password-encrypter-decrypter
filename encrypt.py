import json
import os
import sys
import getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from base64 import b64encode


def encrypt_json_file(input_path, output_path, password):
    with open(input_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    json_bytes = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")

    salt = os.urandom(16)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    key = kdf.derive(password.encode("utf-8"))

    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, json_bytes, associated_data=None)

    encrypted_data = salt + nonce + ciphertext
    b64_result = b64encode(encrypted_data).decode("utf-8")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(b64_result)

    print(f"Encrypted: {input_path}")
    print(f"Saved to:  {output_path}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python encrypt.py <input.json> [output.enc]")
        sys.exit(1)

    input_file = sys.argv[1]

    if not os.path.isfile(input_file):
        print(f"Error: file '{input_file}' not found.")
        sys.exit(1)

    output_file = sys.argv[2] if len(sys.argv) >= 3 else input_file.replace(".json", ".enc")

    password = getpass.getpass("Enter password: ")
    confirm = getpass.getpass("Confirm password: ")

    if password != confirm:
        print("Error: passwords do not match.")
        sys.exit(1)

    encrypt_json_file(input_file, output_file, password)
