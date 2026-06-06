import json
import os
import sys
import getpass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from base64 import b64decode


def decrypt_json_file(input_path, output_path, password):
    with open(input_path, "r", encoding="utf-8") as f:
        b64_data = f.read().strip()

    encrypted_data = b64decode(b64_data)

    salt = encrypted_data[:16]
    nonce = encrypted_data[16:28]
    ciphertext = encrypted_data[28:]

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    key = kdf.derive(password.encode("utf-8"))

    aesgcm = AESGCM(key)

    try:
        json_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except Exception:
        print("Error: wrong password or corrupted file.")
        sys.exit(1)

    data = json.loads(json_bytes.decode("utf-8"))

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    print(f"Decrypted: {input_path}")
    print(f"Saved to:  {output_path}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python decrypt.py <input.enc> [output.json]")
        sys.exit(1)

    input_file = sys.argv[1]

    if not os.path.isfile(input_file):
        print(f"Error: file '{input_file}' not found.")
        sys.exit(1)

    output_file = sys.argv[2] if len(sys.argv) >= 3 else input_file.replace(".enc", ".decrypted.json")

    password = getpass.getpass("Enter password: ")

    decrypt_json_file(input_file, output_file, password)
