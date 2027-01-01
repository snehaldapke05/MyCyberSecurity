from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import os
import getpass


def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return kdf.derive(password.encode())


def encrypt_file():
    print("\n--- FILE ENCRYPTION ---")

    file_path = input("Enter file path: ")
    password = getpass.getpass("Enter password: ")

    with open(file_path, "rb") as file:
        data = file.read()

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = generate_key(password, salt)
    aes = AESGCM(key)

    encrypted_data = aes.encrypt(nonce, data, None)

    with open(file_path + ".enc", "wb") as file:
        file.write(salt + nonce + encrypted_data)

    print("File Encrypted Successfully!")


def decrypt_file():
    print("\n--- FILE DECRYPTION ---")

    file_path = input("Enter encrypted file path: ")
    password = getpass.getpass("Enter password: ")

    with open(file_path, "rb") as file:
        data = file.read()

    salt = data[:16]
    nonce = data[16:28]
    encrypted_data = data[28:]

    key = generate_key(password, salt)
    aes = AESGCM(key)

    try:
        decrypted_data = aes.decrypt(nonce, encrypted_data, None)

        with open(file_path[:-4] + ".dec", "wb") as file:
            file.write(decrypted_data)

        print("File Decrypted Successfully!")

    except Exception:
        print("Wrong password or damaged file!")


print("\n1. Encrypt File")
print("2. Decrypt File")

choice = input("Choose option (1/2): ")

if choice == "1":
    encrypt_file()
elif choice == "2":
    decrypt_file()
else:
    print("Invalid Choice!")
    
