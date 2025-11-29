# file_encryptor.py
import os
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import argparse

# Fungsi untuk menambahkan padding supaya ukuran file kelipatan 16
def pad(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]

# Generate key dari password
def generate_key(password, salt):
    return PBKDF2(password, salt, dkLen=32, count=100000)

def encrypt_file(file_path, password):
    salt = get_random_bytes(16)
    key = generate_key(password.encode(), salt)
    cipher = AES.new(key, AES.MODE_CBC)
    iv = cipher.iv

    with open(file_path, 'rb') as f:
        data = f.read()
    ciphertext = cipher.encrypt(pad(data))

    with open(file_path + '.enc', 'wb') as f:
        f.write(salt + iv + ciphertext)
    print(f"File terenkripsi: {file_path}.enc")

def decrypt_file(file_path, password):
    with open(file_path, 'rb') as f:
        salt = f.read(16)
        iv = f.read(16)
        ciphertext = f.read()
    
    key = generate_key(password.encode(), salt)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    try:
        data = unpad(cipher.decrypt(ciphertext))
    except ValueError:
        print("Password salah atau file rusak!")
        return
    
    out_file = file_path.replace('.enc', '.dec')
    with open(out_file, 'wb') as f:
        f.write(data)
    print(f"File terdekripsi: {out_file}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="File Encryptor/Decryptor 🔒")
    parser.add_argument("action", choices=['encrypt', 'decrypt'], help="Pilihan: encrypt/decrypt")
    parser.add_argument("file", help="File path")
    parser.add_argument("password", help="Password untuk enkripsi/dekripsi")
    args = parser.parse_args()

    if args.action == 'encrypt':
        encrypt_file(args.file, args.password)
    else:
        decrypt_file(args.file, args.password)
