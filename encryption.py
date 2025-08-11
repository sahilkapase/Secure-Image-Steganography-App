import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
import logging

logger = logging.getLogger('SteganoApp')

BLOCK_SIZE = 16
SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32


def encrypt_message(message, password):
    try:
        salt = os.urandom(SALT_SIZE)
        key = PBKDF2(password.encode('utf-8'), salt, dkLen=KEY_SIZE, count=1000000)
        iv = os.urandom(IV_SIZE)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ciphertext = cipher.encrypt(pad(message.encode('utf-8'), BLOCK_SIZE))
        return salt + iv + ciphertext
    except Exception as e:
        logger.error(f"Encryption error: {str(e)}")
        return None

def decrypt_message(encrypted_data, password):
    try:
        if len(encrypted_data) < (SALT_SIZE + IV_SIZE + BLOCK_SIZE):
            logger.error("Encrypted data too short")
            return None
        salt = encrypted_data[:SALT_SIZE]
        iv = encrypted_data[SALT_SIZE:SALT_SIZE + IV_SIZE]
        ciphertext = encrypted_data[SALT_SIZE + IV_SIZE:]
        key = PBKDF2(password.encode('utf-8'), salt, dkLen=KEY_SIZE, count=1000000)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)
        return decrypted.decode('utf-8')
    except Exception as e:
        logger.error(f"Decryption error: {str(e)}")
        return None 