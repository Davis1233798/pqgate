import hashlib
from Crypto.Cipher import AES

def checksum_archive(blob: bytes) -> str:
    return hashlib.sha1(blob).hexdigest()

def seal_settlement_ecb(key: bytes, payload: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(payload)
