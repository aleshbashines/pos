import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

class SecurityEngine:
    def __init__(self, master_key: str):
        # Derive structural 256-bit encryption key from application master key pass
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b'static_system_salt_for_key_derivation',
            iterations=100000
        )
        self.key = kdf.derive(master_key.encode())

    def encrypt_data(self, plain_text: str) -> str:
        """Encrypts data using AES-256-GCM. Output format is base64(nonce + ciphertext)."""
        if not plain_text:
            return ""
        aesgcm = AESGCM(self.key)
        nonce = os.urandom(12)  # Standard 12-byte nonce for GCM
        encrypted_bytes = aesgcm.encrypt(nonce, plain_text.encode('utf-8'), None)
        # Combine nonce and cipher text for unified DB preservation
        return base64.b64encode(nonce + encrypted_bytes).decode('utf-8')

    def decrypt_data(self, cipher_text_b64: str) -> str:
        """Decrypts AES-256-GCM protected strings."""
        if not cipher_text_b64:
            return ""
        try:
            raw_bytes = base64.b64decode(cipher_text_b64.encode('utf-8'))
            nonce = raw_bytes[:12]
            ciphertext = raw_bytes[12:]
            aesgcm = AESGCM(self.key)
            decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)
            return decrypted_bytes.decode('utf-8')
        except Exception:
            return "[DECRYPTION_ERROR: Integrity Compromised]"