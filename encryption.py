"""
CryptoEngine - Core Cryptography Module for SecureChat
Implements: RSA-2048 Key Exchange, AES-256-CBC Encryption, SHA-256 Digital Signatures
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.padding import OAEP, MGF1, PSS
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os
import base64
import hashlib
import json
import time


class CryptoEngine:
    """
    Handles all cryptographic operations for SecureChat.

    Encryption Flow:
        1. Sender generates AES-256 session key
        2. Sender encrypts message with AES-256-CBC
        3. Sender encrypts AES key with recipient's RSA-2048 public key
        4. Sender signs the ciphertext with their RSA private key
        5. Recipient decrypts AES key with their RSA private key
        6. Recipient decrypts message with AES key
        7. Recipient verifies signature with sender's public key
    """

    def generate_rsa_keypair(self, key_size: int = 2048) -> dict:
        """Generate RSA-2048 key pair. Returns PEM strings + fingerprint."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        # Generate fingerprint (like SSH key fingerprint)
        pub_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        fingerprint = hashlib.sha256(pub_bytes).hexdigest()
        formatted_fp = ':'.join(fingerprint[i:i+4] for i in range(0, 20, 4))

        return {
            'private_key': private_pem,
            'public_key': public_pem,
            'fingerprint': formatted_fp,
            'algorithm': 'RSA-2048',
            'generated_at': int(time.time())
        }

    def encrypt_message(self, plaintext: str, public_key_pem: str) -> dict:
        """
        Encrypt a message using hybrid encryption (RSA + AES).
        Returns encrypted_content, encrypted_aes_key, iv, metadata.
        """
        # Step 1: Generate random AES-256 key and IV
        aes_key = os.urandom(32)   # 256 bits
        iv = os.urandom(16)        # 128-bit IV

        # Step 2: Encrypt message with AES-256-CBC
        padded_text = self._pad(plaintext.encode('utf-8'))
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_text) + encryptor.finalize()

        # Step 3: Encrypt AES key with recipient's RSA public key
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8'),
            backend=default_backend()
        )
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            OAEP(
                mgf=MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # Step 4: Compute message hash for integrity check
        msg_hash = hashlib.sha256(plaintext.encode('utf-8')).hexdigest()

        return {
            'status': 'success',
            'encrypted_content': base64.b64encode(ciphertext).decode('utf-8'),
            'encrypted_aes_key': base64.b64encode(encrypted_aes_key).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8'),
            'message_hash': msg_hash,
            'algorithm': 'AES-256-CBC + RSA-OAEP-2048',
            'timestamp': int(time.time())
        }

    def decrypt_message(self, encrypted_data: dict, private_key_pem: str) -> dict:
        """Decrypt a hybrid-encrypted message."""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )

            # Step 1: Decrypt AES key using RSA private key
            encrypted_aes_key = base64.b64decode(encrypted_data['encrypted_aes_key'])
            aes_key = private_key.decrypt(
                encrypted_aes_key,
                OAEP(
                    mgf=MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

            # Step 2: Decrypt ciphertext using AES key
            ciphertext = base64.b64decode(encrypted_data['encrypted_content'])
            iv = base64.b64decode(encrypted_data['iv'])

            cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            plaintext = self._unpad(padded_plaintext).decode('utf-8')

            # Step 3: Verify integrity
            computed_hash = hashlib.sha256(plaintext.encode('utf-8')).hexdigest()
            integrity_ok = computed_hash == encrypted_data.get('message_hash', '')

            return {
                'status': 'success',
                'plaintext': plaintext,
                'integrity_verified': integrity_ok,
                'decrypted_at': int(time.time())
            }
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def sign_message(self, message: str, private_key_pem: str) -> dict:
        """Create a digital signature using RSA-PSS with SHA-256."""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=default_backend()
            )

            message_bytes = message.encode('utf-8')
            signature = private_key.sign(
                message_bytes,
                PSS(
                    mgf=MGF1(hashes.SHA256()),
                    salt_length=PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            return {
                'status': 'success',
                'signature': base64.b64encode(signature).decode('utf-8'),
                'message_hash': hashlib.sha256(message_bytes).hexdigest(),
                'algorithm': 'RSA-PSS-SHA256'
            }
        except Exception as e:
            return {'status': 'error', 'message': str(e)}

    def verify_signature(self, message: str, signature_b64: str, public_key_pem: str) -> dict:
        """Verify an RSA-PSS digital signature."""
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8'),
                backend=default_backend()
            )
            signature = base64.b64decode(signature_b64)
            message_bytes = message.encode('utf-8')

            public_key.verify(
                signature,
                message_bytes,
                PSS(
                    mgf=MGF1(hashes.SHA256()),
                    salt_length=PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return {
                'status': 'success',
                'verified': True,
                'message': 'Signature is VALID ✓'
            }
        except Exception as e:
            return {
                'status': 'success',
                'verified': False,
                'message': f'Signature is INVALID ✗: {str(e)}'
            }

    def _pad(self, data: bytes) -> bytes:
        """PKCS7 padding for AES block alignment."""
        pad_len = 16 - (len(data) % 16)
        return data + bytes([pad_len] * pad_len)

    def _unpad(self, data: bytes) -> bytes:
        """Remove PKCS7 padding."""
        return data[:-data[-1]]
