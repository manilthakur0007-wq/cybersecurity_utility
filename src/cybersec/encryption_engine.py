"""
Encryption & Decryption Engine.
Supports AES, ChaCha20, and asymmetric encryption (RSA, ECDH).
"""

import os
import base64
import hashlib
from typing import Tuple, Optional, Dict, Any
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES, ChaCha20
from Crypto.Random import get_random_bytes
import aiofiles
import asyncio
from .data_layer import CryptoUtils, InputValidator
from .config import get_config
from .logger import get_logger

logger = get_logger('encryption_engine')


class EncryptionEngine:
    """High-level encryption/decryption engine."""

    def __init__(self):
        """Initialize encryption engine."""
        self.config = get_config()
        self.validator = InputValidator()

    def encrypt_file(
        self,
        input_path: str,
        output_path: str,
        password: bytes,
        algorithm: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Encrypt a file.
        
        Args:
            input_path: Path to file to encrypt.
            output_path: Path to save encrypted file.
            password: Encryption password.
            algorithm: Encryption algorithm (AES, ChaCha20).
            
        Returns:
            Dictionary with encryption metadata.
        """
        input_path = self.validator.validate_path(input_path)
        output_path = self.validator.validate_path(output_path)
        
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"File not found: {input_path}")
        
        if algorithm is None:
            algorithm = self.config.encryption.algorithm
        
        try:
            # Read file
            with open(input_path, 'rb') as f:
                plaintext = f.read()
            
            # Encrypt
            if algorithm.upper() == 'AES':
                ciphertext, metadata = self._encrypt_aes_file(plaintext, password)
            elif algorithm.upper() == 'CHACHA20':
                ciphertext, metadata = self._encrypt_chacha20_file(plaintext, password)
            else:
                raise ValueError(f"Unsupported algorithm: {algorithm}")
            
            # Write encrypted file
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, 'wb') as f:
                f.write(ciphertext)
            
            logger.info(f"File encrypted: {input_path} -> {output_path}")
            return metadata
        
        except Exception as e:
            logger.error(f"File encryption failed: {e}")
            raise

    def decrypt_file(
        self,
        input_path: str,
        output_path: str,
        password: bytes
    ) -> None:
        """
        Decrypt a file.
        
        Args:
            input_path: Path to encrypted file.
            output_path: Path to save decrypted file.
            password: Decryption password.
        """
        input_path = self.validator.validate_path(input_path)
        output_path = self.validator.validate_path(output_path)
        
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"File not found: {input_path}")
        
        try:
            # Read encrypted file
            with open(input_path, 'rb') as f:
                ciphertext = f.read()
            
            # Parse metadata from beginning of file
            # Format: [algorithm(16)][iv(32)][salt(64)][tag(64)][ciphertext(rest)]
            algorithm = ciphertext[:16].decode('utf-8', errors='ignore').strip()
            
            if algorithm.startswith('AES'):
                plaintext = self._decrypt_aes_file(ciphertext, password)
            elif algorithm.startswith('CHACHA20'):
                plaintext = self._decrypt_chacha20_file(ciphertext, password)
            else:
                raise ValueError(f"Unknown algorithm: {algorithm}")
            
            # Write decrypted file
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, 'wb') as f:
                f.write(plaintext)
            
            logger.info(f"File decrypted: {input_path} -> {output_path}")
        
        except Exception as e:
            logger.error(f"File decryption failed: {e}")
            raise

    def encrypt_text(
        self,
        plaintext: str,
        password: bytes,
        algorithm: Optional[str] = None
    ) -> str:
        """
        Encrypt text and return base64-encoded result.
        
        Args:
            plaintext: Text to encrypt.
            password: Encryption password.
            algorithm: Encryption algorithm.
            
        Returns:
            Base64-encoded ciphertext.
        """
        if algorithm is None:
            algorithm = self.config.encryption.algorithm
        
        plaintext_bytes = plaintext.encode('utf-8')
        
        if algorithm.upper() == 'AES':
            ciphertext, _ = self._encrypt_aes_file(plaintext_bytes, password)
        elif algorithm.upper() == 'CHACHA20':
            ciphertext, _ = self._encrypt_chacha20_file(plaintext_bytes, password)
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        return base64.b64encode(ciphertext).decode('utf-8')

    def decrypt_text(
        self,
        ciphertext_b64: str,
        password: bytes
    ) -> str:
        """
        Decrypt base64-encoded ciphertext.
        
        Args:
            ciphertext_b64: Base64-encoded ciphertext.
            password: Decryption password.
            
        Returns:
            Decrypted text.
        """
        ciphertext = base64.b64decode(ciphertext_b64.encode('utf-8'))
        
        # Detect algorithm from header
        algorithm = ciphertext[:16].decode('utf-8', errors='ignore').strip().upper()
        
        if algorithm.startswith('AES'):
            plaintext = self._decrypt_aes_file(ciphertext, password)
        elif algorithm.startswith('CHACHA'):
            plaintext = self._decrypt_chacha20_file(ciphertext, password)
        else:
            raise ValueError(f"Unknown algorithm: {algorithm}")
        
        return plaintext.decode('utf-8')

    def _encrypt_aes_file(
        self,
        plaintext: bytes,
        password: bytes
    ) -> Tuple[bytes, Dict[str, Any]]:
        """Encrypt file using AES-GCM."""
        config = self.config.encryption
        
        # Derive key
        key, salt = CryptoUtils.derive_key_pbkdf2(
            password,
            iterations=config.pbkdf2_iterations,
            key_length=config.key_size
        )
        
        # Generate IV
        iv = get_random_bytes(config.iv_size)
        
        # Encrypt
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        
        # Build file format: algorithm(16) + iv(base64) + salt(base64) + tag(base64) + ciphertext
        algorithm_header = b'AES-256-GCM     '  # 16 bytes padded
        iv_b64 = base64.b64encode(iv)
        salt_b64 = base64.b64encode(salt)
        tag_b64 = base64.b64encode(tag)
        
        result = algorithm_header + iv_b64 + b'\n' + salt_b64 + b'\n' + tag_b64 + b'\n' + ciphertext
        
        return result, {
            'algorithm': 'AES',
            'mode': 'GCM',
            'key_size': config.key_size,
            'iterations': config.pbkdf2_iterations
        }

    def _decrypt_aes_file(
        self,
        ciphertext_with_header: bytes,
        password: bytes
    ) -> bytes:
        """Decrypt file using AES-GCM."""
        # Parse header
        parts = ciphertext_with_header.split(b'\n', 3)
        
        if len(parts) < 4:
            raise ValueError("Invalid encrypted file format")
        
        iv = base64.b64decode(parts[0][16:].strip())  # Skip algorithm header
        salt = base64.b64decode(parts[1].strip())
        tag = base64.b64decode(parts[2].strip())
        ciphertext = parts[3]
        
        # Derive key
        key, _ = CryptoUtils.derive_key_pbkdf2(password, salt)
        
        # Decrypt
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        
        return plaintext

    def _encrypt_chacha20_file(
        self,
        plaintext: bytes,
        password: bytes
    ) -> Tuple[bytes, Dict[str, Any]]:
        """Encrypt file using ChaCha20."""
        config = self.config.encryption
        
        # Derive key
        key, salt = CryptoUtils.derive_key_pbkdf2(
            password,
            iterations=config.pbkdf2_iterations,
            key_length=config.key_size
        )
        
        # Generate nonce
        nonce = get_random_bytes(12)
        
        # Encrypt
        cipher = ChaCha20.new(key=key, nonce=nonce)
        ciphertext = cipher.encrypt(plaintext)
        
        # Build file format
        algorithm_header = b'ChaCha20-256    '  # 16 bytes padded
        nonce_b64 = base64.b64encode(nonce)
        salt_b64 = base64.b64encode(salt)
        
        result = algorithm_header + nonce_b64 + b'\n' + salt_b64 + b'\n' + ciphertext
        
        return result, {
            'algorithm': 'ChaCha20',
            'key_size': config.key_size,
            'iterations': config.pbkdf2_iterations
        }

    def _decrypt_chacha20_file(
        self,
        ciphertext_with_header: bytes,
        password: bytes
    ) -> bytes:
        """Decrypt file using ChaCha20."""
        # Parse header
        parts = ciphertext_with_header.split(b'\n', 2)
        
        if len(parts) < 3:
            raise ValueError("Invalid encrypted file format")
        
        nonce = base64.b64decode(parts[0][16:].strip())  # Skip algorithm header
        salt = base64.b64decode(parts[1].strip())
        ciphertext = parts[2]
        
        # Derive key
        key, _ = CryptoUtils.derive_key_pbkdf2(password, salt, key_length=32)
        
        # Decrypt
        cipher = ChaCha20.new(key=key, nonce=nonce)
        plaintext = cipher.decrypt(ciphertext)
        
        return plaintext

    def generate_rsa_keypair(
        self,
        key_size: int = 4096
    ) -> Tuple[bytes, bytes]:
        """
        Generate RSA keypair for asymmetric encryption.
        
        Args:
            key_size: RSA key size in bits.
            
        Returns:
            Tuple of (public_key_pem, private_key_pem).
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        
        public_key = private_key.public_key()
        
        # Serialize keys
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return public_pem, private_pem

    def encrypt_with_public_key(
        self,
        plaintext: bytes,
        public_key_pem: bytes
    ) -> bytes:
        """
        Encrypt data with RSA public key.
        
        Args:
            plaintext: Data to encrypt (max ~200 bytes for 2048-bit RSA).
            public_key_pem: Public key in PEM format.
            
        Returns:
            Encrypted data.
        """
        public_key = serialization.load_pem_public_key(
            public_key_pem,
            backend=default_backend()
        )
        
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        return ciphertext

    def decrypt_with_private_key(
        self,
        ciphertext: bytes,
        private_key_pem: bytes
    ) -> bytes:
        """
        Decrypt data with RSA private key.
        
        Args:
            ciphertext: Encrypted data.
            private_key_pem: Private key in PEM format.
            
        Returns:
            Decrypted data.
        """
        private_key = serialization.load_pem_private_key(
            private_key_pem,
            password=None,
            backend=default_backend()
        )
        
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        return plaintext

    async def encrypt_file_async(
        self,
        input_path: str,
        output_path: str,
        password: bytes
    ) -> None:
        """Asynchronously encrypt a file."""
        def _encrypt():
            self.encrypt_file(input_path, output_path, password)
        
        await asyncio.get_event_loop().run_in_executor(None, _encrypt)

    async def decrypt_file_async(
        self,
        input_path: str,
        output_path: str,
        password: bytes
    ) -> None:
        """Asynchronously decrypt a file."""
        def _decrypt():
            self.decrypt_file(input_path, output_path, password)
        
        await asyncio.get_event_loop().run_in_executor(None, _decrypt)
