"""
Data Layer - Secure storage, encryption, hashing, and input validation.
Implements AES/ChaCha20 encryption with secure key management.
"""

import os
import json
import sqlite3
import hashlib
import hmac
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES, ChaCha20
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64
import re
from .config import get_config
from .logger import get_logger

logger = get_logger('data_layer')


class InputValidator:
    """Validates and sanitizes user inputs to prevent injection attacks."""

    @staticmethod
    def validate_string(
        value: str,
        max_length: int = 1000,
        min_length: int = 1,
        pattern: Optional[str] = None
    ) -> str:
        """
        Validate string input.
        
        Args:
            value: String to validate.
            max_length: Maximum allowed length.
            min_length: Minimum allowed length.
            pattern: Optional regex pattern to match.
            
        Returns:
            Validated string.
            
        Raises:
            ValueError: If validation fails.
        """
        if not isinstance(value, str):
            raise ValueError("Value must be a string")
        
        if len(value) < min_length or len(value) > max_length:
            raise ValueError(
                f"String length must be between {min_length} and {max_length}"
            )
        
        if pattern and not re.match(pattern, value):
            raise ValueError(f"String does not match required pattern: {pattern}")
        
        return value

    @staticmethod
    def validate_path(path: str) -> str:
        """
        Validate file path to prevent directory traversal.
        
        Args:
            path: Path to validate.
            
        Returns:
            Validated path.
            
        Raises:
            ValueError: If path is invalid.
        """
        # Prevent directory traversal
        if ".." in path or path.startswith("/"):
            raise ValueError("Invalid path: directory traversal detected")
        
        return path

    @staticmethod
    def validate_ip(ip: str) -> str:
        """
        Validate IPv4 address.
        
        Args:
            ip: IP address to validate.
            
        Returns:
            Validated IP.
            
        Raises:
            ValueError: If IP is invalid.
        """
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(pattern, ip):
            raise ValueError("Invalid IP address format")
        
        parts = [int(x) for x in ip.split('.')]
        if any(x > 255 for x in parts):
            raise ValueError("Invalid IP address: octets must be <= 255")
        
        return ip

    @staticmethod
    def validate_port(port: int) -> int:
        """
        Validate port number.
        
        Args:
            port: Port number to validate.
            
        Returns:
            Validated port.
            
        Raises:
            ValueError: If port is invalid.
        """
        if not isinstance(port, int) or port < 1 or port > 65535:
            raise ValueError("Port must be an integer between 1 and 65535")
        
        return port


class CryptoUtils:
    """Cryptographic utilities for encryption and hashing."""

    @staticmethod
    def derive_key_pbkdf2(
        password: bytes,
        salt: Optional[bytes] = None,
        iterations: int = 480000,
        key_length: int = 32
    ) -> Tuple[bytes, bytes]:
        """
        Derive encryption key from password using PBKDF2.
        
        Args:
            password: Password bytes.
            salt: Optional salt. Generated if not provided.
            iterations: Number of iterations.
            key_length: Desired key length in bytes.
            
        Returns:
            Tuple of (derived_key, salt).
        """
        if salt is None:
            salt = get_random_bytes(32)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        key = kdf.derive(password)
        
        return key, salt

    @staticmethod
    def derive_key_argon2(
        password: bytes,
        salt: Optional[bytes] = None,
        time_cost: int = 2,
        memory_cost: int = 65536,
        parallelism: int = 8
    ) -> Tuple[bytes, bytes]:
        """
        Derive encryption key from password using Argon2.
        
        Args:
            password: Password bytes.
            salt: Optional salt. Generated if not provided.
            time_cost: Time cost parameter.
            memory_cost: Memory cost in KiB.
            parallelism: Number of parallel threads.
            
        Returns:
            Tuple of (derived_key, salt).
        """
        if salt is None:
            salt = get_random_bytes(16)
        
        kdf = Argon2id(
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            backend=default_backend()
        )
        key = kdf.derive(password)
        
        return key, salt

    @staticmethod
    def hash_password(password: bytes, salt: Optional[bytes] = None) -> Tuple[str, str]:
        """
        Hash a password using PBKDF2.
        
        Args:
            password: Password bytes.
            salt: Optional salt. Generated if not provided.
            
        Returns:
            Tuple of (hashed_password_b64, salt_b64).
        """
        if salt is None:
            salt = get_random_bytes(32)
        
        key, used_salt = CryptoUtils.derive_key_pbkdf2(password, salt)
        
        return (
            base64.b64encode(key).decode('utf-8'),
            base64.b64encode(used_salt).decode('utf-8')
        )

    @staticmethod
    def verify_password(
        password: bytes,
        stored_hash: str,
        stored_salt: str
    ) -> bool:
        """
        Verify a password against a stored hash.
        
        Args:
            password: Password to verify.
            stored_hash: Stored password hash (base64).
            stored_salt: Stored salt (base64).
            
        Returns:
            True if password matches, False otherwise.
        """
        try:
            salt = base64.b64decode(stored_salt.encode('utf-8'))
            expected_hash, _ = CryptoUtils.hash_password(password, salt)
            
            # Use constant-time comparison to prevent timing attacks
            return hmac.compare_digest(expected_hash, stored_hash)
        except Exception as e:
            logger.error(f"Password verification error: {e}")
            return False


class SecureStorage:
    """Secure encrypted storage backend."""

    def __init__(self, db_path: str = "./data/secure_storage.db"):
        """
        Initialize secure storage.
        
        Args:
            db_path: Path to SQLite database.
        """
        self.db_path = db_path
        self.config = get_config()
        
        # Create database directory
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        
        self._init_database()

    def _init_database(self) -> None:
        """Initialize database tables."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create tables for encrypted storage
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS encrypted_data (
                id TEXT PRIMARY KEY,
                algorithm TEXT NOT NULL,
                mode TEXT NOT NULL,
                iv TEXT NOT NULL,
                salt TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                tag TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS credentials (
                id TEXT PRIMARY KEY,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                metadata TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(service, username)
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation TEXT NOT NULL,
                resource_id TEXT,
                status TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                error_message TEXT
            )
        ''')
        
        conn.commit()
        conn.close()

    def encrypt_data(
        self,
        data: str,
        password: bytes,
        data_id: str,
        algorithm: Optional[str] = None
    ) -> Dict[str, str]:
        """
        Encrypt and store data.
        
        Args:
            data: Data to encrypt.
            password: Encryption password.
            data_id: Unique identifier for the data.
            algorithm: Encryption algorithm (AES, ChaCha20).
            
        Returns:
            Dictionary with encryption metadata.
        """
        if algorithm is None:
            algorithm = self.config.encryption.algorithm
        
        try:
            data_bytes = data.encode('utf-8')
            
            if algorithm.upper() == 'AES':
                encrypted, metadata = self._encrypt_aes(data_bytes, password)
            elif algorithm.upper() == 'CHACHA20':
                encrypted, metadata = self._encrypt_chacha20(data_bytes, password)
            else:
                raise ValueError(f"Unsupported algorithm: {algorithm}")
            
            # Store in database
            self._store_encrypted_data(data_id, algorithm, encrypted, metadata)
            
            logger.info(f"Data encrypted and stored: {data_id}")
            self._log_audit("ENCRYPT", data_id, "SUCCESS")
            
            return metadata
        
        except Exception as e:
            logger.error(f"Encryption failed: {e}")
            self._log_audit("ENCRYPT", data_id, "FAILED", str(e))
            raise

    def decrypt_data(
        self,
        data_id: str,
        password: bytes
    ) -> str:
        """
        Decrypt data from storage.
        
        Args:
            data_id: Identifier of data to decrypt.
            password: Decryption password.
            
        Returns:
            Decrypted data as string.
        """
        try:
            encrypted_data = self._retrieve_encrypted_data(data_id)
            
            if not encrypted_data:
                raise ValueError(f"Data not found: {data_id}")
            
            algorithm = encrypted_data['algorithm']
            
            if algorithm.upper() == 'AES':
                plaintext = self._decrypt_aes(encrypted_data, password)
            elif algorithm.upper() == 'CHACHA20':
                plaintext = self._decrypt_chacha20(encrypted_data, password)
            else:
                raise ValueError(f"Unsupported algorithm: {algorithm}")
            
            logger.info(f"Data decrypted: {data_id}")
            self._log_audit("DECRYPT", data_id, "SUCCESS")
            
            return plaintext.decode('utf-8')
        
        except Exception as e:
            logger.error(f"Decryption failed: {e}")
            self._log_audit("DECRYPT", data_id, "FAILED", str(e))
            raise

    def _encrypt_aes(
        self,
        plaintext: bytes,
        password: bytes
    ) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Encrypt using AES-GCM."""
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
        
        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
            'tag': base64.b64encode(tag).decode('utf-8'),
        }, {
            'algorithm': 'AES',
            'mode': 'GCM',
            'iv': base64.b64encode(iv).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
            'tag': base64.b64encode(tag).decode('utf-8'),
        }

    def _decrypt_aes(
        self,
        encrypted_data: Dict[str, Any],
        password: bytes
    ) -> bytes:
        """Decrypt using AES-GCM."""
        # Decode data
        ciphertext = base64.b64decode(encrypted_data['ciphertext'].encode('utf-8'))
        iv = base64.b64decode(encrypted_data['iv'].encode('utf-8'))
        salt = base64.b64decode(encrypted_data['salt'].encode('utf-8'))
        tag = base64.b64decode(encrypted_data['tag'].encode('utf-8'))
        
        # Derive key
        key, _ = CryptoUtils.derive_key_pbkdf2(
            password, 
            salt,
            iterations=self.config.encryption.pbkdf2_iterations,
            key_length=self.config.encryption.key_size
        )
        
        # Decrypt
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        
        return plaintext

    def _encrypt_chacha20(
        self,
        plaintext: bytes,
        password: bytes
    ) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Encrypt using ChaCha20."""
        config = self.config.encryption
        
        # Derive key
        key, salt = CryptoUtils.derive_key_pbkdf2(
            password,
            iterations=config.pbkdf2_iterations,
            key_length=32  # ChaCha20 requires 32-byte key
        )
        
        # Generate nonce
        nonce = get_random_bytes(12)
        
        # Encrypt
        cipher = ChaCha20.new(key=key, nonce=nonce)
        ciphertext = cipher.encrypt(plaintext)
        
        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'iv': base64.b64encode(nonce).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
        }, {
            'algorithm': 'ChaCha20',
            'iv': base64.b64encode(nonce).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8'),
        }

    def _decrypt_chacha20(
        self,
        encrypted_data: Dict[str, Any],
        password: bytes
    ) -> bytes:
        """Decrypt using ChaCha20."""
        # Decode data
        ciphertext = base64.b64decode(encrypted_data['ciphertext'].encode('utf-8'))
        nonce = base64.b64decode(encrypted_data['iv'].encode('utf-8'))
        salt = base64.b64decode(encrypted_data['salt'].encode('utf-8'))
        
        # Derive key
        key, _ = CryptoUtils.derive_key_pbkdf2(
            password, 
            salt,
            iterations=self.config.encryption.pbkdf2_iterations,
            key_length=32
        )
        
        # Decrypt
        cipher = ChaCha20.new(key=key, nonce=nonce)
        plaintext = cipher.decrypt(ciphertext)
        
        return plaintext

    def _store_encrypted_data(
        self,
        data_id: str,
        algorithm: str,
        encrypted: Dict[str, str],
        metadata: Dict[str, str]
    ) -> None:
        """Store encrypted data in database."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO encrypted_data 
            (id, algorithm, mode, iv, salt, ciphertext, tag)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            data_id,
            algorithm,
            metadata.get('mode', 'GCM'),
            metadata['iv'],
            metadata['salt'],
            encrypted['ciphertext'],
            metadata.get('tag', None)
        ))
        
        conn.commit()
        conn.close()

    def _retrieve_encrypted_data(self, data_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve encrypted data from database."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM encrypted_data WHERE id = ?', (data_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return dict(row)
        return None

    def _log_audit(
        self,
        operation: str,
        resource_id: Optional[str],
        status: str,
        error_message: Optional[str] = None
    ) -> None:
        """Log audit event."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO audit_log (operation, resource_id, status, error_message)
            VALUES (?, ?, ?, ?)
        ''', (operation, resource_id, status, error_message))
        
        conn.commit()
        conn.close()

    def store_credential(
        self,
        service: str,
        username: str,
        password: bytes
    ) -> None:
        """
        Store credential securely.
        
        Args:
            service: Service name.
            username: Username.
            password: Password bytes.
        """
        try:
            password_hash, password_salt = CryptoUtils.hash_password(password)
            credential_id = f"{service}:{username}"
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT OR REPLACE INTO credentials 
                (id, service, username, password_hash, password_salt)
                VALUES (?, ?, ?, ?, ?)
            ''', (credential_id, service, username, password_hash, password_salt))
            
            conn.commit()
            conn.close()
            
            logger.info(f"Credential stored: {service}/{username}")
            self._log_audit("STORE_CREDENTIAL", credential_id, "SUCCESS")
        
        except Exception as e:
            logger.error(f"Failed to store credential: {e}")
            self._log_audit("STORE_CREDENTIAL", f"{service}:{username}", "FAILED", str(e))
            raise

    def verify_credential(
        self,
        service: str,
        username: str,
        password: bytes
    ) -> bool:
        """
        Verify stored credential.
        
        Args:
            service: Service name.
            username: Username.
            password: Password bytes to verify.
            
        Returns:
            True if credential matches, False otherwise.
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute(
                'SELECT password_hash, password_salt FROM credentials WHERE service = ? AND username = ?',
                (service, username)
            )
            row = cursor.fetchone()
            conn.close()
            
            if not row:
                return False
            
            return CryptoUtils.verify_password(password, row['password_hash'], row['password_salt'])
        
        except Exception as e:
            logger.error(f"Credential verification error: {e}")
            return False
