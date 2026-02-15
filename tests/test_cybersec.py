"""
Unit tests for the cybersecurity utility.
Tests for encryption, password management, data layer, and network scanning.
"""

import pytest
import tempfile
import os
from pathlib import Path
import asyncio
import sys
import base64

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from cybersec.encryption_engine import EncryptionEngine
from cybersec.password_manager import PasswordManager, PasswordGenerator, PasswordStrengthAnalyzer
from cybersec.data_layer import SecureStorage, CryptoUtils, InputValidator
from cybersec.security_policies import SecurityPolicies, SessionManager
from cybersec.config import ConfigManager, get_config


class TestInputValidator:
    """Test input validation."""

    def test_validate_string_valid(self):
        """Test valid string validation."""
        validator = InputValidator()
        result = validator.validate_string("test", min_length=1, max_length=10)
        assert result == "test"

    def test_validate_string_too_long(self):
        """Test string that exceeds max length."""
        validator = InputValidator()
        with pytest.raises(ValueError):
            validator.validate_string("x" * 101, max_length=100)

    def test_validate_string_too_short(self):
        """Test string that is below min length."""
        validator = InputValidator()
        with pytest.raises(ValueError):
            validator.validate_string("", min_length=1)

    def test_validate_ip_valid(self):
        """Test valid IP address."""
        validator = InputValidator()
        result = validator.validate_ip("192.168.1.1")
        assert result == "192.168.1.1"

    def test_validate_ip_invalid(self):
        """Test invalid IP address."""
        validator = InputValidator()
        with pytest.raises(ValueError):
            validator.validate_ip("256.256.256.256")

    def test_validate_port_valid(self):
        """Test valid port."""
        validator = InputValidator()
        result = validator.validate_port(8080)
        assert result == 8080

    def test_validate_port_invalid(self):
        """Test invalid port."""
        validator = InputValidator()
        with pytest.raises(ValueError):
            validator.validate_port(70000)


class TestCryptoUtils:
    """Test cryptographic utilities."""

    def test_derive_key_pbkdf2(self):
        """Test PBKDF2 key derivation."""
        password = b"test_password"
        key1, salt1 = CryptoUtils.derive_key_pbkdf2(password)
        key2, salt2 = CryptoUtils.derive_key_pbkdf2(password, salt1)
        
        # Keys derived with same salt should be identical
        assert key1 == key2
        assert salt1 == salt2

    def test_hash_password(self):
        """Test password hashing."""
        password = b"secure_password"
        hash1, salt1 = CryptoUtils.hash_password(password)
        hash2, salt2 = CryptoUtils.hash_password(password, base64.b64decode(salt1.encode()))
        
        # Hashes with same salt should match
        assert hash1 == hash2

    def test_verify_password_correct(self):
        """Test password verification with correct password."""
        password = b"correct_password"
        pwd_hash, pwd_salt = CryptoUtils.hash_password(password)
        
        assert CryptoUtils.verify_password(password, pwd_hash, pwd_salt)

    def test_verify_password_incorrect(self):
        """Test password verification with incorrect password."""
        password = b"correct_password"
        wrong_password = b"wrong_password"
        pwd_hash, pwd_salt = CryptoUtils.hash_password(password)
        
        assert not CryptoUtils.verify_password(wrong_password, pwd_hash, pwd_salt)


class TestSecureStorage:
    """Test secure storage and encryption."""

    def test_encrypt_decrypt_aes(self):
        """Test AES encryption and decryption."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            
            plaintext = "sensitive data"
            password = b"test_password"
            data_id = "test_data_1"
            
            # Encrypt
            metadata = storage.encrypt_data(plaintext, password, data_id, "AES")
            assert metadata['algorithm'] == 'AES'
            
            # Decrypt
            decrypted = storage.decrypt_data(data_id, password)
            assert decrypted == plaintext

    def test_encrypt_decrypt_chacha20(self):
        """Test ChaCha20 encryption and decryption."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            
            plaintext = "sensitive data"
            password = b"test_password"
            data_id = "test_data_2"
            
            # Encrypt with ChaCha20
            metadata = storage.encrypt_data(plaintext, password, data_id, "ChaCha20")
            assert metadata['algorithm'] == 'ChaCha20'
            
            # Decrypt
            decrypted = storage.decrypt_data(data_id, password)
            assert decrypted == plaintext

    def test_decrypt_wrong_password(self):
        """Test decryption fails with wrong password."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            
            plaintext = "sensitive data"
            password = b"correct_password"
            wrong_password = b"wrong_password"
            data_id = "test_data_3"
            
            storage.encrypt_data(plaintext, password, data_id)
            
            with pytest.raises(Exception):
                storage.decrypt_data(data_id, wrong_password)

    def test_store_verify_credential(self):
        """Test credential storage and verification."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            
            service = "test_service"
            username = "testuser"
            password = b"test_password"
            
            # Store credential
            storage.store_credential(service, username, password)
            
            # Verify correct password
            assert storage.verify_credential(service, username, password)
            
            # Verify wrong password
            assert not storage.verify_credential(service, username, b"wrong_password")


class TestEncryptionEngine:
    """Test encryption engine."""

    def test_encrypt_decrypt_file(self):
        """Test file encryption and decryption."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create test file
            test_content = b"This is secret content"
            input_file = os.path.join(tmpdir, "plain.txt")
            with open(input_file, 'wb') as f:
                f.write(test_content)
            
            encrypted_file = os.path.join(tmpdir, "encrypted.bin")
            decrypted_file = os.path.join(tmpdir, "decrypted.txt")
            
            password = b"test_password"
            engine = EncryptionEngine()
            
            # Encrypt
            engine.encrypt_file(input_file, encrypted_file, password, "AES")
            assert os.path.exists(encrypted_file)
            
            # Verify file is encrypted (not plaintext)
            with open(encrypted_file, 'rb') as f:
                encrypted_content = f.read()
            assert encrypted_content != test_content
            
            # Decrypt
            engine.decrypt_file(encrypted_file, decrypted_file, password)
            
            # Verify decrypted content matches original
            with open(decrypted_file, 'rb') as f:
                decrypted_content = f.read()
            assert decrypted_content == test_content

    def test_encrypt_decrypt_text(self):
        """Test text encryption and decryption."""
        engine = EncryptionEngine()
        plaintext = "This is secret text"
        password = b"test_password"
        
        # Encrypt
        encrypted = engine.encrypt_text(plaintext, password)
        assert encrypted  # Should return base64 string
        
        # Decrypt
        decrypted = engine.decrypt_text(encrypted, password)
        assert decrypted == plaintext

    def test_rsa_encryption(self):
        """Test RSA encryption and decryption."""
        engine = EncryptionEngine()
        
        # Generate keypair
        public_key, private_key = engine.generate_rsa_keypair(key_size=2048)
        
        plaintext = b"test data"
        
        # Encrypt with public key
        ciphertext = engine.encrypt_with_public_key(plaintext, public_key)
        assert ciphertext != plaintext
        
        # Decrypt with private key
        decrypted = engine.decrypt_with_private_key(ciphertext, private_key)
        assert decrypted == plaintext


class TestPasswordManager:
    """Test password management."""

    def test_generate_password(self):
        """Test password generation."""
        manager = PasswordManager()
        password = manager.generate_password(length=16)
        
        assert len(password) == 16
        assert any(c.isupper() for c in password)
        assert any(c.islower() for c in password)
        assert any(c.isdigit() for c in password)

    def test_password_strength_weak(self):
        """Test weak password detection."""
        analyzer = PasswordStrengthAnalyzer()
        analysis = analyzer.analyze("weak")
        
        assert analysis['strength'] == 'WEAK'

    def test_password_strength_excellent(self):
        """Test excellent password detection."""
        analyzer = PasswordStrengthAnalyzer()
        password = "MySecure!Pass2024WithSpecial"
        analysis = analyzer.analyze(password)
        
        assert analysis['strength'] in ['GOOD', 'EXCELLENT']
        assert analysis['has_uppercase']
        assert analysis['has_lowercase']
        assert analysis['has_digits']
        assert analysis['has_special']

    def test_password_compliance(self):
        """Test password compliance checking."""
        analyzer = PasswordStrengthAnalyzer()
        
        # Non-compliant password
        compliant, errors = analyzer.is_compliant("short")
        assert not compliant
        assert errors
        
        # Compliant password
        compliant, errors = analyzer.is_compliant("SecurePass2024!@")
        assert compliant
        assert not errors

    def test_store_and_verify_password(self):
        """Test storing and verifying passwords."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            manager = PasswordManager(storage)
            
            service = "github"
            username = "testuser"
            password = "SecurePass2024!@"
            
            # Store password
            manager.store_password(service, username, password)
            
            # Verify password
            assert manager.verify_password(service, username, password)
            assert not manager.verify_password(service, username, "WrongPassword123!")


class TestSecurityPolicies:
    """Test security policies."""

    def test_session_creation(self):
        """Test session creation and validation."""
        session_mgr = SessionManager()
        
        token = session_mgr.create_session("user1")
        assert token
        assert session_mgr.validate_session(token)

    def test_session_timeout(self):
        """Test session timeout."""
        from datetime import datetime, timedelta
        
        session_mgr = SessionManager(session_timeout_minutes=1)  # 1 minute timeout
        token = session_mgr.create_session("user1")

        # Artificially age the session beyond timeout
        session = session_mgr.sessions[token]
        session['last_activity'] = datetime.now() - timedelta(minutes=2)  # 2 minutes ago
    def test_login_attempt_tracking(self):
        """Test login attempt tracking and lockout."""
        policies = SecurityPolicies()
        user_id = "testuser"
        
        # Record successful login
        assert policies.record_login_attempt(user_id, success=True)
        
        # Record failed attempts
        for i in range(4):
            assert policies.record_login_attempt(user_id, success=False)
        
        # 5th failed attempt should lock account
        assert not policies.record_login_attempt(user_id, success=False)

    def test_password_policy_enforcement(self):
        """Test password policy enforcement."""
        policies = SecurityPolicies()
        
        # Weak password
        valid, msg = policies.enforce_password_policy("weak")
        assert not valid
        
        # Strong password (16+ chars with all required types)
        valid, msg = policies.enforce_password_policy("SecurePass2024!@")
        assert valid


class TestNetworkScanner:
    """Test network scanner (mock tests only)."""

    @pytest.mark.asyncio
    async def test_network_scanner_initialization(self):
        """Test network scanner initialization."""
        from cybersec.network_scanner import NetworkScanner
        scanner = NetworkScanner()
        assert scanner is not None
        assert scanner.config is not None


class TestConfigManager:
    """Test configuration management."""

    def test_default_config(self):
        """Test default configuration."""
        config = ConfigManager()
        
        assert config.encryption.algorithm == 'AES'
        assert config.encryption.key_size == 32
        assert config.password.min_length == 16
        assert config.password.max_failed_attempts == 5

    def test_config_to_dict(self):
        """Test config to dictionary."""
        config = ConfigManager()
        config_dict = config.to_dict()
        
        assert 'encryption' in config_dict
        assert 'password' in config_dict
        assert 'network' in config_dict

    def test_config_save_and_load(self):
        """Test saving and loading config."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_file = os.path.join(tmpdir, "test_config.yaml")
            
            config1 = ConfigManager()
            config1.save_config(config_file, format='yaml')
            
            assert os.path.exists(config_file)
            
            config2 = ConfigManager(config_file)
            assert config2.encryption.algorithm == config1.encryption.algorithm


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
