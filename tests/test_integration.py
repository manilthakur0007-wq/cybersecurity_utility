"""
Integration tests for end-to-end workflows.
"""

import pytest
import tempfile
import os
import sys
import asyncio
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from cybersec.encryption_engine import EncryptionEngine
from cybersec.password_manager import PasswordManager
from cybersec.data_layer import SecureStorage
from cybersec.security_policies import SecurityPolicies, SessionManager
from cybersec.network_scanner import NetworkScanner


class TestIntegration:
    """Integration tests for complete workflows."""

    def test_end_to_end_password_workflow(self):
        """Test complete password management workflow."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Initialize storage
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            manager = PasswordManager(storage)
            
            # Generate password
            password = manager.generate_password(length=20)
            assert len(password) >= 20
            
            # Analyze strength
            analysis = manager.analyze_password(password)
            assert analysis['strength'] in ['GOOD', 'EXCELLENT']
            
            # Store password
            manager.store_password("github", "testuser", password)
            
            # Verify password
            assert manager.verify_password("github", "testuser", password)
            assert not manager.verify_password("github", "testuser", "wrong")

    def test_end_to_end_encryption_workflow(self):
        """Test complete encryption workflow."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = EncryptionEngine()
            password = b"MySecurePassword123!"
            
            # Create test file
            original_file = os.path.join(tmpdir, "original.txt")
            with open(original_file, 'w') as f:
                f.write("Sensitive financial data: Account 123456 Balance: $50000")
            
            encrypted_file = os.path.join(tmpdir, "encrypted.bin")
            decrypted_file = os.path.join(tmpdir, "decrypted.txt")
            
            # Encrypt
            engine.encrypt_file(original_file, encrypted_file, password)
            assert os.path.exists(encrypted_file)
            
            # Verify encrypted file differs from original
            with open(original_file, 'rb') as f1, open(encrypted_file, 'rb') as f2:
                assert f1.read() != f2.read()
            
            # Decrypt
            engine.decrypt_file(encrypted_file, decrypted_file, password)
            
            # Verify matches
            with open(original_file, 'r') as f1, open(decrypted_file, 'r') as f2:
                assert f1.read() == f2.read()

    def test_end_to_end_secure_communication(self):
        """Test secure message exchange workflow."""
        engine = EncryptionEngine()
        
        # Generate RSA keypair for key exchange
        public_key, private_key = engine.generate_rsa_keypair(key_size=2048)
        
        # Message to transmit
        secret_message = b"This is the master password"
        
        # Encrypt with public key (sender side)
        encrypted_message = engine.encrypt_with_public_key(secret_message, public_key)
        assert encrypted_message != secret_message
        
        # Decrypt with private key (recipient side)
        decrypted_message = engine.decrypt_with_private_key(encrypted_message, private_key)
        assert decrypted_message == secret_message

    def test_end_to_end_data_protection_workflow(self):
        """Test complete data protection workflow."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            
            # Sensitive data
            sensitive_data = {
                'api_key': 'sk-1234567890abcdefg',
                'db_password': 'MyDatabasePassword@2024',
                'credit_card': '4532-1234-5678-9010'
            }
            
            password = b"DataProtectionMasterKey123!"
            
            # Encrypt and store each piece
            for key, value in sensitive_data.items():
                data_id = f"secure_{key}"
                storage.encrypt_data(value, password, data_id)
            
            # Retrieve and verify
            api_key = storage.decrypt_data("secure_api_key", password)
            assert api_key == sensitive_data['api_key']
            
            db_pass = storage.decrypt_data("secure_db_password", password)
            assert db_pass == sensitive_data['db_password']

    def test_end_to_end_security_policy_workflow(self):
        """Test complete security policy enforcement workflow."""
        policies = SecurityPolicies()
        
        # Create session
        session_mgr = SessionManager()
        session_token = session_mgr.create_session("john_doe")
        assert session_mgr.validate_session(session_token)
        
        # Track login attempts
        user_id = "suspicious_user"
        
        # Multiple failed attempts
        for i in range(4):
            assert policies.record_login_attempt(user_id, success=False)
        
        # 5th attempt should be blocked (lockout)
        assert not policies.record_login_attempt(user_id, success=False)
        
        # Check security report
        report = policies.generate_security_report()
        assert report['locked_accounts'] > 0

    @pytest.mark.asyncio
    async def test_end_to_end_network_vulnerability_assessment(self):
        """Test complete network security assessment workflow."""
        scanner = NetworkScanner()
        
        # This test skips actual scanning, just tests the workflow
        # In production, would scan real network
        
        # Test vulnerability checker
        test_cases = [
            ('Telnet', 23, 'CRITICAL'),
            ('SMB', 445, 'CRITICAL'),
            ('SSH', 22, 'LOW'),
            ('HTTPS', 443, 'LOW'),
        ]
        
        for service, port, expected_risk in test_cases:
            risk, reason = scanner.vuln_checker.check_vulnerability(service, port)
            assert risk == expected_risk, f"Service {service}: expected {expected_risk}, got {risk}"

    def test_multi_algorithm_encryption_workflow(self):
        """Test encryption with multiple algorithms."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = EncryptionEngine()
            password = b"TestPassword123!"
            plaintext = "Multi-algorithm test data"
            
            # Test both algorithms
            for algorithm in ['AES', 'ChaCha20']:
                encrypted = engine.encrypt_text(plaintext, password, algorithm)
                decrypted = engine.decrypt_text(encrypted, password)
                assert decrypted == plaintext, f"Failed for {algorithm}"

    def test_integrated_credential_management(self):
        """Test integrated credential workflow."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test.db")
            storage = SecureStorage(db_path)
            manager = PasswordManager(storage)
            
            credentials = [
                ('github', 'user1', 'Secure@Pass20240'),
                ('aws', 'admin', 'AwsAdmin@Key20240'),
                ('database', 'postgres', 'DbPass@Secure20240'),
            ]
            
            # Store all credentials
            for service, username, password in credentials:
                manager.store_password(service, username, password)
            
            # Verify all credentials
            for service, username, password in credentials:
                assert manager.verify_password(service, username, password)
                assert not manager.verify_password(service, username, "wrong")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
