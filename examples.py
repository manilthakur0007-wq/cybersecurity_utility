"""
Example usage of the cybersecurity utility modules.
This file demonstrates how to use the library programmatically.
"""

import asyncio
import sys
import os

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from cybersec.encryption_engine import EncryptionEngine
from cybersec.password_manager import PasswordManager
from cybersec.network_scanner import NetworkScanner
from cybersec.security_policies import SecurityPolicies, SessionManager
from cybersec.data_layer import SecureStorage
from cybersec.config import get_config, ConfigManager
from cybersec.logger import setup_logging


def example_encryption():
    """Example: File and text encryption."""
    print("\n" + "="*60)
    print("Example: Encryption Operations")
    print("="*60)
    
    engine = EncryptionEngine()
    password = b"MySecurePassword2024!"
    
    # Example 1: Encrypt text
    print("\n1. Encrypting text...")
    plaintext = "This is confidential information that needs protection"
    encrypted = engine.encrypt_text(plaintext, password)
    print(f"   Plaintext: {plaintext}")
    print(f"   Encrypted (first 50 chars): {encrypted[:50]}...")
    
    # Example 2: Decrypt text
    print("\n2. Decrypting text...")
    decrypted = engine.decrypt_text(encrypted, password)
    print(f"   Decrypted: {decrypted}")
    print(f"   Match: {decrypted == plaintext}")
    
    # Example 3: RSA encryption for key exchange
    print("\n3. RSA Key Exchange...")
    public_key, private_key = engine.generate_rsa_keypair(key_size=2048)
    print(f"   Generated 2048-bit RSA keypair")
    
    # Encrypt a small message with public key
    message = b"Shared secret key"
    encrypted_rsa = engine.encrypt_with_public_key(message, public_key)
    decrypted_rsa = engine.decrypt_with_private_key(encrypted_rsa, private_key)
    
    print(f"   RSA encryption/decryption successful: {decrypted_rsa == message}")


def example_password_management():
    """Example: Password generation and management."""
    print("\n" + "="*60)
    print("Example: Password Management")
    print("="*60)
    
    manager = PasswordManager()
    
    # Example 1: Generate strong password
    print("\n1. Generating strong password...")
    pwd = manager.generate_password(length=20)
    print(f"   Generated: {pwd}")
    print(f"   Length: {len(pwd)}")
    
    # Example 2: Analyze password strength
    print("\n2. Analyzing password strength...")
    passwords_to_test = [
        "weak",
        "Medium1Pass",
        "StrongPass2024!@#",
        pwd
    ]
    
    for test_pwd in passwords_to_test:
        analysis = manager.analyze_password(test_pwd)
        print(f"\n   Password: {'*' * len(test_pwd)}")
        print(f"   Strength: {analysis['strength']} (Score: {analysis['score']}/10)")
        print(f"   Lowercase: {analysis['has_lowercase']}, "
              f"Uppercase: {analysis['has_uppercase']}, "
              f"Digits: {analysis['has_digits']}, "
              f"Special: {analysis['has_special']}")
        
        if analysis['feedback']:
            print(f"   Feedback: {', '.join(analysis['feedback'][:2])}")
    
    # Example 3: Password compliance
    print("\n3. Checking password compliance...")
    test_password = "MySecure@2024"
    compliant, errors = manager.analyzer.is_compliant(test_password)
    print(f"   Password: {'*' * len(test_password)}")
    print(f"   Compliant: {compliant}")
    if not compliant:
        for error in errors:
            print(f"   - {error}")


def example_data_storage():
    """Example: Secure data storage and encryption."""
    print("\n" + "="*60)
    print("Example: Secure Data Storage")
    print("="*60)
    
    import tempfile
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "secure_storage.db")
        storage = SecureStorage(db_path)
        
        # Example 1: Encrypt and store data
        print("\n1. Encrypting and storing sensitive data...")
        plaintext = "API Key: sk-1234567890abcdefg"
        password = b"StoragePassword"
        data_id = "api_key_prod"
        
        metadata = storage.encrypt_data(plaintext, password, data_id)
        print(f"   Data encrypted with {metadata['algorithm']}")
        print(f"   Stored with ID: {data_id}")
        
        # Example 2: Retrieve and decrypt
        print("\n2. Retrieving and decrypting data...")
        retrieved = storage.decrypt_data(data_id, password)
        print(f"   Retrieved successfully: {retrieved == plaintext}")
        
        # Example 3: Store credentials
        print("\n3. Storing and verifying credentials...")
        service = "production_db"
        username = "admin"
        password = b"DbPassword@2024"
        
        storage.store_credential(service, username, password)
        print(f"   Credential stored for {service}/{username}")
        
        verified = storage.verify_credential(service, username, password)
        print(f"   Credential verification: {verified}")
        
        wrong_password = b"WrongPassword"
        verified_wrong = storage.verify_credential(service, username, wrong_password)
        print(f"   Wrong password verification: {verified_wrong}")


async def example_network_scanning():
    """Example: Network scanning."""
    print("\n" + "="*60)
    print("Example: Network Scanning")
    print("="*60)
    
    scanner = NetworkScanner()
    
    # Example 1: Scan localhost
    print("\n1. Scanning localhost for common ports...")
    print("   This will attempt to connect to common ports on 127.0.0.1")
    
    try:
        results = await scanner.scan_host("127.0.0.1", ports=[22, 80, 443, 3306, 5432])
        
        if results:
            print(f"\n   Found {len(results)} open ports:")
            for result in results:
                if result.status == 'open':
                    print(f"   - Port {result.port}: {result.service or 'Unknown'} ({result.vulnerability_risk})")
        else:
            print("   No open ports detected (expected on localhost with closed ports)")
        
    except Exception as e:
        print(f"   Scan skipped: {e}")
    
    # Example 2: Vulnerability analysis
    print("\n2. Vulnerability checking...")
    print("   Services and associated risks:")
    
    test_services = [
        ('Telnet', 23),
        ('SSH', 22),
        ('HTTP', 80),
        ('HTTPS', 443),
        ('MySQL', 3306),
        ('SMB', 445),
    ]
    
    for service, port in test_services:
        risk, reason = scanner.vuln_checker.check_vulnerability(service, port)
        print(f"   - {service:12} (Port {port}): {risk:8} - {reason[:40]}")


def example_security_policies():
    """Example: Security policies and access control."""
    print("\n" + "="*60)
    print("Example: Security Policies")
    print("="*60)
    
    policies = SecurityPolicies()
    
    # Example 1: Session management
    print("\n1. Session Management...")
    session_mgr = SessionManager(session_timeout_minutes=30)
    
    token = session_mgr.create_session("john_doe", {"ip": "192.168.1.100"})
    print(f"   Session created: {token[:20]}...")
    
    is_valid = session_mgr.validate_session(token)
    print(f"   Session valid: {is_valid}")
    
    session_info = session_mgr.get_session_info(token)
    if session_info:
        print(f"   User ID: {session_info['user_id']}")
        print(f"   Age: {session_info['age_seconds']:.1f} seconds")
    
    # Example 2: Login attempt tracking
    print("\n2. Login Attempt Tracking & Lockout...")
    
    user = "attacker"
    for i in range(1, 7):
        allowed = policies.record_login_attempt(user, success=False)
        status = "ALLOWED" if allowed else "BLOCKED (LOCKED)"
        print(f"   Attempt {i}: {status}")
    
    # Example 3: Password policy enforcement
    print("\n3. Password Policy Enforcement...")
    
    test_passwords = [
        ("weak", "Too weak"),
        ("Medium1", "Missing special chars"),
        ("MySecure@2024", "Compliant"),
    ]
    
    for pwd, description in test_passwords:
        valid, msg = policies.enforce_password_policy(pwd)
        status = "✓ VALID" if valid else "✗ INVALID"
        print(f"   {status}: {pwd:20} ({description})")
        if msg and not valid:
            print(f"           {msg}")
    
    # Example 4: Security report
    print("\n4. Security Policy Report...")
    report = policies.generate_security_report()
    print(f"   Timestamp: {report['timestamp']}")
    print(f"   Active sessions: {report['active_sessions']}")
    print(f"   Locked accounts: {report['locked_accounts']}")
    print(f"   Password policy:")
    print(f"     - Min length: {report['password_policy']['min_length']}")
    print(f"     - Max failed attempts: {report['password_policy']['max_failed_attempts']}")
    print(f"     - Session timeout: {report['password_policy']['session_timeout_minutes']} min")


def example_configuration():
    """Example: Configuration management."""
    print("\n" + "="*60)
    print("Example: Configuration Management")
    print("="*60)
    
    config = get_config()
    
    print("\n1. Current Configuration:")
    print(f"   Encryption algorithm: {config.encryption.algorithm}")
    print(f"   Key size: {config.encryption.key_size} bytes")
    print(f"   PBKDF2 iterations: {config.encryption.pbkdf2_iterations:,}")
    print(f"   Password min length: {config.password.min_length}")
    print(f"   Max failed attempts: {config.password.max_failed_attempts}")
    print(f"   Session timeout: {config.password.session_timeout_minutes} minutes")
    print(f"   Database path: {config.storage.database_path}")
    
    # Example 2: Save custom configuration
    print("\n2. Saving custom configuration...")
    import tempfile
    
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = os.path.join(tmpdir, "custom_config.yaml")
        config.save_config(config_file, format='yaml')
        print(f"   Configuration saved to: {config_file}")
        print(f"   File size: {os.path.getsize(config_file)} bytes")


async def main():
    """Run all examples."""
    print("\n" + "="*60)
    print("CYBERSECURITY UTILITY - USAGE EXAMPLES")
    print("="*60)
    
    # Setup logging
    setup_logging()
    
    try:
        # Run synchronous examples
        example_encryption()
        example_password_management()
        example_data_storage()
        example_security_policies()
        example_configuration()
        
        # Run async examples
        await example_network_scanning()
        
        print("\n" + "="*60)
        print("All examples completed successfully!")
        print("="*60)
        
    except Exception as e:
        print(f"\nError running examples: {e}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    asyncio.run(main())
