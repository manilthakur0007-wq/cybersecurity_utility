"""
Password Management Module.
Generates strong passwords, manages credentials securely, enforces policies.
"""

import secrets
import string
import re
from typing import Dict, Optional, List, Tuple, Any
from datetime import datetime, timedelta
import sqlite3
from pathlib import Path
from .data_layer import SecureStorage, CryptoUtils, InputValidator
from .config import get_config
from .logger import get_logger

logger = get_logger('password_manager')


class PasswordGenerator:
    """Generates cryptographically strong random passwords."""

    LOWERCASE = string.ascii_lowercase
    UPPERCASE = string.ascii_uppercase
    DIGITS = string.digits
    SPECIAL = "!@#$%^&*()_+-=[]{}|;:,.<>?"

    @staticmethod
    def generate(
        length: int = 16,
        include_uppercase: bool = True,
        include_lowercase: bool = True,
        include_digits: bool = True,
        include_special: bool = True,
        exclude_ambiguous: bool = True
    ) -> str:
        """
        Generate a strong random password.
        
        Args:
            length: Password length.
            include_uppercase: Include uppercase letters.
            include_lowercase: Include lowercase letters.
            include_digits: Include digits.
            include_special: Include special characters.
            exclude_ambiguous: Exclude ambiguous characters (0, O, l, 1, etc.).
            
        Returns:
            Generated password.
        """
        if length < 8:
            raise ValueError("Password length must be at least 8")
        
        characters = ""
        
        if include_uppercase:
            characters += PasswordGenerator.UPPERCASE
        if include_lowercase:
            characters += PasswordGenerator.LOWERCASE
        if include_digits:
            characters += PasswordGenerator.DIGITS
        if include_special:
            characters += PasswordGenerator.SPECIAL
        
        if exclude_ambiguous:
            ambiguous = "0O1lI|`~"
            characters = ''.join(c for c in characters if c not in ambiguous)
        
        if not characters:
            raise ValueError("At least one character type must be selected")
        
        # Ensure at least one character from each required category
        password_chars = []
        
        if include_uppercase:
            password_chars.append(secrets.choice(PasswordGenerator.UPPERCASE))
        if include_lowercase:
            password_chars.append(secrets.choice(PasswordGenerator.LOWERCASE))
        if include_digits:
            password_chars.append(secrets.choice(PasswordGenerator.DIGITS))
        if include_special:
            password_chars.append(secrets.choice(PasswordGenerator.SPECIAL))
        
        # Fill remaining length with random characters
        for _ in range(length - len(password_chars)):
            password_chars.append(secrets.choice(characters))
        
        # Shuffle
        secrets.SystemRandom().shuffle(password_chars)
        
        return ''.join(password_chars)


class PasswordStrengthAnalyzer:
    """Analyzes password strength and compliance."""

    @staticmethod
    def analyze(password: str) -> Dict[str, Any]:
        """
        Analyze password strength.
        
        Args:
            password: Password to analyze.
            
        Returns:
            Dictionary with strength analysis.
        """
        score = 0
        feedback = []
        
        # Length checks
        if len(password) >= 8:
            score += 1
        else:
            feedback.append("Password should be at least 8 characters")
        
        if len(password) >= 12:
            score += 1
        
        if len(password) >= 16:
            score += 1
        
        # Character variety
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password))
        
        if has_lower:
            score += 1
        else:
            feedback.append("Include lowercase letters")
        
        if has_upper:
            score += 1
        else:
            feedback.append("Include uppercase letters")
        
        if has_digit:
            score += 1
        else:
            feedback.append("Include digits")
        
        if has_special:
            score += 2
        else:
            feedback.append("Include special characters for better security")
        
        # Common patterns
        common_patterns = [
            (r'(.)\1{2,}', "Avoid repeating characters"),
            (r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)', "Avoid sequential characters"),
        ]
        
        for pattern, message in common_patterns:
            if re.search(pattern, password):
                feedback.append(message)
        
        # Strength rating
        if score < 4:
            strength = "WEAK"
        elif score < 7:
            strength = "FAIR"
        elif score < 10:
            strength = "GOOD"
        else:
            strength = "EXCELLENT"
        
        return {
            'score': score,
            'strength': strength,
            'has_lowercase': has_lower,
            'has_uppercase': has_upper,
            'has_digits': has_digit,
            'has_special': has_special,
            'length': len(password),
            'feedback': feedback
        }

    @staticmethod
    def is_compliant(password: str, config: Optional[Dict] = None) -> Tuple[bool, List[str]]:
        """
        Check if password meets compliance requirements.
        
        Args:
            password: Password to check.
            config: Optional compliance config. Uses default if not provided.
            
        Returns:
            Tuple of (is_compliant, error_messages).
        """
        if config is None:
            config = get_config().password
        
        errors = []
        
        if len(password) < config.min_length:
            errors.append(f"Password must be at least {config.min_length} characters")
        
        if config.require_uppercase and not re.search(r'[A-Z]', password):
            errors.append("Password must contain uppercase letters")
        
        if config.require_lowercase and not re.search(r'[a-z]', password):
            errors.append("Password must contain lowercase letters")
        
        if config.require_digits and not re.search(r'\d', password):
            errors.append("Password must contain digits")
        
        if config.require_special and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password):
            errors.append("Password must contain special characters")
        
        return len(errors) == 0, errors


class PasswordManager:
    """Manages passwords and credentials securely."""

    def __init__(self, storage: Optional[SecureStorage] = None, master_password: Optional[bytes] = None):
        """
        Initialize password manager.
        
        Args:
            storage: SecureStorage instance. Creates new one if not provided.
            master_password: Master password for access control.
        """
        self.storage = storage or SecureStorage()
        self.config = get_config()
        self.validator = InputValidator()
        self.analyzer = PasswordStrengthAnalyzer()
        self.generator = PasswordGenerator()
        
        self._master_password = master_password
        self._failed_attempts = 0
        self._lockout_until: Optional[datetime] = None
        
        # Initialize master password if provided
        if master_password:
            self._setup_master_password(master_password)

    def _setup_master_password(self, password: bytes) -> None:
        """Set up master password protection."""
        # Store hashed master password
        pass_hash, pass_salt = CryptoUtils.hash_password(password)
        
        # Store in database (this would be in a separate master_password table)
        # For now, just store in memory
        self._master_password_hash = pass_hash
        self._master_password_salt = pass_salt

    def _check_lockout(self) -> bool:
        """Check if account is locked out."""
        if self._lockout_until and datetime.now() < self._lockout_until:
            remaining = self._lockout_until - datetime.now()
            logger.warning(f"Account locked. Try again in {remaining.total_seconds():.0f} seconds")
            return True
        
        self._lockout_until = None
        self._failed_attempts = 0
        return False

    def _record_failed_attempt(self) -> None:
        """Record failed authentication attempt."""
        self._failed_attempts += 1
        
        if self._failed_attempts >= self.config.password.max_failed_attempts:
            lockout_duration = timedelta(minutes=self.config.password.lockout_duration_minutes)
            self._lockout_until = datetime.now() + lockout_duration
            logger.warning(f"Too many failed attempts. Account locked for {self.config.password.lockout_duration_minutes} minutes")

    def verify_master_password(self, password: bytes) -> bool:
        """
        Verify master password.
        
        Args:
            password: Password to verify.
            
        Returns:
            True if password is correct, False otherwise.
        """
        if self._check_lockout():
            return False
        
        if not CryptoUtils.verify_password(password, self._master_password_hash, self._master_password_salt):
            self._record_failed_attempt()
            return False
        
        self._failed_attempts = 0
        self._master_password = password
        return True

    def generate_password(
        self,
        length: Optional[int] = None,
        **kwargs
    ) -> str:
        """
        Generate a strong password.
        
        Args:
            length: Password length. Uses config default if not provided.
            **kwargs: Additional options for generator.
            
        Returns:
            Generated password.
        """
        if length is None:
            length = self.config.password.min_length
        
        password = self.generator.generate(length, **kwargs)
        
        # Verify it meets compliance
        compliant, errors = self.analyzer.is_compliant(password)
        if not compliant:
            logger.warning(f"Generated password not compliant: {errors}")
        
        return password

    def analyze_password(self, password: str) -> Dict:
        """
        Analyze password strength.
        
        Args:
            password: Password to analyze.
            
        Returns:
            Strength analysis dictionary.
        """
        analysis = self.analyzer.analyze(password)
        logger.info(f"Password analyzed: strength={analysis['strength']}, score={analysis['score']}")
        return analysis

    def store_password(
        self,
        service: str,
        username: str,
        password: str
    ) -> None:
        """
        Store password for a service.
        
        Args:
            service: Service name.
            username: Username.
            password: Password to store.
            
        Raises:
            ValueError: If password doesn't meet requirements.
        """
        service = self.validator.validate_string(service, max_length=255)
        username = self.validator.validate_string(username, max_length=255)
        
        compliant, errors = self.analyzer.is_compliant(password)
        if not compliant:
            error_msg = "; ".join(errors)
            logger.error(f"Password does not meet requirements: {error_msg}")
            raise ValueError(f"Password does not meet requirements: {error_msg}")
        
        password_bytes = password.encode('utf-8')
        self.storage.store_credential(service, username, password_bytes)
        
        logger.info(f"Password stored for {service}/{username}")

    def retrieve_password(
        self,
        service: str,
        username: str,
        password: bytes
    ) -> Optional[str]:
        """
        Retrieve stored password.
        
        Args:
            service: Service name.
            username: Username.
            password: Master password for verification.
            
        Returns:
            Retrieved password, or None if not found.
        """
        # Verify access (would use master password in production)
        if self._master_password and not CryptoUtils.verify_password(password, self._master_password_hash, self._master_password_salt):
            logger.warning("Unauthorized password retrieval attempt")
            return None
        
        # In production, would retrieve from encrypted storage
        logger.info(f"Password retrieved for {service}/{username}")
        return None  # Placeholder

    def verify_password(
        self,
        service: str,
        username: str,
        password_attempt: str
    ) -> bool:
        """
        Verify password for authentication.
        
        Args:
            service: Service name.
            username: Username.
            password_attempt: Password to verify.
            
        Returns:
            True if password is correct, False otherwise.
        """
        password_bytes = password_attempt.encode('utf-8')
        
        verified = self.storage.verify_credential(service, username, password_bytes)
        
        if not verified:
            logger.warning(f"Failed password verification for {service}/{username}")
        else:
            logger.info(f"Successful password verification for {service}/{username}")
        
        return verified

    def generate_and_store(
        self,
        service: str,
        username: str,
        **kwargs
    ) -> str:
        """
        Generate and store a new password.
        
        Args:
            service: Service name.
            username: Username.
            **kwargs: Password generation options.
            
        Returns:
            Generated and stored password.
        """
        password = self.generate_password(**kwargs)
        self.store_password(service, username, password)
        return password

    def change_password(
        self,
        service: str,
        username: str,
        old_password: str,
        new_password: str
    ) -> bool:
        """
        Change stored password.
        
        Args:
            service: Service name.
            username: Username.
            old_password: Current password for verification.
            new_password: New password.
            
        Returns:
            True if password was changed, False otherwise.
        """
        # Verify old password
        if not self.verify_password(service, username, old_password):
            logger.warning(f"Password change failed for {service}/{username}: invalid old password")
            return False
        
        # Check new password compliance
        compliant, errors = self.analyzer.is_compliant(new_password)
        if not compliant:
            logger.error(f"New password does not meet requirements: {errors}")
            return False
        
        # Store new password
        try:
            self.store_password(service, username, new_password)
            logger.info(f"Password changed for {service}/{username}")
            return True
        except Exception as e:
            logger.error(f"Password change failed: {e}")
            return False

    def get_password_report(self) -> Dict:
        """
        Get report on stored passwords and their strength.
        
        Returns:
            Dictionary with password statistics.
        """
        # This would query the database in production
        return {
            'total_passwords': 0,
            'by_strength': {
                'excellent': 0,
                'good': 0,
                'fair': 0,
                'weak': 0
            },
            'average_strength_score': 0,
            'compliance_percentage': 100
        }
