"""
Security Policies & Risk Management.
Implements session management, access control, and security policies.
"""

from typing import Optional, Dict, Any
from datetime import datetime, timedelta
import sqlite3
from pathlib import Path
import time
from .config import get_config
from .logger import get_logger

logger = get_logger('security_policies')


class SessionManager:
    """Manages secure sessions with timeout and access control."""

    def __init__(self, session_timeout_minutes: Optional[int] = None):
        """
        Initialize session manager.
        
        Args:
            session_timeout_minutes: Session timeout in minutes.
        """
        config = get_config()
        self.session_timeout = timedelta(
            minutes=session_timeout_minutes or config.password.session_timeout_minutes
        )
        
        self.sessions: Dict[str, Dict[str, Any]] = {}

    def create_session(
        self,
        user_id: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Create a new session.
        
        Args:
            user_id: User identifier.
            metadata: Optional session metadata.
            
        Returns:
            Session token.
        """
        import secrets
        
        session_token = secrets.token_urlsafe(32)
        
        self.sessions[session_token] = {
            'user_id': user_id,
            'created_at': datetime.now(),
            'last_activity': datetime.now(),
            'metadata': metadata or {},
            'is_active': True
        }
        
        logger.info(f"Session created for user: {user_id}")
        return session_token

    def validate_session(self, session_token: str) -> bool:
        """
        Validate and refresh session.
        
        Args:
            session_token: Session token to validate.
            
        Returns:
            True if session is valid, False otherwise.
        """
        if session_token not in self.sessions:
            logger.warning(f"Invalid session token: {session_token}")
            return False
        
        session = self.sessions[session_token]
        
        if not session['is_active']:
            logger.warning(f"Inactive session: {session_token}")
            return False
        
        # Check timeout
        elapsed = datetime.now() - session['last_activity']
        if elapsed > self.session_timeout:
            self.destroy_session(session_token)
            logger.warning(f"Session timeout: {session_token}")
            return False
        
        # Update activity
        session['last_activity'] = datetime.now()
        return True

    def destroy_session(self, session_token: str) -> None:
        """
        Destroy a session.
        
        Args:
            session_token: Session token to destroy.
        """
        if session_token in self.sessions:
            session = self.sessions.pop(session_token)
            logger.info(f"Session destroyed for user: {session['user_id']}")

    def get_session_info(self, session_token: str) -> Optional[Dict[str, Any]]:
        """
        Get session information.
        
        Args:
            session_token: Session token.
            
        Returns:
            Session information, or None if invalid.
        """
        if self.validate_session(session_token):
            session = self.sessions[session_token]
            return {
                'user_id': session['user_id'],
                'created_at': session['created_at'].isoformat(),
                'last_activity': session['last_activity'].isoformat(),
                'age_seconds': (datetime.now() - session['created_at']).total_seconds(),
                'metadata': session['metadata']
            }
        return None


class AccessControl:
    """Implements access control and authorization."""

    def __init__(self):
        """Initialize access control."""
        self.permissions: Dict[str, set] = {}
        self.roles: Dict[str, set] = {}

    def create_role(self, role_name: str, permissions: set) -> None:
        """
        Create a role with permissions.
        
        Args:
            role_name: Role name.
            permissions: Set of permission names.
        """
        self.roles[role_name] = permissions
        logger.info(f"Role created: {role_name}")

    def assign_role(self, user_id: str, role_name: str) -> None:
        """
        Assign role to user.
        
        Args:
            user_id: User identifier.
            role_name: Role name.
        """
        if role_name not in self.roles:
            raise ValueError(f"Role not found: {role_name}")
        
        if user_id not in self.permissions:
            self.permissions[user_id] = set()
        
        self.permissions[user_id].update(self.roles[role_name])
        logger.info(f"Role {role_name} assigned to user {user_id}")

    def has_permission(self, user_id: str, permission: str) -> bool:
        """
        Check if user has permission.
        
        Args:
            user_id: User identifier.
            permission: Permission name.
            
        Returns:
            True if user has permission, False otherwise.
        """
        return user_id in self.permissions and permission in self.permissions[user_id]

    def require_permission(self, user_id: str, permission: str) -> None:
        """
        Require permission or raise error.
        
        Args:
            user_id: User identifier.
            permission: Permission name.
            
        Raises:
            PermissionError: If user lacks permission.
        """
        if not self.has_permission(user_id, permission):
            logger.warning(f"Access denied for user {user_id}: {permission}")
            raise PermissionError(f"User {user_id} lacks permission: {permission}")


class SecurityPolicies:
    """Implements security policies and risk management."""

    def __init__(self):
        """Initialize security policies."""
        self.config = get_config()
        self.session_manager = SessionManager()
        self.access_control = AccessControl()
        self._failed_attempts: Dict[str, int] = {}
        self._lockout_until: Dict[str, datetime] = {}

    def record_login_attempt(self, user_id: str, success: bool) -> bool:
        """
        Record login attempt and check lockout status.
        
        Args:
            user_id: User identifier.
            success: Whether login was successful.
            
        Returns:
            True if login is allowed, False if account is locked.
        """
        # Check if currently locked
        if user_id in self._lockout_until:
            if datetime.now() < self._lockout_until[user_id]:
                remaining = self._lockout_until[user_id] - datetime.now()
                logger.warning(
                    f"Account locked for {user_id}: {remaining.total_seconds():.0f}s remaining"
                )
                return False
            else:
                # Lock expired
                del self._lockout_until[user_id]
                if user_id in self._failed_attempts:
                    del self._failed_attempts[user_id]
        
        if success:
            # Reset failed attempts on successful login
            if user_id in self._failed_attempts:
                del self._failed_attempts[user_id]
            logger.info(f"Successful login: {user_id}")
            return True
        else:
            # Record failed attempt
            self._failed_attempts[user_id] = self._failed_attempts.get(user_id, 0) + 1
            attempts = self._failed_attempts[user_id]
            max_attempts = self.config.password.max_failed_attempts
            
            if attempts >= max_attempts:
                # Lock account
                lockout_duration = timedelta(
                    minutes=self.config.password.lockout_duration_minutes
                )
                self._lockout_until[user_id] = datetime.now() + lockout_duration
                logger.warning(
                    f"Account locked for {user_id}: {max_attempts} failed attempts"
                )
                return False
            
            logger.warning(f"Failed login attempt for {user_id}: {attempts}/{max_attempts}")
            return True

    def validate_operation(
        self,
        operation: str,
        resource: str,
        user_id: str
    ) -> bool:
        """
        Validate if operation is allowed on resource.
        
        Args:
            operation: Operation type (read, write, delete, execute).
            resource: Resource identifier.
            user_id: User identifier.
            
        Returns:
            True if operation is allowed, False otherwise.
        """
        # Check permissions based on operation
        permission_map = {
            'read': 'read_sensitive',
            'write': 'write_sensitive',
            'delete': 'delete_data',
            'execute': 'execute_operations'
        }
        
        required_permission = permission_map.get(operation.lower(), 'default_access')
        
        if self.access_control.has_permission(user_id, required_permission):
            logger.info(f"Operation allowed: {user_id} - {operation} on {resource}")
            return True
        
        logger.warning(f"Operation denied: {user_id} - {operation} on {resource}")
        return False

    def enforce_password_policy(self, password: str) -> tuple:
        """
        Enforce password policy.
        
        Args:
            password: Password to validate.
            
        Returns:
            Tuple of (is_valid, error_message).
        """
        config = self.config.password
        errors = []
        
        if len(password) < config.min_length:
            errors.append(f"Password must be at least {config.min_length} characters")
        
        import re
        
        if config.require_uppercase and not re.search(r'[A-Z]', password):
            errors.append("Password must contain uppercase letters")
        
        if config.require_lowercase and not re.search(r'[a-z]', password):
            errors.append("Password must contain lowercase letters")
        
        if config.require_digits and not re.search(r'\d', password):
            errors.append("Password must contain digits")
        
        if config.require_special and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password):
            errors.append("Password must contain special characters")
        
        if errors:
            logger.warning(f"Password policy violation: {'; '.join(errors)}")
            return False, "; ".join(errors)
        
        return True, ""

    def audit_log_event(
        self,
        event_type: str,
        user_id: str,
        resource: str,
        action: str,
        success: bool,
        details: Optional[str] = None
    ) -> None:
        """
        Log security event for audit trail.
        
        Args:
            event_type: Type of event (login, access, modification, etc.).
            user_id: User identifier.
            resource: Resource identifier.
            action: Action performed.
            success: Whether action was successful.
            details: Optional additional details.
        """
        log_message = (
            f"AUDIT: {event_type} | User: {user_id} | "
            f"Resource: {resource} | Action: {action} | "
            f"Success: {success}"
        )
        
        if details:
            log_message += f" | Details: {details}"
        
        if success:
            logger.info(log_message)
        else:
            logger.warning(log_message)

    def generate_security_report(self) -> Dict[str, Any]:
        """
        Generate security policy report.
        
        Returns:
            Dictionary with security statistics.
        """
        return {
            'timestamp': datetime.now().isoformat(),
            'active_sessions': len(self.session_manager.sessions),
            'locked_accounts': len(self._lockout_until),
            'failed_login_tracking': len(self._failed_attempts),
            'password_policy': {
                'min_length': self.config.password.min_length,
                'require_uppercase': self.config.password.require_uppercase,
                'require_lowercase': self.config.password.require_lowercase,
                'require_digits': self.config.password.require_digits,
                'require_special': self.config.password.require_special,
                'max_failed_attempts': self.config.password.max_failed_attempts,
                'lockout_duration_minutes': self.config.password.lockout_duration_minutes,
                'session_timeout_minutes': self.config.password.session_timeout_minutes
            }
        }
