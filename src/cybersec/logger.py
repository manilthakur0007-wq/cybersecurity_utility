"""
Secure logging configuration and utilities.
Implements structured logging without logging sensitive plaintext data.
"""

import logging
import logging.handlers
import os
from pathlib import Path
from typing import Optional
from .config import get_config


class SensitiveDataFilter(logging.Filter):
    """Filter to prevent sensitive data from being logged."""

    SENSITIVE_PATTERNS = [
        'password', 'key', 'secret', 'token', 'credential',
        'api_key', 'private_key', 'master_password', 'plaintext'
    ]

    def filter(self, record: logging.LogRecord) -> bool:
        """Check if record contains sensitive data."""
        message = record.getMessage().lower()
        
        for pattern in self.SENSITIVE_PATTERNS:
            if pattern in message:
                # Log that access occurred but not the data itself
                record.msg = f"[SENSITIVE DATA FILTERED] - {record.levelname}: Sensitive operation"
                record.args = ()
                break
        
        return True


def setup_logging(config_file: Optional[str] = None) -> logging.Logger:
    """
    Set up structured logging with security filters.
    
    Args:
        config_file: Optional path to configuration file.
        
    Returns:
        Configured logger instance.
    """
    config = get_config(config_file)
    log_config = config.logging_config
    
    # Create logger
    logger = logging.getLogger('cybersec')
    logger.setLevel(getattr(logging, log_config.log_level))
    
    # Add sensitive data filter
    logger.addFilter(SensitiveDataFilter())
    
    # Create formatters
    detailed_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Console logging
    if log_config.enable_console_logging:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(getattr(logging, log_config.log_level))
        console_handler.setFormatter(detailed_formatter)
        logger.addHandler(console_handler)
    
    # File logging
    if log_config.enable_file_logging:
        log_path = Path(log_config.log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        file_handler = logging.handlers.RotatingFileHandler(
            log_config.log_file,
            maxBytes=log_config.max_log_size_mb * 1024 * 1024,
            backupCount=log_config.backup_count
        )
        file_handler.setLevel(getattr(logging, log_config.log_level))
        file_handler.setFormatter(detailed_formatter)
        logger.addHandler(file_handler)
    
    return logger


def get_logger(name: str) -> logging.Logger:
    """Get or create a logger with the given name."""
    return logging.getLogger(f'cybersec.{name}')
