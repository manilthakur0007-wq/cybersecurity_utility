"""
Configuration management for the cybersecurity utility.
Loads and validates settings from YAML/JSON configuration files.
"""

import os
import json
import yaml
import logging
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict

logger = logging.getLogger(__name__)


@dataclass
class EncryptionConfig:
    """Encryption configuration settings."""
    algorithm: str = "AES"  # AES, ChaCha20
    key_size: int = 32  # 32 bytes = 256-bit
    iv_size: int = 16
    mode: str = "GCM"  # GCM, CBC
    pbkdf2_iterations: int = 480000
    argon2_time_cost: int = 2
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 8


@dataclass
class PasswordConfig:
    """Password management configuration."""
    min_length: int = 16
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digits: bool = True
    require_special: bool = True
    max_failed_attempts: int = 5
    lockout_duration_minutes: int = 15
    session_timeout_minutes: int = 30


@dataclass
class NetworkConfig:
    """Network scanning configuration."""
    scan_timeout_seconds: int = 10
    port_range_start: int = 1
    port_range_end: int = 65535
    max_concurrent_scans: int = 100
    common_ports_only: bool = True
    enable_os_detection: bool = False


@dataclass
class StorageConfig:
    """Storage configuration."""
    database_path: str = "./data/secure_storage.db"
    backup_path: str = "./data/backups"
    enable_encryption: bool = True
    enable_compression: bool = False
    retention_days: int = 90


@dataclass
class LoggingConfig:
    """Logging configuration."""
    log_level: str = "INFO"
    log_file: str = "./logs/cybersec.log"
    enable_file_logging: bool = True
    enable_console_logging: bool = True
    max_log_size_mb: int = 10
    backup_count: int = 5
    log_sensitive_data: bool = False  # NEVER log plaintext secrets


class ConfigManager:
    """Centralized configuration management."""

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration manager.
        
        Args:
            config_file: Path to YAML/JSON configuration file.
                        If None, uses default configuration.
        """
        self.encryption = EncryptionConfig()
        self.password = PasswordConfig()
        self.network = NetworkConfig()
        self.storage = StorageConfig()
        self.logging_config = LoggingConfig()
        
        if config_file and os.path.exists(config_file):
            self.load_config(config_file)
        else:
            logger.info("Using default configuration")

    def load_config(self, config_file: str) -> None:
        """
        Load configuration from file.
        
        Args:
            config_file: Path to YAML or JSON configuration file.
            
        Raises:
            ValueError: If configuration file format is invalid.
            FileNotFoundError: If configuration file does not exist.
        """
        if not os.path.exists(config_file):
            raise FileNotFoundError(f"Configuration file not found: {config_file}")

        try:
            with open(config_file, 'r') as f:
                if config_file.endswith('.yaml') or config_file.endswith('.yml'):
                    config_data = yaml.safe_load(f)
                elif config_file.endswith('.json'):
                    config_data = json.load(f)
                else:
                    raise ValueError("Config file must be YAML or JSON")

            self._apply_config(config_data)
            logger.info(f"Configuration loaded from {config_file}")

        except (yaml.YAMLError, json.JSONDecodeError) as e:
            logger.error(f"Failed to parse configuration file: {e}")
            raise ValueError(f"Invalid configuration format: {e}")

    def _apply_config(self, config_data: Dict[str, Any]) -> None:
        """
        Apply configuration data to settings objects.
        
        Args:
            config_data: Dictionary of configuration data.
        """
        if 'encryption' in config_data:
            self.encryption = EncryptionConfig(**config_data['encryption'])
        
        if 'password' in config_data:
            self.password = PasswordConfig(**config_data['password'])
        
        if 'network' in config_data:
            self.network = NetworkConfig(**config_data['network'])
        
        if 'storage' in config_data:
            self.storage = StorageConfig(**config_data['storage'])
        
        if 'logging' in config_data:
            self.logging_config = LoggingConfig(**config_data['logging'])

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            'encryption': asdict(self.encryption),
            'password': asdict(self.password),
            'network': asdict(self.network),
            'storage': asdict(self.storage),
            'logging': asdict(self.logging_config),
        }

    def save_config(self, output_file: str, format: str = 'yaml') -> None:
        """
        Save current configuration to file.
        
        Args:
            output_file: Path to save configuration.
            format: 'yaml' or 'json'.
        """
        config_dict = self.to_dict()
        
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        
        try:
            with open(output_file, 'w') as f:
                if format.lower() == 'yaml':
                    yaml.dump(config_dict, f, default_flow_style=False)
                else:
                    json.dump(config_dict, f, indent=2)
            
            logger.info(f"Configuration saved to {output_file}")
        except Exception as e:
            logger.error(f"Failed to save configuration: {e}")
            raise


# Global configuration instance
_config: Optional[ConfigManager] = None


def get_config(config_file: Optional[str] = None) -> ConfigManager:
    """
    Get or create the global configuration instance.
    
    Args:
        config_file: Path to configuration file. Used only on first call.
        
    Returns:
        ConfigManager instance.
    """
    global _config
    if _config is None:
        _config = ConfigManager(config_file)
    return _config
