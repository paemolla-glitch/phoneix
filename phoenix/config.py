"""
Configuration management module for the Bitcoin puzzle solver.
Handles all configuration settings, environment variables, and constants.
"""

import os
import json
import logging
from typing import Dict, Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class Config:
    """Configuration manager for the puzzle solver."""

    # Default configuration
    DEFAULT_CONFIG = {
        # Database settings
        'database': {
            'path': 'puzzle_solver.db',
            'backup_enabled': True,
            'backup_interval': 3600,  # 1 hour
        },

        # Search settings
        'search': {
            'checkpoint_interval': 30,  # seconds
            'checkpoint_keys': 10000,  # keys
            'batch_size': 1000,  # keys per batch
            'max_workers': 4,
        },

        # Performance settings
        'performance': {
            'enable_gpu': False,
            'gpu_platform': 0,
            'gpu_device': 0,
            'optimization_level': 2,
        },

        # Logging settings
        'logging': {
            'level': 'INFO',
            'file': 'puzzle_solver.log',
            'max_size': 10485760,  # 10 MB
            'backup_count': 5,
            'console_output': True,
        },

        # Monitoring settings
        'monitoring': {
            'enabled': True,
            'update_interval': 5,  # seconds
            'show_worker_stats': True,
            'show_performance_metrics': True,
        },

        # Recovery settings
        'recovery': {
            'auto_resume': True,
            'max_retries': 3,
            'retry_delay': 5,  # seconds
        },

        # Puzzle-specific settings
        'puzzle': {
            'verify_solutions': True,
            'save_intermediate_results': True,
            'bit_46_mask': '051bf9406af69d2b6c925795b51cf57456cf8291',
        },
    }

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_file: Optional path to JSON configuration file
        """
        self.config = self.DEFAULT_CONFIG.copy()
        self.config_file = config_file or 'phoenix_config.json'

        # Load configuration from file if it exists
        if os.path.exists(self.config_file):
            self.load_from_file(self.config_file)
        else:
            logger.info(f"Config file not found, using defaults. Creating {self.config_file}")
            self.save_to_file(self.config_file)

        # Override with environment variables
        self.load_from_env()

        logger.info("Configuration initialized")

    def load_from_file(self, config_file: str) -> bool:
        """
        Load configuration from JSON file.

        Args:
            config_file: Path to configuration file

        Returns:
            True if successful, False otherwise
        """
        try:
            with open(config_file, 'r') as f:
                file_config = json.load(f)
                self._deep_update(self.config, file_config)
            logger.info(f"Configuration loaded from {config_file}")
            return True
        except Exception as e:
            logger.error(f"Error loading configuration from {config_file}: {e}")
            return False

    def save_to_file(self, config_file: Optional[str] = None) -> bool:
        """
        Save current configuration to JSON file.

        Args:
            config_file: Optional path to configuration file

        Returns:
            True if successful, False otherwise
        """
        config_file = config_file or self.config_file
        try:
            with open(config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
            logger.info(f"Configuration saved to {config_file}")
            return True
        except Exception as e:
            logger.error(f"Error saving configuration to {config_file}: {e}")
            return False

    def load_from_env(self) -> None:
        """Load configuration from environment variables."""
        # Database settings
        if db_path := os.getenv('PUZZLE_DB_PATH'):
            self.config['database']['path'] = db_path

        # Search settings
        if max_workers := os.getenv('PUZZLE_MAX_WORKERS'):
            try:
                self.config['search']['max_workers'] = int(max_workers)
            except ValueError:
                logger.warning(f"Invalid PUZZLE_MAX_WORKERS value: {max_workers}")

        if checkpoint_interval := os.getenv('PUZZLE_CHECKPOINT_INTERVAL'):
            try:
                self.config['search']['checkpoint_interval'] = int(checkpoint_interval)
            except ValueError:
                logger.warning(f"Invalid PUZZLE_CHECKPOINT_INTERVAL value: {checkpoint_interval}")

        # Performance settings
        if enable_gpu := os.getenv('PUZZLE_ENABLE_GPU'):
            self.config['performance']['enable_gpu'] = enable_gpu.lower() in ['true', '1', 'yes']

        # Logging settings
        if log_level := os.getenv('PUZZLE_LOG_LEVEL'):
            self.config['logging']['level'] = log_level.upper()

        if log_file := os.getenv('PUZZLE_LOG_FILE'):
            self.config['logging']['file'] = log_file

        logger.info("Environment variables loaded")

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value by dot-notation key.

        Args:
            key: Configuration key in dot notation (e.g., 'database.path')
            default: Default value if key not found

        Returns:
            Configuration value or default
        """
        keys = key.split('.')
        value = self.config

        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default

        return value

    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value by dot-notation key.

        Args:
            key: Configuration key in dot notation
            value: Value to set
        """
        keys = key.split('.')
        config = self.config

        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]

        config[keys[-1]] = value
        logger.debug(f"Configuration updated: {key} = {value}")

    def _deep_update(self, base: Dict, update: Dict) -> None:
        """
        Deep update base dictionary with update dictionary.

        Args:
            base: Base dictionary to update
            update: Dictionary with updates
        """
        for key, value in update.items():
            if isinstance(value, dict) and key in base and isinstance(base[key], dict):
                self._deep_update(base[key], value)
            else:
                base[key] = value

    def validate(self) -> bool:
        """
        Validate configuration settings.

        Returns:
            True if configuration is valid, False otherwise
        """
        try:
            # Validate worker count
            max_workers = self.get('search.max_workers')
            if not isinstance(max_workers, int) or max_workers < 1:
                logger.error("Invalid max_workers: must be a positive integer")
                return False

            # Validate checkpoint settings
            checkpoint_interval = self.get('search.checkpoint_interval')
            if not isinstance(checkpoint_interval, (int, float)) or checkpoint_interval <= 0:
                logger.error("Invalid checkpoint_interval: must be a positive number")
                return False

            # Validate logging level
            log_level = self.get('logging.level')
            valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
            if log_level not in valid_levels:
                logger.error(f"Invalid log level: {log_level}. Must be one of {valid_levels}")
                return False

            logger.info("Configuration validation passed")
            return True

        except Exception as e:
            logger.error(f"Configuration validation error: {e}")
            return False

    def get_database_path(self) -> str:
        """Get database path."""
        return self.get('database.path')

    def get_max_workers(self) -> int:
        """Get maximum number of workers."""
        return self.get('search.max_workers')

    def get_checkpoint_interval(self) -> int:
        """Get checkpoint interval in seconds."""
        return self.get('search.checkpoint_interval')

    def get_checkpoint_keys(self) -> int:
        """Get checkpoint interval in keys."""
        return self.get('search.checkpoint_keys')

    def get_log_level(self) -> str:
        """Get logging level."""
        return self.get('logging.level')

    def get_log_file(self) -> str:
        """Get log file path."""
        return self.get('logging.file')

    def is_gpu_enabled(self) -> bool:
        """Check if GPU acceleration is enabled."""
        return self.get('performance.enable_gpu', False)

    def is_monitoring_enabled(self) -> bool:
        """Check if monitoring is enabled."""
        return self.get('monitoring.enabled', True)

    def get_monitoring_interval(self) -> int:
        """Get monitoring update interval."""
        return self.get('monitoring.update_interval', 5)

    def should_auto_resume(self) -> bool:
        """Check if auto-resume is enabled."""
        return self.get('recovery.auto_resume', True)

    def get_bit_46_mask(self) -> str:
        """Get bit 46 XOR mask."""
        return self.get('puzzle.bit_46_mask')

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert configuration to dictionary.

        Returns:
            Configuration dictionary
        """
        return self.config.copy()

    def __repr__(self) -> str:
        """String representation."""
        return f"Config(file={self.config_file})"

    def __str__(self) -> str:
        """String representation."""
        return json.dumps(self.config, indent=2)


# Global configuration instance
_config_instance: Optional[Config] = None


def get_config(config_file: Optional[str] = None) -> Config:
    """
    Get or create global configuration instance.

    Args:
        config_file: Optional path to configuration file

    Returns:
        Configuration instance
    """
    global _config_instance
    if _config_instance is None:
        _config_instance = Config(config_file)
    return _config_instance


def reset_config() -> None:
    """Reset global configuration instance."""
    global _config_instance
    _config_instance = None
