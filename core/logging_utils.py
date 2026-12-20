"""Logging helpers for CloudixsAI Proxy."""

import logging
import os


DEFAULT_LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"


def configure_logging(level: str | None = None) -> None:
    """Configure application logging once."""
    level_name = (level or os.getenv("CLOUDIXSAI_PROXY_LOG_LEVEL", "INFO")).upper()
    log_level = getattr(logging, level_name, logging.INFO)

    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(level=log_level, format=DEFAULT_LOG_FORMAT)
    else:
        root_logger.setLevel(log_level)


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced CloudixsAI Proxy logger."""
    if name.startswith("cloudixsai_proxy"):
        return logging.getLogger(name)
    return logging.getLogger(f"cloudixsai_proxy.{name}")
