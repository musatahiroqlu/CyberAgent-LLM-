"""Structured application logging with automatic secret redaction."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from app.core.config import settings
from app.security.redactor import redact_text


class SecretRedactionFilter(logging.Filter):
    """Filter that redacts sensitive strings from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if settings.redact_secrets:
            try:
                msg = record.getMessage()
                record.msg = redact_text(msg)
                record.args = ()
            except Exception:
                pass
        return True


def configure_logging() -> logging.Logger:
    """Configure application logger writing to stdout and workspace log file."""
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("cyberagent")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    redactor = SecretRedactionFilter()

    file_handler = RotatingFileHandler(
        settings.logs_dir / "cyberagent.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(redactor)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redactor)

    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


logger = configure_logging()
