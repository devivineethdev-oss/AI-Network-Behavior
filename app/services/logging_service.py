import logging
from logging.handlers import RotatingFileHandler

from app.config import LOGS_DIR, ensure_directories


ensure_directories()


def _build_logger(name: str, filename: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(LOGS_DIR / filename, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


access_logger = _build_logger("sentinelnet.access", "access.log")
security_logger = _build_logger("sentinelnet.security", "security.log")


def log_request_event(message: str):
    access_logger.info(message)


def log_security_event(message: str):
    security_logger.info(message)
