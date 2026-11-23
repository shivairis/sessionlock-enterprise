"""Structured JSON logging for SessionLock."""

from __future__ import annotations

import json
import logging
import sys
import time
from contextvars import ContextVar
from typing import Any, Dict, Optional

from pythonjsonlogger import jsonlogger


# Context variables for request-scoped fields
request_id_var: ContextVar[str] = ContextVar("request_id", default="")
tenant_id_var: ContextVar[str] = ContextVar("tenant_id", default="")
user_id_var: ContextVar[str] = ContextVar("user_id", default="")
session_id_var: ContextVar[str] = ContextVar("session_id", default="")


class SessionLockFormatter(jsonlogger.JsonFormatter):
    """Custom JSON formatter with context fields."""
    
    def add_fields(self, log_record: Dict, record: logging.LogRecord, message_dict: Dict):
        super().add_fields(log_record, record, message_dict)
        
        # Add context fields
        log_record["request_id"] = request_id_var.get()
        log_record["tenant_id"] = tenant_id_var.get()
        log_record["user_id"] = user_id_var.get()
        log_record["session_id"] = session_id_var.get()
        log_record["service"] = "sessionlock"
        log_record["timestamp"] = time.time()
        
        # Ensure level is uppercase
        log_record["level"] = record.levelname


def setup_logging(
    level: str = "INFO",
    json_format: bool = True,
    include_context: bool = True,
) -> logging.Logger:
    """Setup structured logging."""
    
    logger = logging.getLogger("sessionlock")
    logger.setLevel(getattr(logging, level.upper()))
    
    # Clear existing handlers
    logger.handlers.clear()
    
    handler = logging.StreamHandler(sys.stdout)
    
    if json_format:
        formatter = SessionLockFormatter(
            "%(timestamp)s %(level)s %(name)s %(message)s",
            rename_fields={"levelname": "level"},
        )
    else:
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s %(message)s"
        )
    
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    
    # Prevent propagation to root logger
    logger.propagate = False
    
    return logger


def get_logger(name: str = "sessionlock") -> logging.Logger:
    """Get logger instance."""
    return logging.getLogger(name)


def set_request_context(
    request_id: str = "",
    tenant_id: str = "",
    user_id: str = "",
    session_id: str = "",
):
    """Set request-scoped context fields."""
    if request_id:
        request_id_var.set(request_id)
    if tenant_id:
        tenant_id_var.set(tenant_id)
    if user_id:
        user_id_var.set(user_id)
    if session_id:
        session_id_var.set(session_id)


def clear_request_context():
    """Clear request-scoped context."""
    request_id_var.set("")
    tenant_id_var.set("")
    user_id_var.set("")
    session_id_var.set("")


class LoggingMixin:
    """Mixin to add structured logging to classes."""
    
    @property
    def logger(self) -> logging.Logger:
        return logging.getLogger(f"sessionlock.{self.__class__.__name__}")
    
    def log_info(self, message: str, **kwargs):
        self.logger.info(message, extra=kwargs)
    
    def log_warning(self, message: str, **kwargs):
        self.logger.warning(message, extra=kwargs)
    
    def log_error(self, message: str, **kwargs):
        self.logger.error(message, extra=kwargs)
    
    def log_debug(self, message: str, **kwargs):
        self.logger.debug(message, extra=kwargs)