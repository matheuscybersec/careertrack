"""Allowlisted structured logs: never serialize messages, params or exceptions."""

import json
import logging

from flask import g, has_request_context


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(
            {
                "correlation_id": getattr(g, "correlation_id", None)
                if has_request_context()
                else None,
                "level": record.levelname,
                "event": "application_error"
                if record.levelno >= logging.ERROR
                else "application_event",
            }
        )


def configure_logging(app):
    handler = logging.StreamHandler()
    handler.setFormatter(SafeFormatter())
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.INFO)
    app.logger.propagate = False
    # SQL engine logging is not a diagnostic sink for untrusted exception text.
    logging.getLogger("sqlalchemy.engine").setLevel(logging.CRITICAL)
