"""Exercise actual Gunicorn formatting when a host enables stdout access logs."""

import runpy
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

from gunicorn.config import Config
from gunicorn.glogging import Logger


def test_host_stdout_override_does_not_log_request_secrets(capsys):
    settings = runpy.run_path(str(Path(__file__).resolve().parents[1] / "gunicorn.conf.py"))
    config = Config()
    config.set("accesslog", "-")  # Simulate a deployment overriding the destination.
    config.set("access_log_format", settings["access_log_format"])
    logger = Logger(config)
    try:
        logger.access(
            SimpleNamespace(status="200 OK", sent=10, headers=[]),
            SimpleNamespace(headers=[("Cookie", "ct_session=synthetic-private-session")]),
            {
                "REQUEST_METHOD": "GET",
                "SERVER_PROTOCOL": "HTTP/1.1",
                "RAW_URI": "/auth/callback?code=synthetic-private-code",
                "PATH_INFO": "/auth/callback",
                "QUERY_STRING": "code=synthetic-private-code",
                "HTTP_REFERER": "https://example.invalid/?token=synthetic-private-token",
            },
            timedelta(milliseconds=10),
        )
        assert capsys.readouterr().out.strip() == "GET 200"
    finally:
        for handler in list(logger.access_log.handlers):
            logger.access_log.removeHandler(handler)
            handler.close()
