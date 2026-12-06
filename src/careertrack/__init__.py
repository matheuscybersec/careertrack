"""Application factory; authentication is explicitly enabled by protected config."""

import os
from uuid import uuid4

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from .config import load_config
from .database import Database
from .logging_config import configure_logging


def create_app(environment=None, overrides=None):
    app = Flask(__name__)
    app.config.update(
        load_config(environment or os.getenv("CAREERTRACK_ENV", "development"), overrides)
    )
    configure_logging(app)
    database = Database(app.config["DATABASE_URL"])
    app.extensions["careertrack_db"] = database

    @app.before_request
    def request_id():
        g.correlation_id = uuid4().hex  # Never trust a client-supplied log identifier.

    @app.after_request
    def secure_response(response):
        if app.config["ENVIRONMENT"] == "production" and request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["X-Request-ID"] = g.correlation_id
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # no-referrer on a form document can produce Origin:null for its POST.
        # Keep callback/code-bearing responses private; own form page needs same-origin.
        response.headers["Referrer-Policy"] = (
            "same-origin" if request.path == "/" else "no-referrer"
        )
        form_sources = "'self'"
        if app.config["AUTH_ENABLED"]:
            # Browsers can apply form-action to POST->303 OAuth redirect chains.
            form_sources += " " + app.config["SUPABASE_URL"] + " https://github.com"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action " + form_sources
        )
        return response

    @app.get("/health/live")
    def live():
        return jsonify(status="ok", phase="F02-A")

    @app.get("/health/ready")
    def ready():
        try:
            database.check_runtime_role()
            if auth := app.extensions.get("careertrack_auth"):
                auth.store.check_role()
        except Exception:
            app.logger.error("readiness_failed")
            return jsonify(
                error="Serviço temporariamente indisponível.", correlation_id=g.correlation_id
            ), 503
        return jsonify(status="ok")

    @app.errorhandler(Exception)
    def handle_error(error):
        status = error.code if isinstance(error, HTTPException) else 500
        if status >= 500:
            app.logger.error("request_failed")
        return jsonify(
            error="Não foi possível atender à solicitação.", correlation_id=g.correlation_id
        ), status

    if app.config["AUTH_ENABLED"]:
        from .auth_web import install_auth

        install_auth(app, database)
    return app
