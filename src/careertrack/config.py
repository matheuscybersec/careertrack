"""Explicit environments; no database or migration URL is ever logged."""

import os
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from sqlalchemy.engine import make_url


class ConfigurationError(ValueError):
    pass


def load_config(environment, overrides=None):
    if environment not in {"development", "testing", "production"}:
        raise ConfigurationError("Ambiente inválido.")
    config = {
        "ENVIRONMENT": environment,
        "AUTH_ENABLED": os.getenv("CAREERTRACK_AUTH_ENABLED", "0") == "1",
        "SUPABASE_URL": os.getenv("CAREERTRACK_SUPABASE_URL"),
        "SUPABASE_PUBLISHABLE_KEY": os.getenv("CAREERTRACK_SUPABASE_PUBLISHABLE_KEY"),
        "AUTH_ISSUER": os.getenv("CAREERTRACK_AUTH_ISSUER"),
        "AUTH_JWKS_URL": os.getenv("CAREERTRACK_AUTH_JWKS_URL"),
        "AUTH_AUDIENCE": os.getenv("CAREERTRACK_AUTH_AUDIENCE", "authenticated"),
        "AUTH_ALGORITHM": os.getenv("CAREERTRACK_AUTH_ALGORITHM", "ES256"),
        "AUTH_CALLBACK_URL": os.getenv("CAREERTRACK_AUTH_CALLBACK_URL"),
        "SESSION_DATABASE_URL": os.getenv("CAREERTRACK_SESSION_DATABASE_URL"),
        "SESSION_ENCRYPTION_KEYS": os.getenv("CAREERTRACK_SESSION_ENCRYPTION_KEYS", ""),
        "TESTING": environment == "testing",
        "DEBUG": False,
        "SECRET_KEY": os.getenv("CAREERTRACK_SECRET_KEY"),
        "DATABASE_URL": os.getenv("CAREERTRACK_DATABASE_URL"),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SECURE": environment == "production",
        "SESSION_COOKIE_SAMESITE": "Lax",
        "MAX_CONTENT_LENGTH": 64 * 1024,
    }
    config.update(overrides or {})
    try:
        url = make_url(config["DATABASE_URL"])
    except Exception:
        raise ConfigurationError("Configure uma URL PostgreSQL válida.") from None
    if url.drivername != "postgresql+psycopg":
        raise ConfigurationError("Somente PostgreSQL/psycopg é suportado na versão 2.")
    if environment == "production":
        if (
            not isinstance(config["SECRET_KEY"], str)
            or len(config["SECRET_KEY"]) < 32
            or config["SECRET_KEY"].startswith(("REPLACE", "CHANGE_ME"))
        ):
            raise ConfigurationError("Segredo forte de produção obrigatório.")
        if config["DEBUG"] or config["TESTING"] or not config["SESSION_COOKIE_SECURE"]:
            raise ConfigurationError("Configuração insegura de produção.")
        if url.query.get("sslmode") != "verify-full" or not url.query.get("sslrootcert"):
            raise ConfigurationError("Produção requer TLS com verificação completa.")
    if not url.username or url.username in {"postgres", "ct_migrator", "service_role"}:
        raise ConfigurationError("A aplicação exige credencial de runtime restrita.")
    if config["AUTH_ENABLED"]:
        validate_auth(config, url)
    return config


def validate_auth(config, domain_url):
    try:
        base = config["SUPABASE_URL"]
        parsed = urlsplit(base)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.port not in (None, 443)
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError()
        issuer = base + "/auth/v1"
        if (
            config["AUTH_ISSUER"] != issuer
            or config["AUTH_JWKS_URL"] != issuer + "/.well-known/jwks.json"
            or config["AUTH_ALGORITHM"] != "ES256"
            or config["AUTH_AUDIENCE"] != "authenticated"
        ):
            raise ValueError()
        key = config["SUPABASE_PUBLISHABLE_KEY"]
        if not isinstance(key, str) or not key.startswith("sb_publishable_") or len(key) < 25:
            raise ValueError()
        callback = urlsplit(config["AUTH_CALLBACK_URL"])
        if (
            callback.path != "/auth/callback"
            or callback.query
            or callback.fragment
            or callback.username
            or callback.password
        ):
            raise ValueError()
        if config["ENVIRONMENT"] == "production":
            if callback.scheme != "https" or not callback.hostname:
                raise ValueError()
        elif config["AUTH_CALLBACK_URL"] != "http://127.0.0.1:5000/auth/callback":
            raise ValueError()
        config["AUTH_ORIGIN"] = callback.scheme + "://" + callback.netloc
        config["TRUSTED_HOSTS"] = [callback.hostname]
        if not isinstance(config["SECRET_KEY"], str) or len(config["SECRET_KEY"]) < 32:
            raise ValueError()
        keys = config["SESSION_ENCRYPTION_KEYS"]
        if isinstance(keys, str):
            keys = keys.split(",")
        if not keys or len(keys) > 3:
            raise ValueError()
        for value in keys:
            Fernet(value.encode())
        config["SESSION_ENCRYPTION_KEYS"] = keys
        session_url = make_url(config["SESSION_DATABASE_URL"])
        if (
            session_url.drivername != "postgresql+psycopg"
            or not session_url.username
            or session_url.username
            in {domain_url.username, "postgres", "ct_migrator", "service_role"}
        ):
            raise ValueError()
        if config["ENVIRONMENT"] == "production" and (
            session_url.query.get("sslmode") != "verify-full"
            or not session_url.query.get("sslrootcert")
        ):
            raise ValueError()
    except Exception:
        raise ConfigurationError("Configuração de autenticação inválida ou incompleta.") from None
