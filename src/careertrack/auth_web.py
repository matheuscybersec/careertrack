"""Minimal auth UI; private blueprint enforces verified session by default."""

import logging
from urllib.parse import urlsplit

from flask import Blueprint, g, jsonify, make_response, redirect, render_template, request

from .auth_provider import AuthUnavailable, JWTVerifier, SupabaseProvider
from .auth_sessions import AuthSessions, CSRFDenied, RateLimited, SecurityStore
from .identity import IdentityDenied
from .models import AppUser, UserPreference

FLOW_COOKIE = "ct_login"
SID_COOKIE = "ct_session"


def install_auth(app, database, *, provider=None, verifier=None):
    config = app.config
    for name in ("httpx", "httpcore", "supabase_auth", "werkzeug"):
        logger = logging.getLogger(name)
        logger.handlers = [logging.NullHandler()]
        logger.propagate = False
    store = SecurityStore(
        config["SESSION_DATABASE_URL"], config["SESSION_ENCRYPTION_KEYS"], config["SECRET_KEY"]
    )
    store.check_role()
    database.check_runtime_role()
    provider = provider or SupabaseProvider(
        config["SUPABASE_URL"], config["SUPABASE_PUBLISHABLE_KEY"], config["AUTH_CALLBACK_URL"]
    )
    verifier = verifier or JWTVerifier(
        config["AUTH_ISSUER"], config["AUTH_AUDIENCE"], config["AUTH_JWKS_URL"]
    )
    sessions = AuthSessions(store, database, provider, verifier, config["AUTH_ISSUER"])
    app.extensions["careertrack_auth"] = sessions
    public = Blueprint("auth", __name__)
    private = Blueprint("private", __name__)

    from .domain import CLASSIFICATIONS, EMPLOYMENT_TYPES, LEVELS, STATUSES, WORK_MODES

    def ui_context(page):
        titles = {
            "overview": "Visão geral",
            "applications": "Candidaturas",
            "analytics": "Análises",
            "settings": "Configurações",
            "account": "Minha conta",
        }
        return dict(
            page=page,
            title=titles[page],
            statuses=STATUSES,
            subtitle="Organize suas oportunidades. Avance no seu ritmo.",
            optional_domains=[
                ("level", "Nível", LEVELS),
                ("classification", "Prioridade", CLASSIFICATIONS),
                ("work_mode", "Modalidade", WORK_MODES),
                ("employment_type", "Contratação", EMPLOYMENT_TYPES),
            ],
        )

    @private.get("/applications")
    @private.get("/analytics")
    @private.get("/settings")
    @private.get("/account")
    def workspace():
        return render_template(
            "workspace.html", active=True, csrf=g.auth_csrf, **ui_context(request.path[1:])
        )

    def cookie(response, name, value, max_age):
        response.set_cookie(
            name,
            value,
            max_age=max_age,
            httponly=True,
            secure=config["SESSION_COOKIE_SECURE"],
            samesite="Lax",
            path="/",
        )

    def client_key():
        # No forwarded header trust; loopback demo has no proxy.
        return request.remote_addr or "unknown"

    def require_origin():
        origin = request.headers.get("Origin")
        if origin == config["AUTH_ORIGIN"]:
            return
        # Fetch Metadata is browser-controlled. A matching CSRF secret is still
        # required by start/logout; never allow an explicit foreign Origin.
        if origin in {None, "null"} and request.headers.get("Sec-Fetch-Site") == "same-origin":
            return
        raise CSRFDenied()

    @private.before_request
    def verified_session():
        context, csrf = sessions.resolve(request.cookies.get(SID_COOKIE))
        g.auth_context, g.auth_csrf = context, csrf

    @public.get("/")
    def home():
        active = False
        csrf = None
        if request.cookies.get(SID_COOKIE):
            try:
                context, csrf = sessions.resolve(request.cookies.get(SID_COOKIE))
                with sessions.authorization.transaction(context) as scope:
                    scope.get(UserPreference, context.user_id)
                active = True
            except IdentityDenied:
                pass
        if not active:
            handle, csrf = store.prepare(client_key())
        response = make_response(
            render_template("workspace.html", active=active, csrf=csrf, **ui_context("overview"))
        )
        if not active:
            cookie(response, FLOW_COOKIE, handle, 600)
            response.delete_cookie(SID_COOKIE, path="/")
        return response

    @public.post("/auth/login")
    def login():
        require_origin()
        if request.args or set(request.form) != {"csrf"}:
            raise IdentityDenied()  # No open redirects or browser-selected owner.
        target = store.start(
            request.cookies.get(FLOW_COOKIE), request.form.get("csrf"), provider, client_key()
        )
        parsed = urlsplit(target)
        if (
            parsed.scheme + "://" + parsed.netloc != config["SUPABASE_URL"]
            or parsed.path != "/auth/v1/authorize"
        ):
            raise IdentityDenied()
        return redirect(target, code=303)

    @public.get("/auth/callback")
    def callback():
        try:
            if any(len(request.args.getlist(name)) != 1 for name in request.args) or set(
                request.args
            ) - {"code", "error", "error_code", "error_description"}:
                raise IdentityDenied()
            sid = sessions.callback(
                request.cookies.get(FLOW_COOKIE),
                request.args.get("code"),
                client_key(),
                error="error" in request.args,
                previous_sid=request.cookies.get(SID_COOKIE),
            )
            response = redirect("/", code=303)
            cookie(response, SID_COOKIE, sid, 28800)
        except (IdentityDenied, AuthUnavailable):
            # Never reflect provider errors, code, tokens or exception details.
            response = redirect("/auth/error", code=303)
        response.delete_cookie(FLOW_COOKIE, path="/")
        return response

    @public.get("/auth/error")
    def auth_error():
        return (
            '<!doctype html><html lang="pt-BR"><meta charset="utf-8">'
            "<title>Autenticação</title><p>Não foi possível autenticar.</p>"
            '<a href="/">Iniciar novo login</a></html>'
        ), 400

    @private.get("/auth/status")
    @private.get("/auth/profile")
    def status():
        context = g.auth_context
        with sessions.authorization.transaction(context) as scope:
            profile = scope.get(AppUser, context.user_id)
            scope.get(UserPreference, context.user_id)
        return jsonify(
            authenticated=True,
            profile_active=profile.state == "active",
            preferences_ready=True,
            authorization="own_profile_verified",
            csrf=g.auth_csrf,
            idle_minutes=30,
            absolute_hours=8,
        )

    @public.post("/auth/logout")
    def logout():
        require_origin()
        if request.args or set(request.form) != {"csrf"}:
            raise CSRFDenied()
        store.rate("logout", client_key(), 30)
        sessions.logout(request.cookies.get(SID_COOKIE), request.form.get("csrf"))
        response = redirect("/", code=303)
        response.delete_cookie(SID_COOKIE, path="/")
        response.delete_cookie(FLOW_COOKIE, path="/")
        return response

    @app.errorhandler(IdentityDenied)
    def denied(error):
        response = jsonify(error="Autenticação não autorizada.")
        response.status_code = 401
        response.delete_cookie(SID_COOKIE, path="/")
        return response

    @app.errorhandler(CSRFDenied)
    def csrf_denied(error):
        return jsonify(error="Operação não autorizada."), 403

    @app.errorhandler(RateLimited)
    def rate_denied(error):
        return jsonify(error="Tente novamente mais tarde."), 429, {"Retry-After": "600"}

    @app.errorhandler(AuthUnavailable)
    def unavailable(error):
        return jsonify(error="Autenticação temporariamente indisponível."), 503

    from .application_web import install

    install(private, sessions, require_origin)
    from .campaign_web import install as install_campaign

    install_campaign(private, sessions, require_origin)
    app.register_blueprint(public)
    app.register_blueprint(private)
    return sessions
