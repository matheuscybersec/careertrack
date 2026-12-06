"""Authenticated controllers for F05 and existing privacy capabilities."""

import hmac

from flask import Response, g, jsonify, request

from .application_web import serial
from .applications import InvalidInput
from .auth_sessions import CSRFDenied
from .campaign import DIMENSIONS, CampaignService
from .models import AppUser
from .privacy import PrivacyDenied, PrivacyService

FILTER_NAMES = {"search", "status", "archived", "start", "end", "overdue", *DIMENSIONS}


def filters(args, *, analytics=False, extra=()):
    if args.keys() - FILTER_NAMES - set(extra):
        raise InvalidInput()
    for key in args.keys() - {"status", *DIMENSIONS}:
        if len(args.getlist(key)) > 1:
            raise InvalidInput()
    values = {"search": args.get("search", ""), "statuses": args.getlist("status")}
    for key, default in (("archived", analytics), ("overdue", False)):
        value = args.get(key, str(default).lower())
        if value not in {"true", "false"}:
            raise InvalidInput()
        values[key] = value == "true"
    for key in ("start", "end"):
        if args.get(key):
            values[key] = args[key]
    values.update({key: args.getlist(key) for key in DIMENSIONS if args.getlist(key)})
    return values


def install(private, sessions, require_origin):
    service = CampaignService(sessions.authorization)
    privacy = PrivacyService(sessions.authorization, sessions)

    def body(allowed):
        require_origin()
        if not hmac.compare_digest(
            request.headers.get("X-CSRF-Token", "").encode(), g.auth_csrf.encode()
        ):
            raise CSRFDenied()
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or data.keys() - allowed or request.args:
            raise InvalidInput()
        sessions.store.rate("campaign-write", request.remote_addr or "unknown", 30)
        return data

    @private.route("/api/preferences", methods=["GET", "PATCH"])
    def preferences():
        data = body({"goal", "timezone", "locale"}) if request.method == "PATCH" else {}
        if any(value is None for value in data.values()):
            raise InvalidInput()
        return jsonify(service.preferences(g.auth_context, **data))

    @private.get("/api/indicators")
    def indicators():
        return jsonify(
            serial(
                service.indicators(g.auth_context, filters=filters(request.args, analytics=True))
            )
        )

    @private.get("/api/next-actions")
    def next_actions():
        if set(request.args) - {"overdue"} or request.args.get("overdue", "false") not in {
            "true",
            "false",
        }:
            raise InvalidInput()
        return jsonify(
            serial(
                service.next_actions(g.auth_context, overdue=request.args.get("overdue") == "true")
            )
        )

    @private.get("/api/export.csv")
    def export_csv():
        sessions.store.rate("export", request.remote_addr or "unknown", 10)
        values = filters(request.args, extra={"mode", "order", "page"})
        mode = request.args.get("mode", "filtered")
        if mode not in {"all", "filtered"}:
            raise InvalidInput()
        return Response(
            service.export_csv(g.auth_context, filters=None if mode == "all" else values),
            content_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="careertrack-candidaturas.csv"'},
        )

    @private.get("/api/account")
    def account():
        with sessions.authorization.transaction(g.auth_context) as scope:
            profile = scope.get(AppUser, g.auth_context.user_id)
            result = {"display_name": profile.display_name, "state": profile.state}
        return jsonify(profile=result, preferences=service.preferences(g.auth_context))

    @private.get("/api/account/export")
    def portability():
        sessions.store.rate("portability", request.remote_addr or "unknown", 10)
        return jsonify(privacy.export_own(g.auth_context))

    @private.post("/api/account/revoke-sessions")
    def revoke_sessions():
        if body({"confirmed"}).get("confirmed") is not True:
            raise InvalidInput()
        sessions.revoke_owner(g.auth_context)
        response = jsonify(sessions_revoked=True)
        response.delete_cookie("ct_session", path="/")
        return response

    @private.post("/api/account/deletion")
    def deletion():
        if body({"confirmed"}).get("confirmed") is not True:
            raise InvalidInput()
        result = privacy.request_account_deletion(g.auth_context)
        response = jsonify(result)
        response.delete_cookie("ct_session", path="/")
        return response

    @private.errorhandler(PrivacyDenied)
    def reauthentication(error):
        return jsonify(
            error="Entre novamente para confirmar a exclusão (autenticação de até 5 minutos)."
        ), 403
