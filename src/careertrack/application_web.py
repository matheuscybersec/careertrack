"""Provisional JSON controllers, installed on the verified private blueprint."""

import hmac
from datetime import date, datetime
from decimal import Decimal
from uuid import UUID

from flask import g, jsonify, request

from .applications import ApplicationService, DuplicateConfirmation, InvalidInput, VersionConflict
from .auth_sessions import CSRFDenied
from .authorization import ResourceUnavailable


def serial(value):
    if isinstance(value, dict):
        return {k: serial(v) for k, v in value.items()}
    if isinstance(value, list):
        return [serial(v) for v in value]
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, (UUID, Decimal)):
        return str(value)
    return value


def install(private, sessions, require_origin):
    service = ApplicationService(sessions.authorization)

    def body(allowed):
        require_origin()
        token = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(token.encode(), g.auth_csrf.encode()):
            raise CSRFDenied()
        value = request.get_json(silent=True)
        if not isinstance(value, dict) or not value.keys() <= allowed or request.args:
            raise InvalidInput()
        sessions.store.rate("business-write", request.remote_addr or "unknown", 60)
        return value

    @private.route("/api/applications", methods=["GET", "POST"])
    def collection():
        if request.method == "POST":
            data = body({"data", "confirm_duplicate"})
            return jsonify(
                serial(
                    service.create(
                        g.auth_context,
                        data.get("data"),
                        confirm_duplicate=data.get("confirm_duplicate", False),
                    )
                )
            ), 201
        from .campaign_web import filters

        values = filters(request.args, extra={"page", "order"})
        try:
            page = int(request.args.get("page", "1"))
        except ValueError:
            raise InvalidInput() from None
        return jsonify(
            serial(
                service.list(
                    g.auth_context,
                    page=page,
                    order=request.args.get("order", "application_date"),
                    descending=request.args.get("order", "application_date") == "application_date",
                    **values,
                )
            )
        )

    @private.route("/api/applications/<identifier>", methods=["GET", "PATCH", "DELETE"])
    def item(identifier):
        if request.method == "GET":
            return jsonify(serial(service.get(g.auth_context, identifier)))
        data = body({"version", "data", "confirm_duplicate", "confirmed"})
        if request.method == "DELETE":
            service.delete(
                g.auth_context,
                identifier,
                data.get("version"),
                confirmed=data.get("confirmed", False),
            )
            return "", 204
        return jsonify(
            serial(
                service.update(
                    g.auth_context,
                    identifier,
                    data.get("version"),
                    data.get("data"),
                    confirm_duplicate=data.get("confirm_duplicate", False),
                )
            )
        )

    @private.post("/api/applications/<identifier>/status")
    def change_application_status(identifier):
        data = body({"version", "status"})
        return jsonify(
            serial(
                service.change_status(
                    g.auth_context, identifier, data.get("version"), data.get("status")
                )
            )
        )

    @private.post("/api/applications/<identifier>/archive")
    def archive(identifier):
        data = body({"version", "archived"})
        return jsonify(
            serial(
                service.archive(
                    g.auth_context, identifier, data.get("version"), data.get("archived", True)
                )
            )
        )

    @private.post("/api/applications/<identifier>/milestones")
    def milestones(identifier):
        data = body({"version", "changes"})
        return jsonify(
            serial(
                service.correct_milestones(
                    g.auth_context, identifier, data.get("version"), data.get("changes")
                )
            )
        )

    @private.get("/api/applications/<identifier>/timeline")
    def timeline(identifier):
        return jsonify(serial(service.timeline(g.auth_context, identifier)))

    for exception, code, message in [
        (InvalidInput, 400, "Entrada inválida."),
        (ResourceUnavailable, 404, "Recurso não encontrado."),
        (VersionConflict, 409, "Versão desatualizada."),
        (DuplicateConfirmation, 409, "Confirme a candidatura duplicada."),
    ]:

        def handler(error, code=code, message=message):
            return jsonify(error=message), code

        private.register_error_handler(exception, handler)
