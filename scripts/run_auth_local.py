"""Loopback-only homologation with private disposable LOCAL PostgreSQL. No remote SQL."""

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import sqlalchemy as sa  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from dotenv import load_dotenv  # noqa: E402
from werkzeug.serving import WSGIRequestHandler, make_server  # noqa: E402

from careertrack import create_app  # noqa: E402
from careertrack.identity import AuthContext  # noqa: E402
from careertrack.models import AppUser, IdentityBinding, UserPreference  # noqa: E402
from careertrack.roles import LOCAL_ROLES, grant_roles  # noqa: E402
from careertrack.security_models import ServerSession  # noqa: E402

LOCAL = ROOT / "private" / "auth-local"
SOCKET_ROOT = Path(tempfile.gettempdir()) / (
    "careertrack-auth-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
)


def private_config():
    path = ROOT / ".env"
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise RuntimeError("Configure .env local privado com permissão0600.")
    load_dotenv(path, override=False)


def urls():
    def url(role):
        return sa.URL.create(
            "postgresql+psycopg",
            username=role,
            database="careertrack_auth_local",
            query={"host": str(SOCKET_ROOT / "socket")},
        ).render_as_string(hide_password=False)

    return url("ct_runtime"), url("ct_session"), url("ct_migrator")


def app_instance():
    runtime, security, _ = urls()
    return create_app(
        "development",
        {"AUTH_ENABLED": True, "DATABASE_URL": runtime, "SESSION_DATABASE_URL": security},
    )


def active_pid():
    path = LOCAL / "app.pid"
    if not path.is_file():
        return None
    try:
        pid = int(path.read_text())
        proc = Path(f"/proc/{pid}")
        if proc.stat().st_uid != os.getuid() or (proc / "cwd").resolve() != ROOT:
            return None
        args = (proc / "cmdline").read_bytes().split(b"\0")
        expected = Path(__file__).resolve()
        if not any((ROOT / os.fsdecode(arg)).resolve() == expected for arg in args[1:] if arg):
            return None
        os.kill(pid, 0)
        return pid
    except (ValueError, OSError):
        return None


def verify():
    app = app_instance()
    auth = app.extensions["careertrack_auth"]
    result = {
        "human_acceptance": "pending",
        "remote_database_used": False,
        "identity_values_disclosed": False,
        "session_records_present": False,
    }
    try:
        with auth.store.database.transaction() as s:
            rows = list(s.scalars(sa.select(ServerSession)))
            result["session_records_present"] = bool(rows)
            result["all_sessions_revoked"] = bool(rows) and all(r.revoked_at for r in rows)
            result["session_used_after_callback"] = any(r.last_seen_at > r.created_at for r in rows)
            result["tokens_erased_on_revocation"] = all(
                auth.store.open(r.sealed) == {} for r in rows if r.revoked_at
            )
            verified = []
            for row in rows:
                with auth.identity.database.transaction() as domain:
                    domain.execute(
                        sa.text("SELECT set_config('app.user_id', :owner, true)"),
                        {"owner": str(row.owner_id)},
                    )
                    profile = domain.get(AppUser, row.owner_id)
                    binding = domain.get(IdentityBinding, row.owner_id)
                    preference = domain.get(UserPreference, row.owner_id)
                    verified.append(
                        bool(
                            profile
                            and profile.state == "active"
                            and binding
                            and binding.subject == row.owner_id
                            and preference
                        )
                    )
                if not row.revoked_at:
                    tokens = auth.store.open(row.sealed)
                    identity = auth.verifier.verify(tokens["access"])
                    assert identity.subject == row.owner_id
                    context = AuthContext(
                        row.owner_id,
                        identity.issuer,
                        identity.subject,
                        identity.provider_session_id,
                        identity.expires_at,
                    )
                    with auth.authorization.transaction(context):
                        pass
                    result["live_es256_and_authorization_verified"] = True
            result["profiles_bindings_preferences_valid"] = bool(rows) and all(verified)
        target = LOCAL / "verification.json"
        target.write_text(json.dumps(result, indent=2) + "\n")
        target.chmod(0o600)
        print(json.dumps(result, indent=2))
    finally:
        auth.store.database.dispose()
        app.extensions["careertrack_db"].dispose()


class PrivateRequestHandler(WSGIRequestHandler):
    # Werkzeug normally logs query strings, including callback authorization codes.
    def log(self, type, message, *args):
        pass


def run():
    os.umask(0o077)
    LOCAL.mkdir(parents=True, exist_ok=True, mode=0o700)
    LOCAL.chmod(0o700)
    lock = open(LOCAL / "runner.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    spec = importlib.util.find_spec("pgserver")
    binaries = Path(spec.origin).parent / "pginstall" / "bin"
    data, sock = LOCAL / "pgdata", SOCKET_ROOT / "socket"
    SOCKET_ROOT.mkdir(mode=0o700, exist_ok=True)
    if SOCKET_ROOT.is_symlink() or SOCKET_ROOT.stat().st_uid != os.getuid():
        raise RuntimeError("Diretório de socket privado inválido.")
    SOCKET_ROOT.chmod(0o700)
    sock.mkdir(exist_ok=True, mode=0o700)
    sock.chmod(0o700)
    ctl = [str(binaries / "pg_ctl"), "-D", str(data)]

    def execute(args):
        subprocess.run(args, check=True, capture_output=True)

    if not data.exists():
        execute(
            [
                str(binaries / "initdb"),
                "-D",
                str(data),
                "-U",
                "bootstrap",
                "--auth=trust",
                "--encoding=UTF8",
                "--locale=C.UTF-8",
            ]
        )
    started = subprocess.run(ctl + ["status"], capture_output=True).returncode != 0
    app = None
    server = None
    try:
        if started:
            execute(
                ctl
                + [
                    "-l",
                    str(LOCAL / "postgres.log"),
                    "-o",
                    f"-k {sock} -c listen_addresses='' -c timezone=UTC "
                    "-c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0 "
                    "-c log_min_error_statement=panic",
                    "-w",
                    "start",
                ]
            )
        admin_url = sa.URL.create(
            "postgresql+psycopg",
            username="bootstrap",
            database="postgres",
            query={"host": str(sock)},
        )
        admin = sa.create_engine(admin_url, isolation_level="AUTOCOMMIT", hide_parameters=True)
        try:
            with admin.connect() as c:
                for role in LOCAL_ROLES:
                    if not c.scalar(
                        sa.text("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=:role)"),
                        {"role": role},
                    ):
                        c.execute(
                            sa.text(
                                f"CREATE ROLE {role} LOGIN NOSUPERUSER NOBYPASSRLS "
                                "NOINHERIT NOCREATEDB NOCREATEROLE"
                            )
                        )
                if not c.scalar(
                    sa.text(
                        "SELECT EXISTS(SELECT 1 FROM pg_database "
                        "WHERE datname='careertrack_auth_local')"
                    )
                ):
                    c.execute(sa.text("CREATE DATABASE careertrack_auth_local OWNER ct_migrator"))
        finally:
            admin.dispose()
        _, _, migration_url = urls()
        previous = os.environ.get("CAREERTRACK_MIGRATION_URL")
        os.environ["CAREERTRACK_MIGRATION_URL"] = migration_url
        try:
            command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
        finally:
            if previous is None:
                os.environ.pop("CAREERTRACK_MIGRATION_URL", None)
            else:
                os.environ["CAREERTRACK_MIGRATION_URL"] = previous
        migrator = sa.create_engine(migration_url, hide_parameters=True)
        try:
            with migrator.begin() as c:
                grant_roles(c)
        finally:
            migrator.dispose()
        app = app_instance()
        server = make_server(
            "127.0.0.1", 5000, app, threaded=True, request_handler=PrivateRequestHandler
        )
        server.timeout = 1
        stopped = threading.Event()
        signal.signal(signal.SIGTERM, lambda *args: stopped.set())
        signal.signal(signal.SIGINT, lambda *args: stopped.set())
        (LOCAL / "app.pid").write_text(str(os.getpid()))
        print("Homologação disponível em http://127.0.0.1:5000", flush=True)
        print(
            "Primeiro login via GitHub e aceite humano ainda pendentes. Ctrl+C encerra app/PG.",
            flush=True,
        )
        while not stopped.is_set():
            server.handle_request()
    finally:
        if server:
            server.server_close()
        if app:
            app.extensions["careertrack_auth"].store.database.dispose()
            app.extensions["careertrack_db"].dispose()
        (LOCAL / "app.pid").unlink(missing_ok=True)
        if started:
            execute(ctl + ["-m", "fast", "-w", "stop"])
        lock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["start", "stop", "status", "verify"], nargs="?", default="start"
    )
    args = parser.parse_args()
    private_config()
    if args.action == "stop":
        pid = active_pid()
        if pid:
            os.kill(pid, signal.SIGTERM)
            print("Encerramento solicitado ao processo local autorizado.")
        else:
            print("Nenhum processo local identificado.")
    elif args.action == "status":
        print("Em execução." if active_pid() else "Encerrado.")
    elif args.action == "verify":
        verify()
    else:
        run()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # No exception/SQL/credential/identity dump into console.
        print(
            "Não foi possível concluir a operação local. Verifique configuração e disponibilidade.",
            file=sys.stderr,
        )
        sys.exit(1)
