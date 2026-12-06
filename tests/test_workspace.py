"""Real browser/SQL with simulated Auth fixture, never a real personal login."""

import os
import shutil
import subprocess
from pathlib import Path
from threading import Thread

from test_authentication import crypto as crypto
from test_authentication import login, sid
from test_authentication import web as web
from werkzeug.serving import WSGIRequestHandler, make_server


class Silent(WSGIRequestHandler):
    def log(self, *args):
        pass


def run_browser(web, filename):
    app, auth, provider = web
    client = app.test_client()
    login(client)
    app.config["AUTH_ORIGIN"] = "http://127.0.0.1:5002"
    server = make_server("127.0.0.1", 5002, app, threaded=True, request_handler=Silent)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = os.environ.copy()
        env["F04_SYNTHETIC_COOKIE"] = sid(client)
        env["CAREERTRACK_PLAYWRIGHT_MODULE"] = env.get(
            "CAREERTRACK_PLAYWRIGHT_MODULE", str(Path("node_modules/playwright").resolve())
        )
        env["PLAYWRIGHT_BROWSERS_PATH"] = env.get(
            "PLAYWRIGHT_BROWSERS_PATH", str(Path("private/playwright").resolve())
        )
        artifact_root = Path(os.environ.get("CAREERTRACK_TEST_ARTIFACTS", ".test-artifacts"))
        env["CAREERTRACK_TEST_ARTIFACTS"] = str((artifact_root / Path(filename).stem).resolve())
        result = subprocess.run(
            [shutil.which("node"), filename],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, result.stdout + result.stderr
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_workspace_browser(web):
    run_browser(web, "tests/f04_browser.cjs")


def test_campaign_browser(web):
    run_browser(web, "tests/f05_browser.cjs")


def test_readiness_accessibility(web):
    run_browser(web, "tests/f06a_browser.cjs")
