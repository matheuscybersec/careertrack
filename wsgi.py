"""Production entrypoint. Requires explicit protected environment; no dotenv/bootstrap."""

import os

from careertrack import create_app

if (
    os.environ.get("CAREERTRACK_ENV") != "production"
    or os.environ.get("CAREERTRACK_AUTH_ENABLED") != "1"
):
    raise RuntimeError("Production environment required.")
app = create_app("production")
