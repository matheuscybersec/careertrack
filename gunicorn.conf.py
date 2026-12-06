"""Prepared only: proxy trust is explicit, query/access logs suppressed."""

import os

bind = "0.0.0.0:" + os.environ.get("PORT", "8000")
workers = 2
threads = 2
worker_class = "gthread"
timeout = 45
accesslog = "/dev/null"
# If the host overrides the destination, never format URLs, queries or headers.
access_log_format = "%(m)s %(s)s"
errorlog = "-"
capture_output = False
preload_app = False
forwarded_allow_ips = os.environ.get("CAREERTRACK_PROXY_IPS", "127.0.0.1,::1")
limit_request_line = 4094
limit_request_fields = 50
