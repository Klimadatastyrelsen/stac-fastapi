import os

from uvicorn.workers import UvicornWorker

# workers come from WEB_CONCURRENCY and trusted proxies from FORWARDED_ALLOW_IPS, both gunicorn defaults
bind = "0.0.0.0:8081"
keepalive = 65
# uvicorn's access logger is rebound to gunicorn's, which is off by default
accesslog = "-"

# recycle each worker before slow rss growth reaches the cgroup limit; jitter staggers the restarts
max_requests = int(os.environ.get("GUNICORN_MAX_REQUESTS", "10000"))
max_requests_jitter = int(os.environ.get("GUNICORN_MAX_REQUESTS_JITTER", "1000"))


class Worker(UvicornWorker):
    # the UVICORN_ROOT_PATH env binding is cli-only, so embedded uvicorn needs it passed through
    CONFIG_KWARGS = {
        **UvicornWorker.CONFIG_KWARGS,
        "root_path": os.environ.get("UVICORN_ROOT_PATH", ""),
    }


worker_class = Worker
