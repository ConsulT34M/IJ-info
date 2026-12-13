#!/usr/bin/env bash
set -euo pipefail
cd /opt/ij-info
umask 077
export PYTHONDONTWRITEBYTECODE=1 PYTHON_DOTENV_DISABLED=1
export GUNICORN_BIND=127.0.0.1:8000 GUNICORN_FORWARDED_ALLOW_IPS=127.0.0.1

.venv/bin/python native_runtime.py ij-info
exec .venv/bin/gunicorn --config ops/gunicorn.conf.py 'app:create_app()'
