#!/usr/bin/env bash
set -euo pipefail
cd /opt/carrier
umask 077
export PYTHONDONTWRITEBYTECODE=1 PYTHON_DOTENV_DISABLED=1
.venv/bin/python native_runtime.py carrier
exec .venv/bin/gunicorn --bind 10.30.1.10:8443 --workers 1 --threads 4 \
    --certfile /run/carrier/server.crt --keyfile /run/carrier/server.key \
    'carrier:create_carrier_app()'
