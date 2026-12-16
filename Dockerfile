# One image for every Python service (gateway, dashboard, mock servers, demo agent).
FROM python:3.12-slim
RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH" PYTHONPATH=/app PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY core core
COPY gateway gateway
COPY dashboard dashboard
COPY mock_servers mock_servers
COPY agent agent
COPY config config
COPY scripts/gateway-entrypoint.sh scripts/gateway-entrypoint.sh
RUN useradd --uid 10001 --create-home app && mkdir -p /data && chown app /data
USER app
