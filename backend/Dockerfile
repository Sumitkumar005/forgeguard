FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: the agent clones repos and pushes fix branches. pytest: so the agent can run Python test suites.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates     && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY forgeguard ./forgeguard
RUN pip install ".[server]" pytest

RUN useradd --create-home --uid 10001 forgeguard && mkdir -p /data && chown forgeguard /data
USER forgeguard

# Railway/Render/Fly inject PORT and DATABASE_URL. Without DATABASE_URL a local SQLite file is used.
ENV DATABASE_URL=sqlite+aiosqlite:////data/forgeguard.db     FG_WORKDIR=/data/workspaces
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health')"
CMD ["sh", "-c", "exec uvicorn forgeguard.server.app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
