# NetScope API container. The capture engine is NOT included: on Windows/macOS
# Docker runs in a VM and cannot see host interfaces (see docs/architecture.md).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 netscope
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY alembic.ini pyproject.toml ./
COPY app ./app
COPY migrations ./migrations

RUN mkdir -p /data && chown netscope:netscope /data
USER netscope

ENV NETSCOPE_DATABASE_URL=sqlite:////data/netscope.db \
    NETSCOPE_HOST=0.0.0.0

EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app"]
