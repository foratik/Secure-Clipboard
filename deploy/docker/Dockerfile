FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY deploy/docker/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /app/requirements.lock \
    && pip check

COPY pastebin.py /app/
COPY templates /app/templates
COPY static /app/static
RUN chmod -R a=rX /app && mkdir -m 700 /state && chown 1000:1000 /state

WORKDIR /state
USER 1000:1000
