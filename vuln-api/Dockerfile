FROM python:3.12.13-slim-bookworm AS dependencies

ENV HOME=/home/builder
WORKDIR /build
RUN groupadd --system --gid 10001 builder \
    && useradd --system --uid 10001 --gid builder --create-home --shell /usr/sbin/nologin builder \
    && mkdir -p /install \
    && chown -R 10001:10001 /build /install
COPY --chown=10001:10001 requirements.txt .
USER 10001:10001
RUN python -m pip install --no-cache-dir --prefix=/install --only-binary=:all: --require-hashes -r requirements.txt

FROM python:3.12.13-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --no-create-home --shell /usr/sbin/nologin appuser

COPY --from=dependencies /install /usr/local
COPY --chown=0:0 . .

USER 10001:10001

ENV UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
