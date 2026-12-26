FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/src:/app

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
       libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-backend.txt .

RUN python -m pip install --upgrade "setuptools>=78.1.1"

RUN python -m pip install \
    -r requirements-backend.txt

RUN groupadd --system phishguard \
    && useradd --system \
       --gid phishguard \
       --create-home phishguard

COPY --chown=phishguard:phishguard backend/ ./backend/
COPY --chown=phishguard:phishguard src/ ./src/
COPY --chown=phishguard:phishguard start-backend.sh .

RUN chmod 750 start-backend.sh \
    && mkdir -p /app/data \
    && chown phishguard:phishguard /app/data \
    && chmod 700 /app/data

# Remove unnecessary runtime package installer
RUN python -m pip check && python -m pip uninstall -y pip

USER phishguard

EXPOSE 8000

CMD ["bash", "start-backend.sh"]
