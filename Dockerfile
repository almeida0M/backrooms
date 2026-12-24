FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a dedicated non-root user and group for defense in depth.
RUN groupadd --system backrooms \
    && useradd --system --gid backrooms --no-create-home --shell /usr/sbin/nologin backrooms

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
    && mkdir -p /var/log/backrooms \
    && chown -R backrooms:backrooms /var/log/backrooms

USER backrooms

EXPOSE 2222

ENTRYPOINT ["bkrm"]
CMD ["--host", "0.0.0.0", "--port", "2222", "--log-file", "/var/log/backrooms/audit.jsonl"]
