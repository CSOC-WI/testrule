FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Bangkok

WORKDIR /app

# Install timezone data for accurate local schedule timestamps
RUN apt-get update && apt-get install -y --no-install-recommends tzdata \
    && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /usr/sbin/nologin appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser app.py .
COPY --chown=appuser:appuser rules_default.json .
COPY --chown=appuser:appuser rules_config.json .
COPY --chown=appuser:appuser config.json .
COPY --chown=appuser:appuser schedule_config.json .
COPY --chown=appuser:appuser test_results.json .
COPY --chown=appuser:appuser static ./static

USER appuser

EXPOSE 5050

# Single worker with multiple threads keeps in-memory test_state & scheduler consistent
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "0.0.0.0:5050", "--timeout", "120", "app:app"]
