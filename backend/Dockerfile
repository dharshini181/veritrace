FROM python:3.12-slim
ENV VERITRACE_SAMPLES=/samples PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 VERITRACE_DATA=/data VERITRACE_COOKIE_SECURE=1 VERITRACE_TRUST_PROXY=1
WORKDIR /app
# Exact versions with hashes (generated from requirements.txt; see README "Dependencies")
COPY backend/requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY backend/ .
# demo and evaluation evidence; the app looks for it at /samples
COPY samples /samples
RUN useradd --system --uid 10001 veritrace && mkdir /data && chown veritrace /data
USER veritrace
EXPOSE 8000
# one worker: the sign-in lockout and rate limits are in SQLite so more workers are safe, but SQLite writes are serial anyway
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
