FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv

# Exact versions the test suite passed with; cached unless the lock file changes.
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock

COPY app ./app

RUN useradd --system --no-create-home crucible
USER crucible

EXPOSE 8000

# One worker on purpose: run queue, rate pacing, and event streams live in this process.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
