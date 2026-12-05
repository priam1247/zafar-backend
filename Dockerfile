FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# The application never needs root privileges at runtime.
RUN addgroup --system app \
    && adduser --system --disabled-password --no-create-home --ingroup app app \
    && chown app:app /app
COPY --chown=app:app . .
USER app

# Informational only: Koyeb sets $PORT itself and routes traffic to it, and
# app.py reads that first. Without PORT (KataBump's fixed allocation) the app
# listens on 20208, so that is what this documents. EXPOSE does not bind anything.
EXPOSE 20208

CMD ["python", "app.py"]
