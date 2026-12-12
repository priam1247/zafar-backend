FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY stream_service/requirements.txt .
# The WSGI route is the one that matters; the ASGI packages stay installed so the
# same image can also run `uvicorn stream_service.app:app` if wanted.
RUN pip install --no-cache-dir -r requirements.txt
COPY stream_service ./stream_service
EXPOSE 8090
# Pterodactyl passes SERVER_PORT; PORT and 8090 cover plain-Docker hosts.
CMD ["sh", "-c", "exec gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:${SERVER_PORT:-${PORT:-8090}} stream_service.wsgi:application"]
