FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY stream_service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY stream_service ./stream_service
EXPOSE 8090
# SERVER_PORT is what Pterodactyl passes; PORT is the fallback for plain Docker.
CMD ["sh", "-c", "exec gunicorn --workers 1 --threads 8 --timeout 0 --bind 0.0.0.0:${SERVER_PORT:-${PORT:-8090}} stream_service.wsgi:application"]
