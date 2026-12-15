FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PORT=8080 HUB_DB=/data/hub.db
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY api ./api
COPY index.html collection.html volunteering.html connect.html neighborly-connect.html privacy.html terms.html admin.html feedback.html suggest.html trip.html record.html organize.html about.html favicon.svg hub-theme.css hub-theme.js manifest.webmanifest sw.js icon-192.png icon-512.png apple-touch-icon.png og.png ./
COPY leaflet ./leaflet
COPY fonts ./fonts
COPY vendor ./vendor
RUN useradd -u 10001 -m app && mkdir -p /data && chown app /data
USER app
EXPOSE 8080
CMD ["sh","-c","uvicorn api.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
