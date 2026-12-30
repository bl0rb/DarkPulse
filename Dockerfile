FROM python:3.14-alpine
# curl übernimmt alle Abrufe.
RUN apk add --no-cache curl ca-certificates \
 && adduser -D -H -u 10001 lagebild \
 && install -d -o lagebild -g lagebild /data \
 && install -d -m 700 -o lagebild -g lagebild /schluessel
WORKDIR /app
# Das einzige Python-Paket ist SQLite mit Verschlüsselung, festgelegt samt Prüfsummen.
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore --only-binary :all: --require-hashes -r requirements.txt
COPY . .
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    LAGEBILD_HOST=0.0.0.0 LAGEBILD_PORT=64411 LAGEBILD_DATA=/data LAGEBILD_KEY_FILE=/schluessel/datenbank.key LAGEBILD_BROWSER=0
USER lagebild
VOLUME ["/data", "/schluessel"]
EXPOSE 64411
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["curl", "-q", "-fsS", "-o", "/dev/null", "http://127.0.0.1:64411/health"]
CMD ["python", "app.py"]
