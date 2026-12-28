FROM python:3.14-alpine
# curl übernimmt alle Abrufe. Weitere Pakete braucht die Anwendung nicht.
RUN apk add --no-cache curl ca-certificates \
 && adduser -D -H -u 10001 lagebild \
 && install -d -o lagebild -g lagebild /data
WORKDIR /app
COPY . .
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    LAGEBILD_HOST=0.0.0.0 LAGEBILD_PORT=64411 LAGEBILD_DATA=/data LAGEBILD_BROWSER=0
USER lagebild
VOLUME /data
EXPOSE 64411
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["curl", "-q", "-fsS", "-o", "/dev/null", "http://127.0.0.1:64411/health"]
CMD ["python", "app.py"]
