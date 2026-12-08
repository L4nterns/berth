FROM python:3.12-slim

RUN useradd --create-home --uid 10001 app && mkdir -p /data && chown app:app /data
WORKDIR /app
COPY app.py .

USER 10001
EXPOSE 8080
CMD ["python", "-u", "app.py"]
