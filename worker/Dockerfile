# Worker image. Distroless: no shell, no package manager, nothing for an
# attacker to pivot with if the parser is compromised.

FROM python:3.12-slim AS deps
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt

FROM gcr.io/distroless/python3-debian12:nonroot
WORKDIR /app
ENV PYTHONPATH=/deps:/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=deps /deps /deps
COPY yaris_worker.py /app/
COPY parsers /app/parsers
USER nonroot
EXPOSE 8080
# No shell in the image, so $PORT is read by the process, not expanded here.
ENTRYPOINT ["python3", "-m", "yaris_worker"]
