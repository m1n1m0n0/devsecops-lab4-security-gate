FROM python:3.12-slim

# Apply Debian security fixes the base image does not have yet (image scan extension: fixable HIGH/CRITICAL)
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

RUN useradd -u 10001 -m appuser

USER 10001

EXPOSE 8080

CMD ["python", "app/app.py"]
