FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

# Install core Linux firmware extraction & static binary analysis tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk \
    file \
    binutils \
    squashfs-tools \
    mtd-utils \
    e2fsprogs \
    gzip \
    bzip2 \
    xz-utils \
    p7zip-full \
    cpio \
    tar \
    unzip \
    lzop \
    curl \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged analysis user
RUN useradd --create-home --shell /bin/bash --uid 10001 aicuxora

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/workspace/uploads /app/workspace/extracts /app/samples /app/data/models \
    && chown -R aicuxora:aicuxora /app

USER aicuxora

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
