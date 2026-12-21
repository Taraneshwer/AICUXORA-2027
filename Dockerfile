FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

# Install core Linux firmware extraction & binary analysis tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk \
    file \
    binutils \
    squashfs-tools \
    mtd-utils \
    gzip \
    bzip2 \
    xz-utils \
    p7zip-full \
    cpio \
    tar \
    unzip \
    lzop \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir lief cryptography || true

COPY . .

RUN mkdir -p /app/workspace /app/samples /app/data

EXPOSE 8000

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
