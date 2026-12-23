# Stage 1: Build vendor-SquashFS extractor (sasquatch) from source without bloating runtime image
FROM python:3.11-slim-bookworm AS tool-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
    zlib1g-dev \
    liblzma-dev \
    liblzo2-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Build GCC-12/Bookworm-compatible sasquatch fork for non-standard vendor SquashFS (DVRF, Broadcom, Linksys, D-Link)
RUN git clone --depth 1 https://github.com/onekey-sec/sasquatch.git /tmp/sasquatch \
    && make -C /tmp/sasquatch/squashfs-tools CFLAGS="-O2 -fcommon" \
    && install -m 0755 /tmp/sasquatch/squashfs-tools/sasquatch /usr/local/bin/sasquatch \
    || echo "[!] sasquatch build skipped; standard unsquashfs remains available"

# Stage 2: Hardened, unprivileged runtime image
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
    liblzo2-2 \
    && rm -rf /var/lib/apt/lists/*

# Copy sasquatch binary if built in stage 1
COPY --from=tool-builder /usr/local/bin/ /usr/local/bin/

# Create unprivileged analysis user
RUN useradd --create-home --shell /bin/bash --uid 10001 aicuxora

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir jefferson ubi_reader || true

COPY . .

RUN mkdir -p /app/workspace/uploads /app/workspace/extracts /app/samples /app/data/models \
    && chown -R aicuxora:aicuxora /app

USER aicuxora

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
