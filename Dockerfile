# Stage 1: Build vendor-SquashFS extractor (sasquatch) from source without bloating runtime image
FROM python:3.11-slim-bookworm AS tool-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    git \
    zlib1g-dev \
    liblzma-dev \
    liblzo2-dev \
    liblz4-dev \
    libzstd-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Build GCC-12/Bookworm-compatible sasquatch fork for non-standard vendor SquashFS (DVRF, Broadcom, Linksys, D-Link)
# EXTRA_CFLAGS appends to the Makefile's flags; overriding CFLAGS would drop its -I and -D options.
RUN git clone --depth 1 https://github.com/onekey-sec/sasquatch.git /tmp/sasquatch \
    && make -C /tmp/sasquatch/squashfs-tools EXTRA_CFLAGS="-fcommon" \
    && install -m 0755 /tmp/sasquatch/squashfs-tools/sasquatch /usr/local/bin/sasquatch

# Stage 2: Hardened, unprivileged runtime image
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    TMPDIR=/tmp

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
    liblz4-1 \
    libzstd1 \
    && rm -rf /var/lib/apt/lists/*

# Copy sasquatch binary built in stage 1
COPY --from=tool-builder /usr/local/bin/sasquatch /usr/local/bin/sasquatch

# Fail the build if sasquatch is missing or has unresolved shared libraries.
# It is not executed here: `sasquatch -version` exits 1 when no image is given.
RUN test -x /usr/local/bin/sasquatch \
    && ldd /usr/local/bin/sasquatch > /tmp/sasquatch.ldd \
    && cat /tmp/sasquatch.ldd \
    && if grep -q "not found" /tmp/sasquatch.ldd; then exit 1; fi \
    && rm /tmp/sasquatch.ldd

# Create unprivileged analysis user
RUN useradd --create-home --shell /bin/bash --uid 10001 aicuxora

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir jefferson ubi_reader

# Verify all required extraction utilities are present (fail build loudly if any are missing)
RUN for tool in binwalk unsquashfs sasquatch jefferson ubireader_extract_files debugfs 7z cpio file strings; do \
    command -v "$tool" >/dev/null 2>&1 || { echo "MISSING REQUIRED TOOL: $tool" >&2; exit 1; }; \
    done

COPY . .

RUN mkdir -p /app/workspace/uploads /app/workspace/extracts     /app/samples /app/data/models \
    && chown -R aicuxora:aicuxora /app

USER aicuxora

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT:-8000}/api/health || curl -fsS http://127.0.0.1:${PORT:-8000}/health || exit 1

# FIRMSCOPE_APP=api.hosted:app starts the stateless public scanner instead of the full local API
CMD ["sh", "-c", "exec uvicorn ${FIRMSCOPE_APP:-api.main:app} --host 0.0.0.0 --port ${PORT:-8000}"]
