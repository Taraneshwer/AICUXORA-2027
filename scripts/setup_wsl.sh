#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Linux firmware analysis dependencies (Ubuntu/WSL2)..."
sudo apt-get update
sudo apt-get install -y \
  python3 python3-venv python3-pip \
  binwalk file binutils squashfs-tools mtd-utils e2fsprogs \
  p7zip-full cpio tar gzip bzip2 xz-utils unzip lzop libmagic1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[*] Setting up Python virtual environment in \"$REPO_ROOT/.venv\"..."
python3 -m venv "$REPO_ROOT/.venv"
# shellcheck disable=SC1091
source "$REPO_ROOT/.venv/bin/activate"

pip install --upgrade pip
pip install -r "$REPO_ROOT/requirements.txt"

echo "[*] Installing optional Linux enhancers (jefferson, ubi_reader, unblob, weasyprint)..."
pip install jefferson ubi_reader || echo "[!] Optional jffs2/ubifs Python helpers skipped."
pip install unblob || echo "[!] Optional unblob install skipped (binwalk/stdlib fallback active)."
pip install weasyprint || echo "[!] Optional WeasyPrint PDF renderer skipped (HTML print-to-PDF active)."

echo "[*] Optional vendor-SquashFS tool: to build sasquatch on Ubuntu/WSL2 run:"
echo "    sudo apt-get install -y build-essential zlib1g-dev liblzma-dev liblzo2-dev"
echo "    git clone --depth 1 https://github.com/onekey-sec/sasquatch.git /tmp/sasquatch && sudo make -C /tmp/sasquatch/squashfs-tools install"

echo "[+] Done! Activate with: source \"$REPO_ROOT/.venv/bin/activate\""
echo "[+] Verify with: pytest -q"
