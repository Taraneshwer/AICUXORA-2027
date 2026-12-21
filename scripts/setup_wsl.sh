#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Linux firmware analysis dependencies (Ubuntu/WSL2)..."
sudo apt-get update
sudo apt-get install -y \
  python3 python3-venv python3-pip \
  binwalk file binutils squashfs-tools mtd-utils \
  p7zip-full cpio tar gzip bzip2 xz-utils unzip lzop

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[*] Setting up Python virtual environment in \"$REPO_ROOT/.venv\"..."
python3 -m venv "$REPO_ROOT/.venv"
# shellcheck disable=SC1091
source "$REPO_ROOT/.venv/bin/activate"

pip install --upgrade pip
pip install -r "$REPO_ROOT/requirements.txt"

echo "[*] Installing optional Linux enhancers (lief, cryptography, unblob)..."
pip install lief cryptography || echo "[!] Optional lief/cryptography install skipped."
pip install unblob || echo "[!] Optional unblob install skipped (binwalk fallback will be used)."

echo "[+] Done! Activate with: source \"$REPO_ROOT/.venv/bin/activate\""
echo "[+] Verify with: pytest -v"
