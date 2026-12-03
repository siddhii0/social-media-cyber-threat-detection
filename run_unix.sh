#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

echo "[1/6] Checking uv package manager..."
if ! command -v uv >/dev/null 2>&1; then
  echo "Installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

echo "[2/6] Checking Python 3.11..."
uv python find 3.11 >/dev/null 2>&1 || uv python install 3.11

echo "[3/6] Checking virtual environment and dependencies..."
[ -x .venv/bin/python ] || uv venv --python 3.11 .venv
if ! .venv/bin/python -c "import importlib.util, sys; pkgs=('streamlit','transformers','torch','reportlab','tldextract','fastapi','PIL','pytesseract','pytest','httpx'); sys.exit(0 if all(importlib.util.find_spec(p) for p in pkgs) else 1)" >/dev/null 2>&1; then
  uv pip install --python .venv/bin/python -r requirements.txt
fi

echo "[4/6] Checking Tesseract OCR..."
if ! command -v tesseract >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    brew install tesseract || echo "Note: Could not auto-install tesseract; continuing without OCR."
  elif command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
    sudo apt-get update -qq && sudo apt-get install -y tesseract-ocr || echo "Note: Could not auto-install tesseract-ocr; continuing without OCR."
  elif command -v dnf >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
    sudo dnf install -y tesseract || echo "Note: Could not auto-install tesseract; continuing without OCR."
  else
    echo "Note: Tesseract not found and no supported package manager detected; continuing without OCR."
  fi
fi

echo "[5/6] Checking local baseline model and evaluation metrics..."
if [ ! -f models/text_model.joblib ] || [ ! -f models/metrics.json ]; then
  .venv/bin/python scripts/train_models.py
fi

echo "[6/6] Checking Hugging Face transformer cache..."
if [ -z "${THREATLENS_MODEL_MODE:-}" ]; then
  if .venv/bin/python -c "from huggingface_hub import try_to_load_from_cache; import sys; sys.exit(0 if isinstance(try_to_load_from_cache('Horizon-Labs/phishing-scam-detector-base', 'config.json'), str) else 1)" >/dev/null 2>&1; then
    export THREATLENS_MODEL_MODE="transformer"
  elif .venv/bin/python -c "from threatlens.engine import _load_transformer; _load_transformer()" >/dev/null 2>&1; then
    export THREATLENS_MODEL_MODE="transformer"
  else
    echo "Transformer cache unavailable offline; falling back to local TF-IDF baseline mode."
    export THREATLENS_MODEL_MODE="baseline"
  fi
fi

exec .venv/bin/python -m streamlit run app.py
