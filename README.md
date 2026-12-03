# ThreatLens — Hybrid Social Media Cyber Threat Detection

An offline-first academic/research application for analysing suspicious social-media messages,
screenshot text (OCR), and URLs using a hybrid NLP + lexical URL detection pipeline.

## Key Capabilities

- **Dual NLP Detection Modes**:
  - **Transformer (Default)**: `Horizon-Labs/phishing-scam-detector-base` (Apache-2.0), loaded from local cache first (`local_files_only=True`) with zero network calls after initial download.
  - **Local TF-IDF Baseline**: Word `(1,2)` + character `(3,5)` TF-IDF features with balanced Logistic Regression, trained and evaluated on a deduplicated, stratified split (`models/text_model.joblib` & `models/metrics.json`).
- **Offline URL Structural & Lexical Engine**: Uses `tldextract` with the bundled Public Suffix List (no network requests) to detect raw IP hosts, brand impersonation, punycode (`xn--`), link shorteners, high-abuse TLDs, non-HTTPS auth lures, redirect patterns, and high entropy—including URLs automatically extracted from message text.
- **Hybrid Risk Fusion**: Combines text and URL risk scores (`0–100` mapped to `Low`, `Medium`, `High`) while preventing severe single-vector threats from being masked.
- **Dashboard, History & PDF Reports**: Dark-themed Streamlit interface (`app.py`), local SQLite history (`threatlens.db`), ReportLab PDF security reports (`threatlens/reports.py`), optional Tesseract screenshot OCR, and an optional FastAPI service (`api.py`).

## Quick Start on Windows (Zero-Setup Launcher)

1. Double-click **`run_windows.bat`** (or run `.\run_windows.bat` in terminal).

`run_windows.bat` automatically checks and installs anything missing on a fresh PC:
- **`uv`** package manager (auto-installed via PowerShell if missing)
- **Python 3.11** and `.venv` with all `requirements.txt` packages
- **Tesseract OCR** (`UB-Mannheim.TesseractOCR` via `winget`, non-fatal if unavailable)
- **Local TF-IDF baseline model & evaluation metrics** (`models/text_model.joblib`, `models/metrics.json`)
- **Hugging Face transformer cache** (downloads on first run, or automatically falls back to local TF-IDF baseline if offline), then launches the Streamlit dashboard.

## Quick Start on Linux / macOS (`uv`)

```bash
chmod +x run_unix.sh
./run_unix.sh
```

## Optional FastAPI Service

```powershell
.venv\Scripts\python.exe -m uvicorn api:app --host 127.0.0.1 --port 8000
```

Interactive Swagger docs: `http://127.0.0.1:8000/docs`.

## Running Tests & Re-training

```powershell
.venv\Scripts\python.exe scripts\train_models.py
.venv\Scripts\python.exe -m pytest -v
```

## Project Structure

```text
ThreatLens_Hybrid/
├── .streamlit/config.toml     # Dark cybersecurity UI theme
├── app.py                     # Streamlit dashboard
├── api.py                     # FastAPI REST endpoints
├── threatlens/
│   ├── engine.py              # Hybrid NLP + URL fusion & caching
│   ├── url_features.py        # Offline tldextract URL analyzer
│   ├── storage.py             # SQLite persistence & summary stats
│   └── reports.py             # Styled ReportLab PDF generator
├── data/training_data.csv     # Curated multi-class dataset (EN + Hinglish)
├── models/                    # Saved baseline model & held-out metrics.json
├── scripts/train_models.py    # Stratified evaluation + model training
├── tests/                     # Automated pytest suite
├── run_windows.bat            # One-click Windows launcher
└── run_unix.sh                # Unix launcher
```

## Offline & OCR Notes

- ThreatLens never opens, fetches, or executes submitted URLs and makes no external threat-feed API calls.
- Optional screenshot OCR uses Tesseract OCR locally (`C:\Program Files\Tesseract-OCR\tesseract.exe` or on `PATH`).
