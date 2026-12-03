@echo off
setlocal
cd /d "%~dp0"
echo ======================================================
echo   ThreatLens - Automatic Setup ^& Windows Launcher
echo ======================================================

set "PATH=%USERPROFILE%\.local\bin;%USERPROFILE%\.cargo\bin;%PATH%"

echo [1/6] Checking uv package manager...
where uv >nul 2>nul
if not errorlevel 1 goto :uv_ready

echo       uv not found. Installing uv automatically...
powershell -NoProfile -ExecutionPolicy ByPass -Command "irm https://astral.sh/uv/install.ps1 | iex"
set "PATH=%USERPROFILE%\.local\bin;%USERPROFILE%\.cargo\bin;%PATH%"
where uv >nul 2>nul
if errorlevel 1 (
  echo ERROR: Automatic uv installation failed. Check internet connection and retry.
  goto :error
)

:uv_ready
echo [2/6] Checking Python 3.11...
uv python find 3.11 >nul 2>nul
if errorlevel 1 (
  uv python install 3.11
  if errorlevel 1 goto :error
)

echo [3/6] Checking virtual environment and Python packages...
if not exist ".venv\Scripts\python.exe" (
  uv venv --python 3.11 .venv
  if errorlevel 1 goto :error
)
.venv\Scripts\python.exe -c "import importlib.util, sys; pkgs=('streamlit','transformers','torch','reportlab','tldextract','fastapi','PIL','pytesseract','pytest','httpx'); sys.exit(0 if all(importlib.util.find_spec(p) for p in pkgs) else 1)" >nul 2>nul
if errorlevel 1 (
  echo       Installing required Python packages...
  uv pip install --python .venv\Scripts\python.exe -r requirements.txt
  if errorlevel 1 goto :error
)

echo [4/6] Checking Tesseract OCR software...
set "TESS_OK=0"
where tesseract >nul 2>nul
if not errorlevel 1 set "TESS_OK=1"
if exist "C:\Program Files\Tesseract-OCR\tesseract.exe" set "TESS_OK=1"
if exist "C:\Program Files (x86)\Tesseract-OCR\tesseract.exe" set "TESS_OK=1"
if exist "%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe" set "TESS_OK=1"
if exist "%LOCALAPPDATA%\Tesseract-OCR\tesseract.exe" set "TESS_OK=1"
if "%TESS_OK%"=="1" goto :tess_done

echo       Tesseract OCR not found. Attempting automatic install via winget...
where winget >nul 2>nul
if errorlevel 1 (
  echo       Note: winget not available. Screenshot OCR will be disabled until Tesseract is installed.
  goto :tess_done
)
winget install -e --id UB-Mannheim.TesseractOCR --accept-source-agreements --accept-package-agreements --silent
if errorlevel 1 (
  echo       Note: Could not auto-install Tesseract OCR ^(offline or cancelled^). Continuing without OCR.
) else (
  set "PATH=C:\Program Files\Tesseract-OCR;%LOCALAPPDATA%\Programs\Tesseract-OCR;%PATH%"
  echo       Tesseract OCR installed successfully.
)

:tess_done
echo [5/6] Checking local baseline model and evaluation metrics...
if exist "models\text_model.joblib" if exist "models\metrics.json" goto :models_ready
.venv\Scripts\python.exe scripts\train_models.py
if errorlevel 1 goto :error

:models_ready
echo [6/6] Checking Hugging Face transformer cache...
if not "%THREATLENS_MODEL_MODE%"=="" goto :launch
.venv\Scripts\python.exe -c "from huggingface_hub import try_to_load_from_cache; ok = isinstance(try_to_load_from_cache('Horizon-Labs/phishing-scam-detector-base', 'config.json'), str); import sys; sys.exit(0 if ok else 1)" >nul 2>nul
if not errorlevel 1 (
  set "THREATLENS_MODEL_MODE=transformer"
  goto :launch
)
echo       Downloading Hugging Face transformer model ^(first run only^)...
.venv\Scripts\python.exe -c "from threatlens.engine import _load_transformer; _load_transformer()" >nul 2>nul
if errorlevel 1 (
  echo       Transformer cache unavailable offline; falling back to local TF-IDF baseline mode.
  set "THREATLENS_MODEL_MODE=baseline"
) else (
  set "THREATLENS_MODEL_MODE=transformer"
)

:launch
echo.
echo Launching ThreatLens Dashboard ^(%THREATLENS_MODEL_MODE% mode^)...
.venv\Scripts\python.exe -m streamlit run app.py
if errorlevel 1 goto :error
goto :eof

:error
echo.
echo Setup or launch failed. Check the error message above.
pause
exit /b 1
