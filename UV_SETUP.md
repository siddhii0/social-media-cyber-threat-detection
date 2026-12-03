# uv setup

ThreatLens uses `uv`, not the Windows `py` launcher.

Install uv in Windows PowerShell:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Close and reopen the terminal, then confirm `uv --version` works.
Double-click `run_windows.bat`; it handles Python 3.11, the virtual environment,
dependencies, model training, and app startup.
