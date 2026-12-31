@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONUTF8=1

if not exist .venv-paket\Scripts\python.exe (
  py -3.13 -m venv .venv-paket || goto :nopython
)
.venv-paket\Scripts\python -m pip install --disable-pip-version-check -q -r requirements-build.txt || goto :fail
.venv-paket\Scripts\python paketleme\paketle.py || goto :fail
echo.
pause
exit /b 0

:nopython
echo Python 3.13 bulunamadi. https://www.python.org/downloads/ adresinden 64-bit surumu kurun.
:fail
echo.
echo PAKET URETILMEDI. Yukaridaki hatayi okuyun.
pause
exit /b 1
