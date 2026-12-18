@echo off
setlocal
cd /d %~dp0
py -3 -m pip install --upgrade pip pyinstaller
py -3 -m PyInstaller --clean --noconfirm markshield.spec
echo.
echo Built: dist\MarkShield.exe
pause
