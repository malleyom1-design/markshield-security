$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
py -3 -m pip install --upgrade pip pyinstaller
py -3 -m PyInstaller --clean --noconfirm markshield.spec
Write-Host "Built: dist\MarkShield.exe"
