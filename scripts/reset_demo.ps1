# MOX Enterprise Demo Reset & Launch Script (Windows PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "=== 1. Cleaning old demo data ===" -ForegroundColor Cyan
if (Test-Path "data\mox.db") { Remove-Item "data\mox.db*" -Force }
if (Test-Path "demo_target") { Remove-Item "demo_target" -Recurse -Force }

Write-Host "=== 2. Building synthetic gov-portal-legacy target (7 Planes) ===" -ForegroundColor Cyan
python -m mox make-demo

Write-Host "=== 3. Generating signed sector attestations (NCIIPC 6 Sectors) =cd CIPHER-STARTUP
powershell -ExecutionPolicy Bypass -File .\scripts\reset_demo.ps1
==" -ForegroundColor Cyan
python -m mox demo-attestations

Write-Host "=== 4. Running initial baseline scan ===" -ForegroundColor Cyan
python -m mox scan demo_target

Write-Host "=== 5. Creating default admin user (admin / Admin@1234) ===" -ForegroundColor Cyan
python -m mox create-admin --username admin --password "Admin@1234"

Write-Host "`n=== MOX Ready! Starting Local Air-Gapped Server on http://127.0.0.1:8000 ===" -ForegroundColor Green
python -m mox serve --port 8000
