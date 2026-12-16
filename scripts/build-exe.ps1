# 在 Windows 本機打包 security-scanner.exe（需要 uv）
# 用法：在專案根目錄執行 .\scripts\build-exe.ps1
$ErrorActionPreference = "Stop"

uv run --with pyinstaller pyinstaller --onefile --name security-scanner --paths src packaging/launcher.py

Write-Host "完成：dist\security-scanner.exe"
Write-Host "測試：.\dist\security-scanner.exe sast examples\clean"
