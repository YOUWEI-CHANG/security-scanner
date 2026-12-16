"""PyInstaller 打包入口：產生單一執行檔 security-scanner(.exe)。

用法（打包後）：
  security-scanner.exe sast C:\\path\\to\\project
  security-scanner.exe web
"""
import sys

from security_scanner.cli import main

if __name__ == "__main__":
    # Windows 主控台預設編碼可能是 cp950，強制 UTF-8 避免中文輸出亂碼
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    raise SystemExit(main())
