"""PyInstaller 打包入口：產生單一執行檔 security-scanner(.exe)。

用法（打包後）：
  直接雙擊 security-scanner.exe        → 開 Web 介面並自動打開瀏覽器
  security-scanner.exe sast C:\\path\\to\\project
  security-scanner.exe web
"""
import sys
import threading
import webbrowser

from security_scanner.cli import main, resolve_argv

WEB_URL = "http://127.0.0.1:8765"


if __name__ == "__main__":
    # Windows 主控台預設編碼可能是 cp950，強制 UTF-8 避免中文輸出亂碼
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    argv = resolve_argv(sys.argv[1:])
    if argv == ["web"]:
        # 雙擊啟動（或直接跑 web）：視窗要留著，瀏覽器自動打開介面
        print("安全掃描系統 Web 介面啟動中…")
        print(f"瀏覽器將自動打開 {WEB_URL}")
        print("若沒有自動打開，請手動在瀏覽器輸入上面的網址。")
        print("用完直接關閉這個視窗即可（或按 Ctrl+C）。")
        threading.Timer(1.0, webbrowser.open, args=(WEB_URL,)).start()
    raise SystemExit(main(argv))
