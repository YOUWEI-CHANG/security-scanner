# 使用教學

這份教學帶你從安裝開始，把四種掃描都跑過一遍。
全程只用專案內建的虛構範例，不需要準備自己的專案。

## 0. 安裝

需要 Python 3.10 以上，零外部依賴（不用 `pip install` 一堆套件）。

```bash
git clone https://github.com/YOUWEI-CHANG/security-scanner.git
cd security-scanner
```

兩種跑法，擇一即可：

```bash
# A. 免安裝（在專案根目錄）
PYTHONPATH=src python3 -m security_scanner --help

# B. 安裝成指令
pip install .
security-scanner --help
```

以下範例用 `security-scanner` 指令示範；用 A 跑法的人把
`security-scanner` 換成 `PYTHONPATH=src python3 -m security_scanner`。

## 1. 用 Web 介面（最直觀）

```bash
security-scanner web
# 安全掃描介面：http://127.0.0.1:8765（Ctrl+C 結束）
```

瀏覽器打開 http://127.0.0.1:8765，選掃描類型、按「選擇資料夾…」
用系統原生視窗挑要掃的資料夾（或直接貼路徑／網址）、按「開始掃描」，
掃描時有進度條顯示百分比，結果依嚴重程度分級列出，每項附說明與修復建議。
指令列掃描也會在終端機顯示進度條。

Windows 使用者可到 GitHub Releases 下載 `security-scanner.exe`，
免裝 Python：`.\security-scanner.exe sast C:\path\to\project` 或
`.\security-scanner.exe web` 開介面。exe 未簽章，SmartScreen 跳警告時
確認下載來源是本 repo 再選「仍要執行」。

注意：介面沒有認證，預設只綁本機 `127.0.0.1`。
不要用 `--host 0.0.0.0` 把它開到網路上，否則同網路的人也能操作。

## 2. 源碼掃描（SAST＋密鑰）

先掃內建的脆弱範例，確認規則抓得到：

```bash
security-scanner sast examples/vulnerable
```

你會看到 SQL injection、command injection 等嚴重項，附檔案與行號。
再掃乾淨範例，應該是 0 項（沒有誤報）：

```bash
security-scanner sast examples/clean
# 共 0 項發現。
```

掃自己的專案並輸出報告：

```bash
security-scanner sast ./my-project --html report.html --sarif report.sarif
```

- `report.html`：瀏覽器打開就能看的分級報告。
- `report.sarif`：SARIF 2.1.0 格式，可上傳到 GitHub Code Scanning。

排除不想掃的目錄：在專案根目錄放 `.scannerignore`，每行一個相對路徑
（例如 `examples/vulnerable/`），掃根目錄時會跳過；直接指定該目錄來掃
不受影響。想暫時連被排除的一起掃，加 `--no-ignore`。

在 CI 裡擋下高風險程式碼（有「高」以上就以 exit code 1 結束）：

```bash
security-scanner sast ./my-project --fail-on high
```

## 3. 網站弱掃（DAST）

> **只能掃自己或已取得授權的網站。** 掃外部目標必須加
> `--i-have-authorization` 明確確認，否則程式會拒絕執行。
> 本機 `localhost` 視為自有環境，可直接掃。

```bash
# 掃本機開發中的網站
security-scanner dast http://localhost:8000

# 掃自己的正式網站（先確認授權）
security-scanner dast https://your-site.example --i-have-authorization
```

檢查項目：安全標頭（CSP、HSTS、X-Frame-Options 等）、TLS 憑證與協定、
cookie 安全旗標、Server 版本洩漏。只做被動檢查，不送 exploit、不做注入測試。

## 4. 套件毒性判斷

```bash
# 離線模式：查 typosquatting 仿冒名、安裝腳本、版本異常；
# CVE 會明確標示「尚未查證」
security-scanner deps examples/vulnerable

# 連 OSV 資料庫查已知 CVE（結果寫入 .osv-cache.json 快取）
security-scanner deps ./my-project --online

# 連目前環境已安裝的 Python 套件一起查
security-scanner deps ./my-project --installed --online
```

範例裡的 `reqeusts`、`expres` 是故意寫錯的仿冒名，
`postinstall` 腳本是故意放的「下載後執行」，都會被抓出來並附依據。

## 5. 電腦健檢（唯讀）

```bash
security-scanner system ~
```

檢查垃圾文件（快取佔用、過大／過舊、重複檔案）、執行中程序
（特別標示從暫存目錄執行的程序）、監聽中 port、開機自動啟動項目。

**全部唯讀：只報告，不刪除、不結束程序。**
看到想清理的項目，請看清清單後自己手動處理。

## 6. 四合一

```bash
security-scanner all ./my-project --url https://your-site.example \
    --i-have-authorization --online --html report.html --sarif report.sarif
```

## 7. 怎麼讀報告

| 嚴重程度 | 意思 | 建議 |
| --- | --- | --- |
| 嚴重 | 可直接被利用（如 SQL injection、command injection） | 立即修 |
| 高 | 高風險（如 `eval`、硬編碼密鑰、已知 CVE） | 優先排入修復 |
| 中 | 中風險（如缺少 CSP、弱雜湊） | 排程修復 |
| 低 | 低風險（如缺少 X-Frame-Options、過大檔案） | 有空再處理 |
| 資訊 | 供參考的狀態資訊 | 知道即可 |

標示**「尚未查證」**的項目代表該項檢查沒有完成
（例如離線沒查 CVE、平台讀不到程序清單），**不代表安全**，
請在條件允許時重跑確認。

## 常見問題

**掃自己的專案出現誤報怎麼辦？**
規則式檢查難免誤報（例如輸入已消毒仍被標示）。請人工確認該行程式碼，
確認安全後可在該行加註解說明理由，方便日後審查。

**為什麼 DAST 拒絕掃描？**
外部目標沒加 `--i-have-authorization`。這是刻意的安全邊界：
先確認你擁有該網站或已取得授權，再加旗標執行。

**健檢會不會刪我的檔案？**
不會。健檢全程唯讀，只列清單；刪除與結束程序永遠由你自己決定。

**資料會被上傳嗎？**
不會。所有掃描與健檢結果只留在本機。唯一連網行為是
`--online` 時把「套件名＋版本」送到 OSV 查 CVE，
以及 DAST 對你指定目標的一般 GET 與 TLS 握手。
