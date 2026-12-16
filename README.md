# 安全掃描系統（security-scanner）

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

四合一、唯讀優先的安全檢查工具，純 Python 標準函式庫、零外部依賴。
所有判斷都附依據與修復建議；查不到的項目明確標示「尚未查證」，不假裝安全。

## 快速開始

```bash
git clone https://github.com/YOUWEI-CHANG/security-scanner.git
cd security-scanner
PYTHONPATH=src python3 -m security_scanner sast examples/vulnerable
```

輸出範例（節錄）：

```text
[嚴重] PY-SQLI 疑似 SQL injection examples/vulnerable/app.py:14
    SQL 字串由變數拼裝後送進 execute，攻擊者可注入 SQL。
    修復建議：改用參數化查詢（? 或 %s 佔位符 + 參數 tuple），不要拼字串。
[高] PY-PICKLE pickle 反序列化 examples/vulnerable/app.py:24
    pickle.load/loads 反序列化不可信資料可導致遠端程式碼執行。
    修復建議：改用 JSON 等純資料格式；必須用 pickle 時先驗證 HMAC 簽章。

共 12 項發現。
```

`examples/vulnerable` 是虛構的脆弱範例（僅供驗證掃描規則），
`examples/clean` 是對照組的乾淨寫法，掃描結果應為 0 項。
掃整個專案根目錄（`sast .`）時，根目錄的 `.scannerignore` 會排除
這個靶場範例，所以結果也是 0 項；直接指定 `examples/vulnerable`
來掃不受影響，想連靶場一起掃根目錄可加 `--no-ignore`。

不想用指令列的話，啟動本機 Web 介面用瀏覽器操作：

```bash
security-scanner web        # http://127.0.0.1:8765
```

介面可按「選擇資料夾…」開啟系統原生選擇視窗，不用手打路徑；
掃描時有進度條顯示百分比與目前處理的項目。指令列掃描也會在終端機顯示進度條。

Windows 使用者也可以到
[Releases](https://github.com/YOUWEI-CHANG/security-scanner/releases)
下載打包好的 `security-scanner.exe`，免裝 Python 直接執行：
直接雙擊 exe 會開啟 Web 介面並自動打開瀏覽器；指令列用法同上，
把 `security-scanner` 換成 `.\security-scanner.exe`。
（未簽章，Windows SmartScreen 可能跳警告，確認來源是本 repo 後選「仍要執行」。）

完整教學（四種掃描逐步示範、報告怎麼讀、常見問題）見
[docs/USAGE.md](docs/USAGE.md)。

## 功能

| 模組 | 內容 |
| --- | --- |
| **SAST 源碼掃描** | Python 以 AST 語法樹分析：SQL injection、command injection（`os.system`／`subprocess shell=True`）、`eval`/`exec`、pickle 反序列化、弱加密（MD5/SHA1）、硬編碼密碼、`yaml.load`。JavaScript/TypeScript 規則：`innerHTML`、`eval`、`document.write`、`child_process.exec` 拼接指令。 |
| **密鑰掃描** | 私鑰格式、AWS Access Key、GitHub／Slack token、泛用 API key／token 賦值。報告中的證據一律遮蔽，不外洩密鑰本身。 |
| **DAST 網站弱掃（基礎）** | 安全標頭（CSP、HSTS、X-Frame-Options、X-Content-Type-Options）、TLS 憑證有效期與協定版本、cookie 安全旗標（Secure／HttpOnly／SameSite）、Server 版本洩漏。只做被動檢查，**不送 exploit、不做注入測試**。 |
| **套件毒性判斷** | 已知 CVE 比對 OSV 公開資料庫（`--online` 才連網，結果寫本地快取；離線明確標示未查證）、typosquatting 相似名稱啟發式（編輯距離）、`package.json` 安裝腳本可疑行為（下載執行、混淆、裸 IP）、版本異常弱訊號。支援 `requirements.txt`、`package.json` 與已安裝的 Python 套件。 |
| **電腦健檢** | 垃圾文件（快取目錄佔用、過大／過舊檔案、重複檔案以 SHA-256 比對）、執行中程序（特別標示從暫存目錄執行的程序）、監聽中 port、開機自動啟動項目。**全部唯讀：只報告，不刪除、不結束程序。** 清理一律由你看清單後手動處理。 |

報告依嚴重程度分級（嚴重／高／中／低／資訊），附檔案行號與修復建議，
可輸出 **SARIF 2.1.0**（接 GitHub Code Scanning）與 **HTML** 報告。

## 安全邊界

- **只能掃自己或已授權的目標。** 掃外部網站必須加 `--i-have-authorization`
  明確確認授權，否則程式拒絕執行；`localhost` 視為自有環境可直接掃。
- 不寫 exploit、不做注入／暴力破解等主動攻擊測試。
- 不收集、不外傳你的電腦資料；健檢與掃描結果只留在本地。
  唯一連網行為是 `--online` 時把「套件名＋版本」送 OSV 查 CVE，
  以及 DAST 對你指定目標的一般 GET 與 TLS 握手。
- 健檢唯讀：不刪檔、不結束程序、不改設定。

## 安裝與用法

需要 Python 3.10 以上，零外部依賴。

```bash
# 免安裝直接跑（在專案根目錄）
PYTHONPATH=src python3 -m security_scanner --help

# 或安裝成指令
pip install .
security-scanner --help
```

```bash
# 1) 源碼掃描 + 密鑰掃描，輸出 HTML 與 SARIF 報告
security-scanner sast ./my-project --html report.html --sarif report.sarif

# 2) 網站弱掃（外部目標必須確認授權）
security-scanner dast https://your-site.example --i-have-authorization
security-scanner dast http://localhost:8000          # 本機免授權旗標

# 3) 套件毒性判斷（--online 連 OSV 查 CVE；預設離線並標示未查證）
security-scanner deps ./my-project --online
security-scanner deps ./my-project --installed       # 連已安裝套件一起查

# 4) 電腦健檢（唯讀）
security-scanner system ~

# 四合一
security-scanner all ./my-project --url https://your-site.example \
    --i-have-authorization --online --html report.html --sarif report.sarif

# CI 用：有高嚴重度以上就以 exit code 1 結束
security-scanner sast ./my-project --fail-on high
```

## 架構

```
src/security_scanner/
├── models.py        # Finding 資料模型與嚴重程度分級
├── sast.py          # Python AST 分析、JS/TS 規則、密鑰掃描
├── dast.py          # 網站弱掃（標頭／TLS／cookie）＋授權確認
├── deps.py          # 套件毒性：OSV CVE、typosquatting、安裝腳本、版本異常
├── system_check.py  # 電腦健檢（唯讀）：垃圾文件、程序、port、自動啟動
├── report.py        # SARIF 2.1.0 與 HTML 報告
├── web.py           # 本機 Web 介面（預設只綁 127.0.0.1）
└── cli.py           # 命令列介面（sast / dast / deps / system / all / web）
tests/               # 單元測試（脆弱範例抓得到、乾淨程式碼不誤報）
examples/            # 虛構的脆弱／乾淨範例程式碼
docs/USAGE.md        # 使用教學
```

每個模組都回傳統一的 `Finding` 清單（規則編號、嚴重程度、類別、說明、
修復建議、檔案行號、證據、是否未查證），報告層只負責呈現，
因此新增規則只需在對應模組加一條檢查。

## 測試

```bash
python3 -m unittest discover -s tests -v
```

測試用 `examples/vulnerable`（虛構脆弱程式碼）驗證規則真的抓得到、
用 `examples/clean` 驗證乾淨程式碼不誤報，並檢查授權邊界、
離線未查證標示、健檢唯讀與報告格式。

## 限制

- SAST 是規則式檢查，不是完整資料流分析：跨函式／跨檔案的汙點追蹤抓不到，
  也可能有誤報（例如已消毒的輸入仍被標示）。結果需人工確認。
- JS/TS 為逐行規則比對，不解析 AST；混淆或跨行拼接可能漏抓。
- DAST 只做被動標頭／TLS／cookie 檢查，不驗證登入後頁面與業務邏輯漏洞。
- 套件毒性：CVE 依賴 OSV 資料完整度；typosquatting 為啟發式（熱門清單有限）；
  維護者變更、剛發布等 registry 訊號目前離線無法取得，標示為尚未查證。
- 電腦健檢的程序／port 檢查以 Linux `/proc` 為主，其他平台會標示尚未查證；
  自動啟動只查使用者層級目錄，不含系統服務。
- 本工具是輔助檢查，不能取代專業滲透測試與程式碼審查。

## 開發

```bash
python3 -m unittest discover -s tests -v   # 跑測試
pip install .                              # 安裝成 security-scanner 指令
```

每個掃描模組都回傳統一的 `Finding` 清單，新增規則只需在對應模組
加一條檢查，並在 `tests/` 補上脆弱／乾淨範例的驗證。
歡迎開 issue 回報誤報、漏報或想新增的規則。

## 授權

MIT
