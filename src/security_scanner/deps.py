"""套件毒性／風險判斷：可解釋、附依據；查不到就明說「尚未查證」。

訊號來源：
1. 已知 CVE：OSV 公開資料庫（https://osv.dev），需 --online 才連網查詢，
   結果寫入本地快取；離線時明確標示未查證，不假裝安全。
2. Typosquatting：與熱門套件名稱的編輯距離啟發式。
3. 安裝腳本：package.json 的 preinstall/install/postinstall 可疑行為。
4. 版本異常：0.0.x、預發行版等弱訊號（維護者變更等需 registry 資料，
   離線時標示尚未查證）。
"""
from __future__ import annotations

import importlib.metadata
import json
import re
import urllib.request
from pathlib import Path

from .models import Finding, Severity

POPULAR_PYPI = ["requests", "numpy", "pandas", "django", "flask", "pytest", "setuptools",
                "pip", "cryptography", "pillow", "scipy", "tensorflow", "torch", "boto3",
                "sqlalchemy", "fastapi", "pydantic", "urllib3", "certifi", "pyyaml"]
POPULAR_NPM = ["react", "express", "lodash", "axios", "chalk", "commander", "debug",
               "typescript", "webpack", "eslint", "prettier", "moment", "vue", "next",
               "request", "colors", "minimist", "semver", "uuid", "dotenv"]

SUSPICIOUS_SCRIPT = [
    (re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash)"), "下載後直接 pipe 進 shell 執行"),
    (re.compile(r"\b(curl|wget)\b.*https?://"), "安裝時下載外部檔案"),
    (re.compile(r"\beval\s*\("), "安裝腳本使用 eval"),
    (re.compile(r"base64\s*(-d|--decode)|Buffer\.from\([^)]*['\"]base64['\"]"), "base64 解碼（常見混淆手法）"),
    (re.compile(r"child_process|execSync|spawnSync"), "安裝腳本執行子程序"),
    (re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}"), "連向裸 IP 位址"),
]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def typosquat_findings(packages: list[tuple[str, str, str]]) -> list[Finding]:
    """packages: (name, version, ecosystem)；ecosystem 為 PyPI 或 npm。"""
    findings = []
    for name, version, ecosystem in packages:
        popular = POPULAR_PYPI if ecosystem == "PyPI" else POPULAR_NPM
        norm = normalize(name)
        if norm in (normalize(p) for p in popular):
            continue
        for target in popular:
            dist = levenshtein(norm, normalize(target))
            if 0 < dist <= 2 and len(norm) >= 4:
                findings.append(Finding(
                    "DEP-TYPOSQUAT", f"疑似 typosquatting：{name}", Severity.HIGH, "deps",
                    f"套件名 {name} 與熱門套件 {target} 只差 {dist} 個字元編輯距離，"
                    "可能是仿冒的惡意套件（typosquatting）。",
                    f"確認你真的要裝 {name} 而非 {target}；核對官方文件與下載量。",
                    evidence=f"{name} ~ {target}（距離 {dist}）"))
                break
    return findings


def version_findings(packages: list[tuple[str, str, str]]) -> list[Finding]:
    findings = []
    for name, version, _eco in packages:
        if not version:
            continue
        if re.match(r"^0\.0\.", version):
            findings.append(Finding(
                "DEP-VERSION-ANOMALY", f"{name} 版本異常（{version}）", Severity.LOW, "deps",
                f"{name} 版本為 {version}，屬極早期／佔位版本，維護狀態不明（弱訊號）。",
                "核對該套件的發布歷史與維護者；維護者變更等訊號離線無法查證。",
                evidence=f"{name}=={version}", unverified=True))
        elif re.search(r"(alpha|beta|rc|dev|nightly)", version, re.I):
            findings.append(Finding(
                "DEP-PRERELEASE", f"{name} 使用預發行版（{version}）", Severity.LOW, "deps",
                f"{name} {version} 為預發行版，穩定性與審查程度通常較低。",
                "正式環境建議改用穩定版。", evidence=f"{name}=={version}"))
    return findings


def parse_requirements(path: Path) -> list[tuple[str, str, str]]:
    packages = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:==\s*([^\s;,]+))?", line)
        if m:
            packages.append((m.group(1), m.group(2) or "", "PyPI"))
    return packages


def parse_package_json(path: Path) -> tuple[list[tuple[str, str, str]], list[Finding]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    packages, findings = [], []
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            packages.append((name, str(version).lstrip("^~>=< "), "npm"))
    for script_name in ("preinstall", "install", "postinstall"):
        script = (data.get("scripts") or {}).get(script_name, "")
        for pattern, why in SUSPICIOUS_SCRIPT:
            if pattern.search(script):
                findings.append(Finding(
                    "DEP-INSTALL-SCRIPT", f"安裝腳本可疑行為（{script_name}）", Severity.HIGH, "deps",
                    f"package.json 的 {script_name} 腳本{why}，安裝當下就會執行。",
                    "逐行審查該腳本；不需要時用 npm install --ignore-scripts。",
                    file=str(path), evidence=f"{script_name}: {script[:160]}"))
    return packages, findings


def installed_python_packages() -> list[tuple[str, str, str]]:
    seen, packages = set(), []
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name") or ""
        if name and normalize(name) not in seen:
            seen.add(normalize(name))
            packages.append((name, dist.version or "", "PyPI"))
    return packages


def osv_findings(packages: list[tuple[str, str, str]], online: bool,
                 cache_path: Path | None = None, timeout: float = 15.0) -> list[Finding]:
    """已知 CVE 比對。離線（預設）不連網，明確回報未查證。"""
    versioned = [(n, v, e) for n, v, e in packages if v]
    if not versioned:
        return [Finding("DEP-CVE-UNVERIFIED", "CVE 尚未查證（無版本資訊）", Severity.INFO, "deps",
                        "依賴未釘選版本，無法比對已知 CVE。此項尚未查證。",
                        "釘選版本（==）後以 --online 查 OSV。", unverified=True)]
    if not online:
        return [Finding("DEP-CVE-UNVERIFIED", "CVE 尚未查證（離線模式）", Severity.INFO, "deps",
                        f"共 {len(versioned)} 個有版本的依賴未比對 OSV 資料庫（離線模式不連網）。"
                        "此項尚未查證，不代表沒有已知漏洞。",
                        "加 --online 連 OSV 查詢，或在有網路的環境重跑。", unverified=True)]
    cache: dict = {}
    if cache_path and cache_path.exists():
        try:
            cache = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cache = {}
    queries, keys = [], []
    for name, version, eco in versioned:
        key = f"{eco}:{name}@{version}"
        keys.append(key)
        if key not in cache:
            queries.append({"package": {"name": name, "ecosystem": eco}, "version": version})
    if queries:
        body = json.dumps({"queries": queries}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                results = json.loads(resp.read()).get("results", [])
        except (OSError, json.JSONDecodeError) as e:
            return [Finding("DEP-CVE-UNVERIFIED", "CVE 尚未查證（OSV 連線失敗）", Severity.INFO, "deps",
                            f"連 OSV 失敗：{e}。此項尚未查證。",
                            "確認網路後重跑；快取中已有結果仍會被使用。", unverified=True)]
        fresh_keys = [k for k in keys if k not in cache]
        for key, result in zip(fresh_keys, results):
            cache[key] = [v.get("id", "") for v in result.get("vulns", [])]
        if cache_path:
            try:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
            except OSError:
                pass
    findings = []
    for (name, version, eco), key in zip(versioned, keys):
        vulns = cache.get(key) or []
        if vulns:
            findings.append(Finding(
                "DEP-KNOWN-CVE", f"{name} {version} 有已知漏洞", Severity.HIGH, "deps",
                f"OSV 資料庫顯示 {name} {version}（{eco}）命中 {len(vulns)} 筆已知漏洞："
                + "、".join(vulns[:5]) + "。",
                "升級到修復版本，並查看 OSV 對應公告確認影響範圍。",
                evidence=f"{key}: {', '.join(vulns[:5])}"))
    return findings


def scan_deps(root: str | Path, online: bool = False, include_installed: bool = False,
              cache_path: Path | None = None, progress=None) -> list[Finding]:
    if progress:
        progress(0, 4, "解析依賴清單")
    root = Path(root)
    packages: list[tuple[str, str, str]] = []
    findings: list[Finding] = []
    req_files = [root] if root.is_file() and root.name.startswith("requirements") else \
        sorted(root.rglob("requirements*.txt")) if root.is_dir() else []
    pkg_files = [root] if root.is_file() and root.name == "package.json" else \
        sorted(p for p in root.rglob("package.json") if "node_modules" not in p.parts) if root.is_dir() else []
    for p in req_files:
        packages += parse_requirements(p)
    for p in pkg_files:
        pkgs, script_findings = parse_package_json(p)
        packages += pkgs
        findings += script_findings
    if include_installed:
        packages += installed_python_packages()
    if not packages:
        findings.append(Finding("DEP-NONE", "未找到依賴清單（尚未查證）", Severity.INFO, "deps",
                                "未找到 requirements*.txt 或 package.json，套件風險尚未查證。",
                                "指定含依賴清單的目錄，或加 --installed 檢查已安裝套件。",
                                unverified=True))
        return findings
    if progress:
        progress(1, 4, "檢查仿冒名稱（typosquatting）")
    findings += typosquat_findings(packages)
    if progress:
        progress(2, 4, "檢查版本異常")
    findings += version_findings(packages)
    if progress:
        progress(3, 4, "比對已知 CVE（OSV）")
    findings += osv_findings(packages, online=online, cache_path=cache_path)
    if progress:
        progress(4, 4, "完成")
    return findings
