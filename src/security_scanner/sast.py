"""靜態分析（SAST）與密鑰掃描。純唯讀，不執行被掃描的程式碼。"""
from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path

from .models import Finding, Severity

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 2_000_000
PASSWORD_NAMES = ("password", "passwd", "pwd", "secret", "api_key", "apikey", "access_token", "auth_token")
PLACEHOLDERS = ("example", "changeme", "change-me", "xxxx", "your-", "placeholder", "dummy", "test1234", "<", "${", "os.environ", "getenv")


def _is_dynamic(node: ast.AST) -> bool:
    """字串是否由變數拼裝（f-string / % / + / .format）。"""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "format_map"):
        return True
    return False


class _PythonVisitor(ast.NodeVisitor):
    def __init__(self, path: str, source_lines: list[str]):
        self.path = path
        self.lines = source_lines
        self.findings: list[Finding] = []

    def _add(self, rule, title, sev, node, message, remediation):
        line = getattr(node, "lineno", 0)
        evidence = self.lines[line - 1].strip()[:160] if 0 < line <= len(self.lines) else ""
        # 證據中遮蔽疑似密鑰，避免報告本身外洩
        evidence = re.sub(r"""(?i)(password|secret|token|api[_-]?key)\s*=\s*(['"])[^'"]*\2""",
                          r"\1=\2***\2", evidence)
        self.findings.append(Finding(rule, title, sev, "sast", message, remediation,
                                     file=self.path, line=line, evidence=evidence))

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            name = ""
            if isinstance(target, ast.Name):
                name = target.id.lower()
            elif isinstance(target, ast.Attribute):
                name = target.attr.lower()
            if any(k in name for k in PASSWORD_NAMES) and isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str) and len(node.value.value) >= 6 \
                    and not any(p in node.value.value.lower() for p in PLACEHOLDERS):
                self._add("PY-HARDCODED-SECRET", "硬編碼密碼／密鑰", Severity.HIGH, node,
                          f"變數 {name} 直接寫死字串值，進版控後等於公開。",
                          "改從環境變數或密鑰管理服務讀取，並輪換已曝光的密鑰。")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        func = node.func
        attr = func.attr if isinstance(func, ast.Attribute) else ""
        owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ""
        name = func.id if isinstance(func, ast.Name) else ""

        if name in ("eval", "exec"):
            self._add("PY-EVAL", f"使用 {name}()", Severity.HIGH, node,
                      f"{name}() 會執行任意字串，輸入可控時即為程式碼注入。",
                      "改用 ast.literal_eval（僅字面值）或明確的對照表／解析器。")
        if owner == "pickle" and attr in ("load", "loads"):
            self._add("PY-PICKLE", "pickle 反序列化", Severity.HIGH, node,
                      "pickle.load/loads 反序列化不可信資料可導致遠端程式碼執行。",
                      "改用 JSON 等純資料格式；必須用 pickle 時先驗證 HMAC 簽章。")
        if owner == "hashlib" and attr in ("md5", "sha1"):
            self._add("PY-WEAK-HASH", f"弱雜湊 {attr.upper()}", Severity.MEDIUM, node,
                      f"{attr.upper()} 已可碰撞，不適合完整性／簽章／密碼用途。",
                      "完整性用 SHA-256 以上；密碼用 bcrypt/argon2/scrypt。")
        if attr in ("execute", "executemany", "executescript") and node.args and _is_dynamic(node.args[0]):
            self._add("PY-SQLI", "疑似 SQL injection", Severity.CRITICAL, node,
                      "SQL 字串由變數拼裝後送進 execute，攻擊者可注入 SQL。",
                      "改用參數化查詢（? 或 %s 佔位符 + 參數 tuple），不要拼字串。")
        if owner == "os" and attr in ("system", "popen"):
            self._add("PY-CMDI", "疑似 command injection", Severity.CRITICAL, node,
                      f"os.{attr}() 經 shell 執行字串，輸入可控時可注入任意指令。",
                      "改用 subprocess.run([...], shell=False) 並以清單傳參數。")
        if owner == "subprocess" and attr in ("run", "Popen", "call", "check_output", "check_call"):
            shell_true = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                             for k in node.keywords)
            dynamic = bool(node.args) and _is_dynamic(node.args[0])
            if shell_true or dynamic:
                self._add("PY-CMDI", "疑似 command injection", Severity.CRITICAL, node,
                          "subprocess 使用 shell=True 或動態拼裝指令字串。",
                          "改用參數清單 + shell=False，並對輸入做白名單驗證。")
        if owner in ("yaml",) and attr == "load":
            safe = any(k.arg == "Loader" and "Safe" in ast.dump(k.value) for k in node.keywords)
            if not safe:
                self._add("PY-YAML-LOAD", "yaml.load 未指定 SafeLoader", Severity.HIGH, node,
                          "yaml.load 可建構任意 Python 物件，反序列化不可信資料有風險。",
                          "改用 yaml.safe_load。")
        self.generic_visit(node)


JS_RULES = [
    ("JS-INNERHTML", "innerHTML 賦值", Severity.MEDIUM,
     re.compile(r"\.innerHTML\s*=(?!=)"),
     "innerHTML 直接塞入內容可能造成 XSS。",
     "改用 textContent，或先以 DOMPurify 等函式庫消毒。"),
    ("JS-EVAL", "使用 eval()", Severity.HIGH,
     re.compile(r"(?<![\w.])eval\s*\("),
     "eval() 執行任意字串，輸入可控時即為程式碼注入。",
     "改用 JSON.parse 或明確的對照表。"),
    ("JS-DOCWRITE", "document.write", Severity.MEDIUM,
     re.compile(r"document\.write\s*\("),
     "document.write 容易引入 XSS 且阻塞渲染。",
     "改用 DOM API（createElement/textContent）。"),
    ("JS-CHILD-PROCESS", "child_process 危險用法", Severity.CRITICAL,
     re.compile(r"""(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)"""),
     "child_process.exec 以模板字串／拼接組指令，疑似 command injection。",
     "改用 execFile/spawn 傳參數陣列，避免 shell。"),
]

SECRET_RULES = [
    ("SECRET-PRIVATE-KEY", "私鑰內容", Severity.CRITICAL,
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("SECRET-AWS-KEY", "疑似 AWS Access Key ID", Severity.CRITICAL,
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SECRET-GITHUB-TOKEN", "疑似 GitHub token", Severity.CRITICAL,
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("SECRET-SLACK-TOKEN", "疑似 Slack token", Severity.HIGH,
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("SECRET-GENERIC", "疑似 API key／token 賦值", Severity.HIGH,
     re.compile(r"""(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{16,})['"]""")),
]


def scan_python_source(source: str, path: str = "<memory>") -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return [Finding("PY-SYNTAX", "Python 語法錯誤，無法分析", Severity.INFO, "sast",
                        f"第 {e.lineno} 行語法錯誤，此檔未完成 SAST。", "修正語法後重掃。",
                        file=path, line=e.lineno or 0)]
    visitor = _PythonVisitor(path, source.splitlines())
    visitor.visit(tree)
    return visitor.findings


def scan_js_source(source: str, path: str = "<memory>") -> list[Finding]:
    findings = []
    for i, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "*")):
            continue
        for rule, title, sev, pattern, message, remediation in JS_RULES:
            if pattern.search(line):
                findings.append(Finding(rule, title, sev, "sast", message, remediation,
                                        file=path, line=i, evidence=stripped[:160]))
    return findings


def scan_secrets(source: str, path: str = "<memory>") -> list[Finding]:
    findings = []
    for i, line in enumerate(source.splitlines(), 1):
        for rule, title, sev, pattern in SECRET_RULES:
            m = pattern.search(line)
            if not m:
                continue
            if any(p in line.lower() for p in ("example", "changeme", "placeholder", "xxxx")):
                continue
            findings.append(Finding(rule, title, sev, "secrets",
                                    "原始碼中出現疑似密鑰（證據已遮蔽）。",
                                    "立即輪換該密鑰，改從環境變數／密鑰管理服務讀取，並清除版控歷史。",
                                    file=path, line=i, evidence=f"第 {i} 行命中 {rule}（內容遮蔽）"))
    return findings


def load_ignore_patterns(root: Path) -> list[str]:
    """讀取掃描根目錄的 .scannerignore（每行一個相對路徑 glob，# 為註解）。

    用途：排除故意放脆弱範例的靶場目錄、產生的程式碼等，
    讓「掃整個專案根目錄」不會被已知且刻意的範例淹沒。
    直接指定被忽略的目錄本身來掃（例如 sast examples/vulnerable）
    不受影響，因為該目錄下沒有 .scannerignore、相對路徑也不吻合。
    """
    ignore_file = root / ".scannerignore"
    if not ignore_file.is_file():
        return []
    patterns = []
    for line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line.replace("\\", "/").rstrip("/"))
    return patterns


def _is_ignored(relative_posix: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(relative_posix, pattern):
            return True
        # 目錄寫法：examples/vulnerable 代表該目錄底下全部
        if relative_posix == pattern or relative_posix.startswith(pattern + "/"):
            return True
        # 無斜線的樣式比對任一層的檔名／目錄名
        if "/" not in pattern and any(fnmatch.fnmatch(part, pattern)
                                      for part in relative_posix.split("/")):
            return True
    return False


def scan_path(root: str | Path, use_ignore: bool = True, progress=None) -> list[Finding]:
    """progress(done, total, label) 可選回呼，供進度條使用。"""
    root = Path(root)
    patterns = load_ignore_patterns(root) if (use_ignore and root.is_dir()) else []
    files = [root] if root.is_file() else [
        p for p in sorted(root.rglob("*"))
        if p.is_file() and not (set(p.parts) & SKIP_DIRS)
        and p.suffix.lower() in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
        and p.stat().st_size <= MAX_FILE_BYTES
        and not _is_ignored(p.relative_to(root).as_posix(), patterns)
    ]
    findings: list[Finding] = []
    total = len(files)
    if progress:
        progress(0, total, "準備掃描")
    for i, p in enumerate(files, 1):
        try:
            source = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            source = None
        if source is not None:
            if p.suffix.lower() == ".py":
                findings += scan_python_source(source, str(p))
            else:
                findings += scan_js_source(source, str(p))
            findings += scan_secrets(source, str(p))
        if progress:
            progress(i, total, p.name)
    if progress:
        progress(total, total, "完成")
    return findings
