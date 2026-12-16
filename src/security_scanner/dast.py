"""網站弱掃（DAST 基礎）：只做被動安全檢查，不送 exploit、不做注入測試。

外部網站必須由使用者明確確認授權（--i-have-authorization）才會掃描；
localhost / 127.0.0.1 / ::1 視為自有環境可直接掃。
"""
from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from .models import Finding, Severity

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class AuthorizationError(PermissionError):
    pass


def check_authorization(url: str, authorized: bool) -> None:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        raise ValueError(f"無法解析 URL：{url}")
    if host in LOCAL_HOSTS:
        return
    if not authorized:
        raise AuthorizationError(
            f"拒絕掃描外部目標 {host}：請先確認你擁有該網站或已取得授權，"
            "確認後加上 --i-have-authorization 再執行。")


def _header_findings(url: str, headers) -> list[Finding]:
    findings = []
    checks = [
        ("Content-Security-Policy", "DAST-NO-CSP", Severity.MEDIUM,
         "缺少 Content-Security-Policy，XSS 發生時無第二道防線。",
         "設定 CSP，至少 default-src 'self'，逐步收緊 script-src。"),
        ("Strict-Transport-Security", "DAST-NO-HSTS", Severity.MEDIUM,
         "缺少 HSTS，瀏覽器可能被降級為 HTTP。",
         "HTTPS 站台加上 Strict-Transport-Security: max-age=31536000; includeSubDomains。"),
        ("X-Frame-Options", "DAST-NO-XFO", Severity.LOW,
         "缺少 X-Frame-Options／frame-ancestors，可能被點擊劫持（clickjacking）。",
         "加上 X-Frame-Options: DENY 或 CSP frame-ancestors 'none'。"),
        ("X-Content-Type-Options", "DAST-NO-XCTO", Severity.LOW,
         "缺少 X-Content-Type-Options: nosniff，瀏覽器可能嗅探 MIME 型別。",
         "加上 X-Content-Type-Options: nosniff。"),
    ]
    csp = headers.get("Content-Security-Policy", "")
    for header, rule, sev, message, remediation in checks:
        if header == "X-Frame-Options" and "frame-ancestors" in csp:
            continue
        if header == "Strict-Transport-Security" and not url.lower().startswith("https://"):
            continue
        if not headers.get(header):
            findings.append(Finding(rule, f"缺少 {header}", sev, "dast", message, remediation, file=url))
    server = headers.get("Server", "")
    if server and any(ch.isdigit() for ch in server):
        findings.append(Finding("DAST-SERVER-BANNER", "Server 標頭洩漏版本", Severity.LOW, "dast",
                                f"Server: {server} 洩漏軟體版本，方便攻擊者挑已知漏洞。",
                                "關閉或泛化 Server 標頭。", file=url, evidence=server))
    return findings


def _cookie_findings(url: str, headers) -> list[Finding]:
    findings = []
    cookies = headers.get_all("Set-Cookie") or []
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"),
                                            ("SameSite", "samesite")) if token not in low]
        if missing:
            sev = Severity.MEDIUM if "HttpOnly" in missing or "Secure" in missing else Severity.LOW
            findings.append(Finding("DAST-COOKIE-FLAGS", f"Cookie {name} 缺少安全旗標", sev, "dast",
                                    f"Cookie {name} 缺少：{', '.join(missing)}。",
                                    "設定 Secure; HttpOnly; SameSite=Lax（或 Strict）。",
                                    file=url, evidence=f"{name} 缺少 {', '.join(missing)}"))
    return findings


def _tls_findings(url: str, timeout: float) -> list[Finding]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return [Finding("DAST-NO-HTTPS", "未使用 HTTPS", Severity.HIGH, "dast",
                        "目標以 HTTP 提供服務，傳輸未加密。", "改用 HTTPS 並將 HTTP 轉址至 HTTPS。",
                        file=url)]
    findings = []
    host, port = parsed.hostname, parsed.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                version = tls.version() or ""
                cert = tls.getpeercert()
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(Finding("DAST-OLD-TLS", f"TLS 協定過舊（{version}）", Severity.HIGH, "dast",
                                    f"協商出 {version}，已被視為不安全。",
                                    "伺服器只啟用 TLS 1.2 以上。", file=url, evidence=version))
        not_after = cert.get("notAfter") if cert else None
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(Finding("DAST-CERT-EXPIRED", "TLS 憑證已過期", Severity.CRITICAL, "dast",
                                        f"憑證已於 {expiry.date()} 過期。", "立即更新憑證。", file=url))
            elif days < 30:
                findings.append(Finding("DAST-CERT-EXPIRING", "TLS 憑證即將過期", Severity.MEDIUM, "dast",
                                        f"憑證將於 {expiry.date()} 過期（剩 {days} 天）。",
                                        "安排續約並設定自動更新。", file=url))
    except ssl.SSLCertVerificationError as e:
        findings.append(Finding("DAST-CERT-INVALID", "TLS 憑證驗證失敗", Severity.HIGH, "dast",
                                f"憑證驗證失敗：{e.verify_message or e}。",
                                "檢查憑證鏈、網域與有效期。", file=url))
    except OSError as e:
        findings.append(Finding("DAST-TLS-UNREACHABLE", "TLS 連線失敗（尚未查證）", Severity.INFO, "dast",
                                f"無法建立 TLS 連線：{e}。此項尚未查證。",
                                "確認主機與 port 可達後重掃。", file=url, unverified=True))
    return findings


def scan_url(url: str, authorized: bool = False, timeout: float = 10.0, progress=None) -> list[Finding]:
    check_authorization(url, authorized)
    if progress:
        progress(0, 3, "檢查 TLS 憑證與協定")
    findings = _tls_findings(url, timeout)
    if progress:
        progress(1, 3, "讀取安全標頭")
    request = urllib.request.Request(url, headers={"User-Agent": "security-scanner/0.1 (authorized check)"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            headers = resp.headers
    except urllib.error.HTTPError as e:  # 4xx/5xx 仍可檢查標頭
        headers = e.headers
    except (urllib.error.URLError, OSError) as e:
        findings.append(Finding("DAST-UNREACHABLE", "網站無法連線（尚未查證）", Severity.INFO, "dast",
                                f"GET {url} 失敗：{e}。標頭與 cookie 尚未查證。",
                                "確認網址可達後重掃。", file=url, unverified=True))
        return findings
    if progress:
        progress(2, 3, "檢查 cookie 安全旗標")
    findings += _header_findings(url, headers)
    findings += _cookie_findings(url, headers)
    if progress:
        progress(3, 3, "完成")
    return findings
