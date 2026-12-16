"""命令列介面。

用法範例：
  security-scanner sast ./my-project --html report.html --sarif report.sarif
  security-scanner dast https://example.com --i-have-authorization
  security-scanner deps ./my-project --online
  security-scanner system ~
  security-scanner all ./my-project --url https://example.com --i-have-authorization
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import dast, deps, sast, system_check, web
from .models import Severity, sort_findings
from .report import SEVERITY_ZH, write_reports


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--sarif", metavar="PATH", help="輸出 SARIF 報告路徑")
    parser.add_argument("--html", metavar="PATH", help="輸出 HTML 報告路徑")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default=None,
                        help="發現此嚴重程度（含）以上時以 exit code 1 結束")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="security-scanner",
                                     description="安全掃描系統：SAST＋密鑰、網站弱掃、套件毒性、電腦健檢（唯讀）")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("sast", help="源碼掃描（Python AST、JS/TS 規則、密鑰掃描）")
    p.add_argument("path", help="要掃描的檔案或目錄")
    p.add_argument("--no-ignore", action="store_true",
                   help="忽略 .scannerignore，連被排除的目錄一起掃")
    _add_report_args(p)

    p = sub.add_parser("dast", help="網站弱掃（標頭／TLS／cookie；外部目標需授權確認）")
    p.add_argument("url", help="目標網址（僅限自己或已授權的網站）")
    p.add_argument("--i-have-authorization", action="store_true",
                   help="確認你擁有該網站或已取得掃描授權（外部目標必填）")
    _add_report_args(p)

    p = sub.add_parser("deps", help="套件毒性／風險判斷（CVE、typosquatting、安裝腳本）")
    p.add_argument("path", help="含 requirements.txt / package.json 的目錄")
    p.add_argument("--online", action="store_true", help="連 OSV 資料庫查已知 CVE（預設離線並標示未查證）")
    p.add_argument("--installed", action="store_true", help="同時檢查目前環境已安裝的 Python 套件")
    p.add_argument("--cache", default=".osv-cache.json", help="OSV 查詢快取路徑")
    _add_report_args(p)

    p = sub.add_parser("system", help="電腦健檢（垃圾文件、程序、port、自動啟動；唯讀不刪除）")
    p.add_argument("path", nargs="?", default="~", help="健檢目錄（預設家目錄）")
    _add_report_args(p)

    p = sub.add_parser("all", help="四合一：sast + deps + system，--url 有給才加 dast")
    p.add_argument("path", help="專案目錄")
    p.add_argument("--no-ignore", action="store_true",
                   help="忽略 .scannerignore，連被排除的目錄一起掃")
    p.add_argument("--url", help="要弱掃的網址（僅限自己或已授權）")
    p.add_argument("--i-have-authorization", action="store_true",
                   help="確認你擁有該網站或已取得掃描授權")
    p.add_argument("--online", action="store_true", help="連 OSV 查 CVE")
    p.add_argument("--installed", action="store_true", help="同時檢查已安裝 Python 套件")
    p.add_argument("--cache", default=".osv-cache.json", help="OSV 查詢快取路徑")
    _add_report_args(p)

    p = sub.add_parser("web", help="啟動本機 Web 介面（預設 http://127.0.0.1:8765）")
    p.add_argument("--host", default="127.0.0.1", help="綁定位址（預設僅本機）")
    p.add_argument("--port", type=int, default=8765, help="連接埠（預設 8765）")
    return parser


def _cli_progress(done: int, total: int, label: str) -> None:
    """終端機進度條（寫到 stderr，不污染報告輸出；非 TTY 時不印）。"""
    if not sys.stderr.isatty():
        return
    pct = int(done / total * 100) if total else 100
    filled = pct // 5
    bar = "#" * filled + "-" * (20 - filled)
    print(f"\r[{bar}] {pct:3d}% {label[:40]:<40}", end="", file=sys.stderr, flush=True)
    if total and done >= total:
        print(file=sys.stderr)


def resolve_argv(argv: list[str] | None) -> list[str]:
    """沒有給任何參數時預設開 Web 介面（雙擊 exe 不會閃退）。"""
    if argv is None:
        argv = sys.argv[1:]
    return list(argv) if argv else ["web"]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(resolve_argv(argv))
    if args.command == "web":
        web.serve(host=args.host, port=args.port)
        return 0
    findings = []
    try:
        if args.command == "sast":
            findings = sast.scan_path(args.path, use_ignore=not args.no_ignore, progress=_cli_progress)
        elif args.command == "dast":
            findings = dast.scan_url(args.url, authorized=args.i_have_authorization, progress=_cli_progress)
        elif args.command == "deps":
            findings = deps.scan_deps(args.path, online=args.online,
                                      include_installed=args.installed,
                                      cache_path=Path(args.cache), progress=_cli_progress)
        elif args.command == "system":
            findings = system_check.scan_system(args.path, progress=_cli_progress)
        elif args.command == "all":
            findings = sast.scan_path(args.path, use_ignore=not args.no_ignore, progress=_cli_progress)
            findings += deps.scan_deps(args.path, online=args.online,
                                       include_installed=args.installed,
                                       cache_path=Path(args.cache), progress=_cli_progress)
            findings += system_check.scan_system(args.path, progress=_cli_progress)
            if args.url:
                findings += dast.scan_url(args.url, authorized=args.i_have_authorization, progress=_cli_progress)
    except dast.AuthorizationError as e:
        print(str(e), file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    for f in findings:
        loc = f" {f.file}:{f.line}" if f.file and f.line else (f" {f.file}" if f.file else "")
        print(f"[{SEVERITY_ZH[f.severity.value]}] {f.rule_id} {f.title}{loc}")
        print(f"    {f.message}")
        print(f"    修復建議：{f.remediation}")
    print(f"\n共 {len(findings)} 項發現。")
    write_reports(findings, args.sarif, args.html)
    if args.sarif:
        print(f"SARIF 報告：{args.sarif}")
    if args.html:
        print(f"HTML 報告：{args.html}")
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
