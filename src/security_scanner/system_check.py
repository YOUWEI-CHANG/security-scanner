"""電腦健檢：全部唯讀，只報告、不刪除、不結束程序。

任何清理動作都不在這支程式內發生；報告列出清單後，
由使用者自行決定並手動處理。
"""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

from .models import Finding, Severity

CACHE_DIR_NAMES = {".cache", "__pycache__", "node_modules", ".npm", ".pip"}
MAX_WALK_FILES = 50_000


def _dir_size(path: Path, limit: int = 20_000) -> int:
    total, count = 0, 0
    for dirpath, _dirs, files in os.walk(path):
        for name in files:
            count += 1
            if count > limit:
                return total
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                pass
    return total


def _mb(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB"


def junk_findings(root: str | Path, large_mb: float = 100.0, old_days: int = 365) -> list[Finding]:
    root = Path(root).expanduser()
    findings: list[Finding] = []
    now = time.time()
    by_size: dict[int, list[Path]] = {}
    walked = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git",)]
        current = Path(dirpath)
        if current.name in CACHE_DIR_NAMES and current != root:
            size = _dir_size(current)
            if size > 50_000_000:
                findings.append(Finding(
                    "SYS-CACHE-DIR", f"快取目錄佔用較大：{current}", Severity.LOW, "system",
                    f"快取目錄 {current} 約 {_mb(size)}。",
                    "確認不需要後由你手動清理；本程式不會刪除任何檔案。",
                    file=str(current), evidence=_mb(size)))
            dirs[:] = []
            continue
        for name in files:
            walked += 1
            if walked > MAX_WALK_FILES:
                findings.append(Finding(
                    "SYS-SCAN-TRUNCATED", "檔案過多，健檢未掃完（尚未查證）", Severity.INFO, "system",
                    f"已檢查 {MAX_WALK_FILES} 個檔案後停止，其餘尚未查證。",
                    "縮小掃描目錄後重跑。", unverified=True))
                return findings + _duplicate_findings(by_size)
            p = current / name
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_size > large_mb * 1_000_000:
                findings.append(Finding(
                    "SYS-LARGE-FILE", f"過大檔案：{p.name}", Severity.LOW, "system",
                    f"{p} 大小 {_mb(st.st_size)}（門檻 {large_mb:.0f} MB）。",
                    "確認用途後由你決定是否封存或刪除；本程式不會刪除。",
                    file=str(p), evidence=_mb(st.st_size)))
            age_days = (now - st.st_mtime) / 86400
            if age_days > old_days and st.st_size > 10_000_000:
                findings.append(Finding(
                    "SYS-OLD-FILE", f"過舊大檔案：{p.name}", Severity.INFO, "system",
                    f"{p} 已 {age_days:.0f} 天未修改，大小 {_mb(st.st_size)}。",
                    "確認是否仍需要；本程式不會刪除。",
                    file=str(p), evidence=f"{age_days:.0f} 天 / {_mb(st.st_size)}"))
            if 0 < st.st_size <= 100_000_000:
                by_size.setdefault(st.st_size, []).append(p)
    return findings + _duplicate_findings(by_size)


def _duplicate_findings(by_size: dict[int, list[Path]]) -> list[Finding]:
    findings = []
    for size, paths in by_size.items():
        if len(paths) < 2 or size < 1_000_000:
            continue
        by_hash: dict[str, list[Path]] = {}
        for p in paths[:20]:
            try:
                digest = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                continue
            by_hash.setdefault(digest, []).append(p)
        for digest, dupes in by_hash.items():
            if len(dupes) > 1:
                findings.append(Finding(
                    "SYS-DUPLICATE", f"重複檔案 ×{len(dupes)}", Severity.LOW, "system",
                    "以下檔案內容完全相同（SHA-256 一致）：" + "；".join(str(d) for d in dupes),
                    "保留一份即可；刪除前請自行確認，本程式不會刪除。",
                    evidence=f"sha256:{digest[:12]}… 每份 {_mb(size)}"))
    return findings


def _processes() -> list[tuple[int, str]]:
    """回傳 (pid, cmdline)。Linux 讀 /proc；其他平台盡力而為。"""
    procs = []
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="ignore").strip()
            except OSError:
                continue
            if raw:
                procs.append((int(entry.name), raw))
    return procs


def process_findings() -> list[Finding]:
    findings = []
    procs = _processes()
    if not procs:
        return [Finding("SYS-PROC-UNVERIFIED", "程序檢查尚未查證", Severity.INFO, "system",
                        "此平台無法以唯讀方式列出程序（非 Linux /proc），此項尚未查證。",
                        "在 Linux 上執行可取得完整程序檢查。", unverified=True)]
    findings.append(Finding("SYS-PROC-COUNT", f"執行中程序 {len(procs)} 個", Severity.INFO, "system",
                            f"目前共 {len(procs)} 個程序在執行（唯讀清單，未做任何處置）。",
                            "若數量異常，逐一核對陌生程序。", evidence=f"{len(procs)} processes"))
    for pid, cmdline in procs:
        first = cmdline.split()[0]
        if first.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            findings.append(Finding(
                "SYS-PROC-FROM-TMP", f"程序從暫存目錄執行（PID {pid}）", Severity.HIGH, "system",
                f"PID {pid} 的執行檔位於暫存目錄：{cmdline[:160]}。這是惡意程式常見手法。",
                "先確認該程序來源；不要直接結束，先保存資訊再決定處置（本程式不會結束程序）。",
                evidence=f"PID {pid}: {cmdline[:160]}"))
    return findings


def listening_port_findings() -> list[Finding]:
    """解析 /proc/net/tcp{,6} 的 LISTEN（狀態 0A）埠，唯讀。"""
    ports = set()
    for name in ("tcp", "tcp6"):
        p = Path(f"/proc/net/{name}")
        if not p.exists():
            continue
        try:
            lines = p.read_text(errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":
                try:
                    ports.add(int(parts[1].rsplit(":", 1)[1], 16))
                except (ValueError, IndexError):
                    pass
    if not ports:
        return [Finding("SYS-PORTS-UNVERIFIED", "監聽 port 尚未查證", Severity.INFO, "system",
                        "無法讀取 /proc/net/tcp，此項尚未查證。",
                        "在 Linux 上執行，或用 ss -tlnp 自行核對。", unverified=True)]
    return [Finding("SYS-LISTENING-PORTS", f"監聽中 port 共 {len(ports)} 個", Severity.INFO, "system",
                    "目前監聽中的 TCP port：" + "、".join(str(p) for p in sorted(ports)) +
                    "。請核對是否有不認識的服務對外開放。",
                    "關閉不需要的服務，或以防火牆限制來源。",
                    evidence=", ".join(str(p) for p in sorted(ports)))]


def autostart_findings() -> list[Finding]:
    findings = []
    candidates = [Path.home() / ".config" / "autostart",
                  Path.home() / "Library" / "LaunchAgents"]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Microsoft/Windows/Start Menu/Programs/Startup")
    found = []
    for folder in candidates:
        if folder.is_dir():
            found += [str(p) for p in sorted(folder.iterdir()) if p.is_file()]
    if found:
        findings.append(Finding(
            "SYS-AUTOSTART", f"開機自動啟動項目 {len(found)} 個", Severity.LOW, "system",
            "自動啟動項目：" + "；".join(found) + "。請核對是否有不認識的項目。",
            "移除不認識的自動啟動項目（由你手動處理，本程式不會刪除）。",
            evidence="; ".join(found)))
    else:
        findings.append(Finding(
            "SYS-AUTOSTART-NONE", "未發現使用者層級自動啟動項目", Severity.INFO, "system",
            "在常見的使用者自動啟動目錄未發現項目（系統層級服務不在此檢查範圍，尚未查證）。",
            "如需完整檢查，另查 systemd 服務與 crontab。", unverified=True))
    return findings


def scan_system(root: str | Path = "~", progress=None) -> list[Finding]:
    steps = [("檢查垃圾文件", lambda: junk_findings(root)),
             ("檢查執行中程序", process_findings),
             ("檢查監聽 port", listening_port_findings),
             ("檢查自動啟動項目", autostart_findings)]
    findings: list[Finding] = []
    for i, (label, step) in enumerate(steps):
        if progress:
            progress(i, len(steps), label)
        findings += step()
    if progress:
        progress(len(steps), len(steps), "完成")
    return findings
