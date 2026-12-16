"""測試：脆弱範例要抓得到、乾淨程式碼不誤報、授權邊界要擋、報告格式正確。"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_scanner import cli, dast, deps, report, sast, system_check, web  # noqa: E402
from security_scanner.models import Severity  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestSast(unittest.TestCase):
    def test_vulnerable_python_caught(self):
        findings = sast.scan_path(EXAMPLES / "vulnerable" / "app.py")
        ids = rule_ids(findings)
        for expected in ("PY-SQLI", "PY-CMDI", "PY-EVAL", "PY-PICKLE",
                         "PY-WEAK-HASH", "PY-HARDCODED-SECRET", "SECRET-GENERIC"):
            self.assertIn(expected, ids)
        for f in findings:
            self.assertGreater(f.line, 0)
            self.assertTrue(f.remediation)
            self.assertNotIn("super-secret-123", f.evidence)  # 證據不得外洩密鑰

    def test_vulnerable_js_caught(self):
        ids = rule_ids(sast.scan_path(EXAMPLES / "vulnerable" / "app.js"))
        self.assertTrue({"JS-INNERHTML", "JS-EVAL", "JS-CHILD-PROCESS"} <= ids)

    def test_clean_code_no_false_positive(self):
        findings = sast.scan_path(EXAMPLES / "clean")
        serious = [f for f in findings if f.severity.rank >= Severity.LOW.rank]
        self.assertEqual(serious, [], f"乾淨範例不應誤報：{serious}")

    def test_secret_formats(self):
        # 虛構格式範例（非真實密鑰）；用拼接組字串，避免掃描器掃到測試檔本身時誤報
        src = 'aws_key_id = "AKIA' + "Z" * 16 + '"\n-----BEGIN ' + "PRIVATE KEY-----\n"
        ids = rule_ids(sast.scan_secrets(src, "x.py"))
        self.assertIn("SECRET-AWS-KEY", ids)
        self.assertIn("SECRET-PRIVATE-KEY", ids)

    def test_scannerignore_excludes_fixture_dir(self):
        # 掃根目錄時 .scannerignore 排除靶場；直接掃靶場或 --no-ignore 仍要抓得到
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "examples" / "vulnerable"
            fixture.mkdir(parents=True)
            (fixture / "app.py").write_text("x = eval(input())\n", encoding="utf-8")
            (root / "main.py").write_text("print('ok')\n", encoding="utf-8")
            (root / ".scannerignore").write_text("examples/vulnerable/\n", encoding="utf-8")
            self.assertEqual(sast.scan_path(root), [])
            self.assertTrue(sast.scan_path(fixture))
            self.assertTrue(sast.scan_path(root, use_ignore=False))


class TestDast(unittest.TestCase):
    def test_external_requires_authorization(self):
        with self.assertRaises(dast.AuthorizationError):
            dast.check_authorization("https://example.com", authorized=False)
        dast.check_authorization("https://example.com", authorized=True)  # 不應拋錯
        dast.check_authorization("http://localhost:8000", authorized=False)

    def test_header_and_cookie_checks(self):
        from email.message import Message
        headers = Message()
        headers["Server"] = "nginx/1.24.0"
        headers["Set-Cookie"] = "session=abc; Path=/"
        ids = rule_ids(dast._header_findings("https://example.com", headers))
        self.assertTrue({"DAST-NO-CSP", "DAST-NO-HSTS", "DAST-NO-XFO", "DAST-SERVER-BANNER"} <= ids)
        cookie_ids = rule_ids(dast._cookie_findings("https://example.com", headers))
        self.assertIn("DAST-COOKIE-FLAGS", cookie_ids)


class TestDeps(unittest.TestCase):
    def test_typosquat_and_install_script(self):
        findings = deps.scan_deps(EXAMPLES / "vulnerable", online=False)
        ids = rule_ids(findings)
        self.assertIn("DEP-TYPOSQUAT", ids)        # reqeusts / expres
        self.assertIn("DEP-INSTALL-SCRIPT", ids)   # postinstall curl | sh
        self.assertIn("DEP-CVE-UNVERIFIED", ids)   # 離線必須明說未查證
        unverified = [f for f in findings if f.rule_id == "DEP-CVE-UNVERIFIED"][0]
        self.assertTrue(unverified.unverified)
        self.assertIn("尚未查證", unverified.message)

    def test_levenshtein(self):
        self.assertEqual(deps.levenshtein("requests", "reqeusts"), 2)
        self.assertEqual(deps.levenshtein("flask", "flask"), 0)


class TestSystemCheck(unittest.TestCase):
    def test_duplicates_and_large_files_readonly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blob = b"x" * 2_000_000
            (root / "a.bin").write_bytes(blob)
            (root / "b.bin").write_bytes(blob)
            findings = system_check.junk_findings(root, large_mb=1)
            ids = rule_ids(findings)
            self.assertIn("SYS-DUPLICATE", ids)
            self.assertIn("SYS-LARGE-FILE", ids)
            # 唯讀：檔案必須原封不動
            self.assertTrue((root / "a.bin").exists() and (root / "b.bin").exists())


class TestReport(unittest.TestCase):
    def test_sarif_and_html(self):
        findings = sast.scan_path(EXAMPLES / "vulnerable")
        sarif = report.to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))
        json.dumps(sarif)  # 必須可序列化
        html_text = report.to_html(findings)
        self.assertIn("安全掃描報告", html_text)
        self.assertNotIn("super-secret-123", html_text)


class TestCli(unittest.TestCase):
    def test_no_args_defaults_to_web(self):
        # 雙擊 exe（無參數）應開 Web 介面而不是閃退
        self.assertEqual(cli.resolve_argv([]), ["web"])
        self.assertEqual(cli.resolve_argv(["sast", "."]), ["sast", "."])
        self.assertEqual(cli.resolve_argv(["--help"]), ["--help"])


class TestWeb(unittest.TestCase):
    def test_run_scan_sast(self):
        findings = web.run_scan("sast", str(EXAMPLES / "vulnerable"))
        self.assertTrue(findings)
        self.assertIn("severity_zh", findings[0])
        json.dumps(findings, ensure_ascii=False)

    def test_run_scan_dast_requires_authorization(self):
        with self.assertRaises(dast.AuthorizationError):
            web.run_scan("dast", "https://example.com", authorized=False)

    def test_run_scan_bad_input(self):
        with self.assertRaises(ValueError):
            web.run_scan("sast", "/nonexistent/path/xyz")
        with self.assertRaises(ValueError):
            web.run_scan("unknown-type", "examples")

    def test_progress_callback_and_job(self):
        events = []
        findings = web.run_scan("sast", str(EXAMPLES / "vulnerable"),
                                progress=lambda d, t, label: events.append((d, t)))
        self.assertTrue(findings)
        self.assertTrue(events and events[-1][0] == events[-1][1] > 0)
        job_id = web.start_scan_job("sast", str(EXAMPLES / "clean"))
        for _ in range(100):
            job = web.scan_job_status(job_id)
            if job["status"] in ("done", "error"):
                break
            __import__("time").sleep(0.05)
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["findings"], [])
        self.assertEqual(job["done"], job["total"])

    def test_page_has_folder_picker_and_progress_bar(self):
        self.assertIn("選擇資料夾", web.PAGE)
        self.assertIn("/api/pick-folder", web.PAGE)
        self.assertIn("progress-fill", web.PAGE)
        self.assertIn("/api/scan/status", web.PAGE)

    def test_page_has_no_innerhtml_injection(self):
        # 介面本身不得用 innerHTML 塞掃描結果（避免變成 XSS 溫床）
        self.assertNotIn(".innerHTML", web.PAGE)
        self.assertIn("textContent", web.PAGE)


if __name__ == "__main__":
    unittest.main()
