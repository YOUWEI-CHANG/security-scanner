"""報告輸出：SARIF 2.1.0 與 HTML。證據已在掃描階段遮蔽密鑰。"""
from __future__ import annotations

import html
import json
from collections import Counter

from .models import Finding, Severity, sort_findings

SEVERITY_ZH = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低", "info": "資訊"}
SEVERITY_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04",
                  "low": "#2563eb", "info": "#6b7280"}


def to_sarif(findings: list[Finding]) -> dict:
    findings = sort_findings(findings)
    rules, seen = [], set()
    for f in findings:
        if f.rule_id not in seen:
            seen.add(f.rule_id)
            rules.append({"id": f.rule_id, "name": f.rule_id.replace("-", ""),
                          "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.message},
                          "help": {"text": f.remediation},
                          "properties": {"category": f.category, "severity": f.severity.value}})
    results = []
    for f in findings:
        result = {"ruleId": f.rule_id, "level": f.severity.sarif_level,
                  "message": {"text": f"{f.title}：{f.message} 修復建議：{f.remediation}"},
                  "properties": {"severity": f.severity.value, "category": f.category,
                                 "evidence": f.evidence, "unverified": f.unverified}}
        if f.file:
            location = {"physicalLocation": {"artifactLocation": {"uri": f.file}}}
            if f.line:
                location["physicalLocation"]["region"] = {"startLine": f.line}
            result["locations"] = [location]
        results.append(result)
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "security-scanner", "version": "0.1.0",
                                           "informationUri": "https://example.invalid/security-scanner",
                                           "rules": rules}},
                      "results": results}]}


def to_html(findings: list[Finding], title: str = "安全掃描報告") -> str:
    findings = sort_findings(findings)
    counts = Counter(f.severity.value for f in findings)
    summary = "、".join(f"{SEVERITY_ZH[s]} {counts.get(s, 0)}" for s in
                         ("critical", "high", "medium", "low", "info"))
    rows = []
    for f in findings:
        color = SEVERITY_COLOR[f.severity.value]
        loc = f"{f.file}:{f.line}" if f.file and f.line else f.file
        unverified = "（尚未查證）" if f.unverified else ""
        rows.append(
            "<tr>"
            f"<td><span style='color:{color};font-weight:700'>{SEVERITY_ZH[f.severity.value]}</span></td>"
            f"<td>{html.escape(f.category)}</td>"
            f"<td><b>{html.escape(f.title)}</b>{unverified}<br>{html.escape(f.message)}"
            f"<br><i>修復建議：{html.escape(f.remediation)}</i>"
            + (f"<br><code>{html.escape(f.evidence)}</code>" if f.evidence else "")
            + "</td>"
            f"<td><code>{html.escape(loc)}</code></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            "</tr>")
    body = "\n".join(rows) or "<tr><td colspan='5'>未發現問題。</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#111}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ddd;padding:.5rem;text-align:left;vertical-align:top}}
th{{background:#f3f4f6}}code{{font-size:.85em;word-break:break-all}}</style></head>
<body><h1>{html.escape(title)}</h1>
<p>共 {len(findings)} 項：{summary}。標示「尚未查證」者代表該項未完成檢查，不代表安全。</p>
<table><thead><tr><th>嚴重程度</th><th>類別</th><th>發現與修復建議</th><th>位置</th><th>規則</th></tr></thead>
<tbody>{body}</tbody></table></body></html>
"""


def write_reports(findings: list[Finding], sarif_path: str | None, html_path: str | None) -> None:
    if sarif_path:
        with open(sarif_path, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(findings), fh, ensure_ascii=False, indent=2)
    if html_path:
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(to_html(findings))
