"""本機 Web 介面：瀏覽器操作四種掃描、看分級報告。

安全設計：
- 預設只綁 127.0.0.1，不對外開放；介面本身無認證，請勿綁 0.0.0.0 上線。
- DAST 掃外部網站一樣要勾選授權確認，後端再次驗證，不只靠前端。
- 掃描結果以 textContent 呈現（不用 innerHTML 塞未消毒內容），避免介面本身變 XSS。
- 全部唯讀：健檢不刪檔、不結束程序；結果只留在本機。
"""
from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import dast, deps, sast, system_check
from .models import sort_findings
from .report import SEVERITY_ZH

PAGE = """<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>security-scanner 安全掃描</title>
<style>
:root{color-scheme:light dark}
body{font-family:system-ui,sans-serif;margin:0 auto;max-width:960px;padding:1.5rem;line-height:1.6}
h1{font-size:1.5rem;margin-bottom:.2rem}.sub{opacity:.75;margin-top:0}
.card{border:1px solid #8884;border-radius:12px;padding:1rem 1.2rem;margin:1rem 0}
label{display:block;margin:.6rem 0 .2rem;font-weight:600}
select,input[type=text]{width:100%;padding:.55rem;border-radius:8px;border:1px solid #8886;box-sizing:border-box;font-size:1rem}
.check{font-weight:400}.check input{margin-right:.4rem}
button{margin-top:1rem;padding:.6rem 1.6rem;font-size:1rem;border:0;border-radius:8px;background:#2563eb;color:#fff;cursor:pointer}
button:disabled{opacity:.5;cursor:wait}
table{border-collapse:collapse;width:100%;margin-top:1rem}
th,td{border:1px solid #8884;padding:.5rem;text-align:left;vertical-align:top}
code{font-size:.85em;word-break:break-all}
.sev-critical{color:#b91c1c;font-weight:700}.sev-high{color:#ea580c;font-weight:700}
.sev-medium{color:#ca8a04;font-weight:700}.sev-low{color:#2563eb;font-weight:700}.sev-info{color:#6b7280;font-weight:700}
#error{color:#b91c1c;font-weight:600}
.row{display:flex;gap:.5rem}.row input{flex:1}.row button{margin-top:0;white-space:nowrap;background:#374151}
#progress-wrap{margin-top:1rem}
#progress-bar{height:14px;border-radius:7px;background:#8883;overflow:hidden}
#progress-fill{height:100%;width:0;background:#2563eb;transition:width .25s}
#progress-label{font-size:.9rem;opacity:.8;margin-top:.3rem}
</style></head><body>
<h1>安全掃描系統</h1>
<p class="sub">SAST 源碼掃描・網站弱掃・套件毒性判斷・電腦健檢（唯讀）。結果只留在本機。</p>
<div class="card">
  <label for="type">掃描類型</label>
  <select id="type">
    <option value="sast">源碼掃描（SAST＋密鑰）</option>
    <option value="dast">網站弱掃（DAST）</option>
    <option value="deps">套件毒性判斷</option>
    <option value="system">電腦健檢（唯讀）</option>
  </select>
  <label for="target" id="target-label">專案路徑</label>
  <div class="row">
    <input type="text" id="target" value="examples/vulnerable">
    <button id="pick" type="button">選擇資料夾…</button>
  </div>
  <label class="check" id="auth-row" hidden>
    <input type="checkbox" id="authorized">我確認擁有這個網站或已取得掃描授權</label>
  <label class="check" id="online-row" hidden>
    <input type="checkbox" id="online">連 OSV 資料庫查已知 CVE（不勾則離線，標示尚未查證）</label>
  <button id="run">開始掃描</button>
  <div id="progress-wrap" hidden>
    <div id="progress-bar"><div id="progress-fill"></div></div>
    <div id="progress-label"></div>
  </div>
  <p id="error"></p>
</div>
<div id="result"></div>
<script>
const typeEl=document.getElementById('type'),targetEl=document.getElementById('target'),
labelEl=document.getElementById('target-label'),authRow=document.getElementById('auth-row'),
onlineRow=document.getElementById('online-row'),runBtn=document.getElementById('run'),
pickBtn=document.getElementById('pick'),progressWrap=document.getElementById('progress-wrap'),
progressFill=document.getElementById('progress-fill'),progressLabel=document.getElementById('progress-label'),
errorEl=document.getElementById('error'),resultEl=document.getElementById('result');
const hints={sast:['專案路徑','examples/vulnerable'],dast:['網站網址（僅限自己或已授權）','http://localhost:8000'],
deps:['含 requirements.txt / package.json 的目錄','examples/vulnerable'],system:['健檢目錄','~']};
function sync(){const h=hints[typeEl.value];labelEl.textContent=h[0];
  if(!targetEl.dataset.touched)targetEl.value=h[1];
  authRow.hidden=typeEl.value!=='dast';onlineRow.hidden=typeEl.value!=='deps';
  pickBtn.hidden=typeEl.value==='dast';}
typeEl.addEventListener('change',sync);targetEl.addEventListener('input',()=>targetEl.dataset.touched='1');sync();
pickBtn.addEventListener('click',async()=>{
  errorEl.textContent='';pickBtn.disabled=true;pickBtn.textContent='開啟選擇視窗…';
  try{
    const resp=await fetch('/api/pick-folder',{method:'POST'});
    const data=await resp.json();
    if(!resp.ok){errorEl.textContent=data.error||'無法開啟資料夾選擇視窗，請直接貼上路徑。';return;}
    if(data.path){targetEl.value=data.path;targetEl.dataset.touched='1';}
  }catch(e){errorEl.textContent='無法開啟資料夾選擇視窗，請直接貼上路徑。';}
  finally{pickBtn.disabled=false;pickBtn.textContent='選擇資料夾…';}
});
function cell(text,cls){const td=document.createElement('td');td.textContent=text;if(cls)td.className=cls;return td;}
function setProgress(done,total,label){
  const pct=total>0?Math.round(done/total*100):0;
  progressWrap.hidden=false;progressFill.style.width=pct+'%';
  progressLabel.textContent=pct+'%　'+(label||'')+(total>0?'（'+done+'/'+total+'）':'');
}
async function pollJob(jobId){
  while(true){
    const resp=await fetch('/api/scan/status?id='+encodeURIComponent(jobId));
    const data=await resp.json();
    if(!resp.ok)throw new Error(data.error||'查詢進度失敗');
    setProgress(data.done,data.total,data.label);
    if(data.status==='done')return data;
    if(data.status==='error')throw new Error(data.error||'掃描失敗');
    await new Promise(r=>setTimeout(r,300));
  }
}
runBtn.addEventListener('click',async()=>{
  errorEl.textContent='';resultEl.replaceChildren();runBtn.disabled=true;runBtn.textContent='掃描中…';
  setProgress(0,0,'準備中');
  try{
    const resp=await fetch('/api/scan/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({type:typeEl.value,target:targetEl.value,
        authorized:document.getElementById('authorized').checked,
        online:document.getElementById('online').checked})});
    const started=await resp.json();
    if(!resp.ok){errorEl.textContent=started.error||'掃描失敗';return;}
    const data=await pollJob(started.job_id);
    const summary=document.createElement('p');
    summary.textContent='共 '+data.findings.length+' 項發現。標示「尚未查證」者代表該項未完成檢查，不代表安全。';
    resultEl.appendChild(summary);
    const table=document.createElement('table');
    const head=document.createElement('tr');
    ['嚴重程度','發現與修復建議','位置','規則'].forEach(h=>{const th=document.createElement('th');th.textContent=h;head.appendChild(th);});
    table.appendChild(head);
    data.findings.forEach(f=>{
      const tr=document.createElement('tr');
      tr.appendChild(cell(f.severity_zh,'sev-'+f.severity));
      const detail=document.createElement('td');
      const title=document.createElement('b');title.textContent=f.title+(f.unverified?'（尚未查證）':'');
      detail.appendChild(title);detail.appendChild(document.createElement('br'));
      detail.appendChild(document.createTextNode(f.message));
      detail.appendChild(document.createElement('br'));
      const fix=document.createElement('i');fix.textContent='修復建議：'+f.remediation;detail.appendChild(fix);
      tr.appendChild(detail);
      tr.appendChild(cell(f.file?(f.line?f.file+':'+f.line:f.file):''));
      tr.appendChild(cell(f.rule_id));
      table.appendChild(tr);});
    resultEl.appendChild(table);
  }catch(e){errorEl.textContent=(e&&e.message)?e.message:('連線失敗：'+e);}
  finally{runBtn.disabled=false;runBtn.textContent='開始掃描';}
});
</script></body></html>
"""


def run_scan(scan_type: str, target: str, authorized: bool = False,
             online: bool = False, progress=None) -> list[dict]:
    """執行一種掃描並回傳 JSON 可序列化的發現清單。錯誤以 ValueError 拋出。"""
    target = (target or "").strip()
    if scan_type == "dast":
        if not target:
            raise ValueError("請輸入網站網址。")
        findings = dast.scan_url(target, authorized=authorized, progress=progress)
    elif scan_type in ("sast", "deps", "system"):
        path = Path(target or "~").expanduser()
        if not path.exists():
            raise ValueError(f"路徑不存在：{path}")
        if scan_type == "sast":
            findings = sast.scan_path(path, progress=progress)
        elif scan_type == "deps":
            findings = deps.scan_deps(path, online=online,
                                      cache_path=Path(".osv-cache.json"),
                                      progress=progress)
        else:
            findings = system_check.scan_system(path, progress=progress)
    else:
        raise ValueError(f"未知的掃描類型：{scan_type}")
    result = []
    for f in sort_findings(findings):
        d = f.to_dict()
        d["severity_zh"] = SEVERITY_ZH[f.severity.value]
        result.append(d)
    return result


_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()


def start_scan_job(scan_type: str, target: str, authorized: bool = False,
                   online: bool = False) -> str:
    """在背景執行緒跑掃描並記錄進度，回傳 job_id 供前端輪詢進度條。"""
    job_id = uuid.uuid4().hex
    job = {"status": "running", "done": 0, "total": 0, "label": "準備中",
           "findings": None, "error": ""}
    with _JOBS_LOCK:
        _JOBS[job_id] = job

    def _progress(done, total, label):
        with _JOBS_LOCK:
            job.update(done=done, total=total, label=label)

    def _run():
        try:
            findings = run_scan(scan_type, target, authorized=authorized,
                                online=online, progress=_progress)
            with _JOBS_LOCK:
                job.update(status="done", findings=findings, label="完成")
        except Exception as e:  # 含 AuthorizationError，訊息直接回給前端
            with _JOBS_LOCK:
                job.update(status="error", error=str(e))

    threading.Thread(target=_run, daemon=True).start()
    return job_id


def scan_job_status(job_id: str) -> dict | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        return dict(job) if job else None


def pick_folder() -> str:
    """開啟作業系統原生資料夾選擇視窗，回傳選到的路徑（取消回空字串）。

    瀏覽器基於安全不給網頁完整路徑，所以由本機伺服器開原生對話框。
    無圖形介面（tkinter 不可用）時拋 RuntimeError，前端改請使用者貼路徑。
    """
    try:
        import tkinter
        from tkinter import filedialog
    except Exception as e:
        raise RuntimeError("此環境無法開啟資料夾選擇視窗，請直接貼上路徑。") from e
    root = tkinter.Tk()
    try:
        root.withdraw()
        root.attributes("-topmost", True)
        return filedialog.askdirectory(title="選擇要掃描的資料夾") or ""
    finally:
        root.destroy()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # 保持主控台乾淨
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif parsed.path == "/api/scan/status":
            job_id = (parse_qs(parsed.query).get("id") or [""])[0]
            job = scan_job_status(job_id)
            if job is None:
                self._send_json(404, {"error": "找不到這個掃描工作。"})
            else:
                self._send_json(200, job)
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path == "/api/pick-folder":
            try:
                self._send_json(200, {"path": pick_folder()})
            except RuntimeError as e:
                self._send_json(501, {"error": str(e)})
            return
        if self.path not in ("/api/scan", "/api/scan/start"):
            self._send(404, b"not found", "text/plain")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            kwargs = dict(authorized=bool(payload.get("authorized")),
                          online=bool(payload.get("online")))
            if self.path == "/api/scan/start":
                job_id = start_scan_job(str(payload.get("type", "")),
                                        str(payload.get("target", "")), **kwargs)
                self._send_json(200, {"job_id": job_id})
            else:  # 同步版保留給腳本呼叫
                findings = run_scan(str(payload.get("type", "")),
                                    str(payload.get("target", "")), **kwargs)
                self._send_json(200, {"findings": findings})
        except dast.AuthorizationError as e:
            self._send_json(403, {"error": str(e)})
        except (ValueError, json.JSONDecodeError) as e:
            self._send_json(400, {"error": str(e)})


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"警告：介面無認證，綁定 {host} 會讓同網路的人也能操作掃描，"
              "請只在受信任的網路使用。")
    server = ThreadingHTTPServer((host, port), _Handler)
    print(f"安全掃描介面：http://{host}:{port}（Ctrl+C 結束）")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
