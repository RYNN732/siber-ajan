from dataclasses import asdict
from typing import List
from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from kali_bridge import ALLOWED_TOOLS, KaliBridge

router = APIRouter(prefix="/api/kali", tags=["kali"])


class KaliRunRequest(BaseModel):
    tool_id: str
    target: str
    extra_args: List[str] = Field(default_factory=list)
    user_approved: bool = False


@router.get("/status")
def kali_status():
    bridge = KaliBridge()
    return bridge.test_connection()


@router.get("/tools")
def kali_tools():
    return {"tools": ALLOWED_TOOLS}


@router.post("/run")
def kali_run(req: KaliRunRequest):
    bridge = KaliBridge()
    result = bridge.run_tool(
        tool_id=req.tool_id,
        target=req.target,
        extra_args=req.extra_args,
        user_approved=req.user_approved,
    )
    return asdict(result)


@router.get("/ui", response_class=HTMLResponse)
def kali_ui():
    return """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<title>Siber Ajan — Kali Lab</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 24px; }
  .wrap { max-width: 900px; margin: 0 auto; }
  .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
  .badge { padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; background: #21262d; }
  .ok { background: #1f6feb33; color: #58a6ff; border: 1px solid #388bfd; }
  .err { background: #f8514933; color: #ff7b72; border: 1px solid #f85149; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 18px; margin-bottom: 16px; }
  label { display: block; font-size: 13px; color: #8b949e; margin-bottom: 6px; }
  select, input { width: 100%; box-sizing: border-box; padding: 10px; border-radius: 6px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; margin-bottom: 12px; }
  .row { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; }
  button { padding: 10px 16px; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }
  .btn-primary { background: #238636; color: #fff; }
  .btn-warn { background: #d29922; color: #0d1117; }
  .btn-back { background: #21262d; color: #e6edf3; text-decoration: none; padding: 8px 14px; border-radius: 6px; font-size: 13px; }
  #approvalBox { display: none; border-color: #d29922; background: #d299221a; }
  pre { background: #010409; border: 1px solid #30363d; border-radius: 6px; padding: 14px; overflow-x: auto; white-space: pre-wrap; min-height: 160px; font-size: 13px; color: #7ee787; }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <h2>Kali Linux Lab Köprüsü</h2>
    <div>
      <span id="statusBadge" class="badge">Kontrol ediliyor...</span>
      <a class="btn-back" href="/">Ana Panele Dön</a>
    </div>
  </div>

  <div class="card">
    <div class="row">
      <div>
        <label>Araç</label>
        <select id="toolSelect"></select>
      </div>
      <div>
        <label>Hedef (Yalnızca Yerel / Lab IP)</label>
        <input id="targetInput" value="127.0.0.1" placeholder="127.0.0.1 veya 10.0.2.x">
      </div>
      <div>
        <label>Ek Parametreler</label>
        <input id="argsInput" value="-sV -p 22" placeholder="-sV -p 22,80">
      </div>
    </div>
    <button class="btn-primary" onclick="runTool(false)">Komutu Önizle / Çalıştır</button>
  </div>

  <div id="approvalBox" class="card">
    <strong>Aktif Tarama Onayı Gerekiyor</strong>
    <p id="pendingCmd" style="font-family: monospace; color: #f0883e;"></p>
    <button class="btn-warn" onclick="runTool(true)">Onayla ve Kali'de Çalıştır</button>
  </div>

  <div class="card">
    <label>Terminal Çıktısı</label>
    <pre id="outputBox">Hazır.</pre>
  </div>
</div>

<script>
async function init() {
  const st = await fetch('/api/kali/status').then(r => r.json());
  const badge = document.getElementById('statusBadge');
  if (st.status === 'connected') {
    badge.textContent = 'Kali Bağlı (SSH)';
    badge.className = 'badge ok';
  } else {
    badge.textContent = 'Bağlantı Hatası';
    badge.className = 'badge err';
  }

  const data = await fetch('/api/kali/tools').then(r => r.json());
  const sel = document.getElementById('toolSelect');
  for (const [id, info] of Object.entries(data.tools)) {
    const opt = document.createElement('option');
    opt.value = id;
    opt.textContent = `${id} (${info.risk}) — ${info.desc}`;
    sel.appendChild(opt);
  }
}

async function runTool(approved) {
  const tool_id = document.getElementById('toolSelect').value;
  const target = document.getElementById('targetInput').value.trim();
  const rawArgs = document.getElementById('argsInput').value.trim();
  const extra_args = rawArgs ? rawArgs.split(/\\s+/) : [];
  const out = document.getElementById('outputBox');
  const box = document.getElementById('approvalBox');

  out.textContent = approved ? 'Kali üzerinde çalıştırılıyor...' : 'Kontrol ediliyor...';
  const res = await fetch('/api/kali/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tool_id, target, extra_args, user_approved: approved })
  }).then(r => r.json());

  if (res.requires_approval) {
    box.style.display = 'block';
    document.getElementById('pendingCmd').textContent = res.command;
    out.textContent = res.message;
    return;
  }

  box.style.display = 'none';
  if (res.status === 'blocked' || res.status === 'error') {
    out.textContent = `[${res.status.toUpperCase()}] ${res.message || res.stderr}`;
  } else {
    out.textContent = `$ ${res.command}\\n\\n${res.stdout || ''}${res.stderr ? '\\n[STDERR]\\n' + res.stderr : ''}`;
  }
}

init();
</script>
</body>
</html>"""