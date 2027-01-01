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
  .btn-chat { background: #1f6feb; color: #fff; font-size: 13px; padding: 7px 14px; }
  .btn-chat:disabled { background: #21262d; color: #6e7681; cursor: not-allowed; }
  .btn-basket { background: #8957e5; color: #fff; font-size: 13px; padding: 7px 14px; }
  .btn-basket:disabled { background: #21262d; color: #6e7681; cursor: not-allowed; }
  .btn-danger-sm { background: #21262d; color: #ff7b72; border: 1px solid #f8514966; font-size: 12px; padding: 5px 10px; }
  .output-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; gap: 10px; flex-wrap: wrap; }
  .btn-group { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .basket-list { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
  .basket-item { display: flex; justify-content: space-between; align-items: center; gap: 10px; background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 8px 12px; font-size: 13px; }
  .basket-meta { color: #8b949e; font-size: 12px; font-family: monospace; margin-top: 2px; }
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
    <div class="output-header">
      <label style="margin-bottom:0;">Terminal Çıktısı</label>
      <div class="btn-group">
        <button id="addToBasketBtn" class="btn-basket" type="button" onclick="addCurrentToBasket()" disabled>Vaka Sepetine Ekle</button>
        <button id="sendToChatBtn" class="btn-chat" type="button" onclick="sendToExpertChat()" disabled>Uzman Sohbete Gönder</button>
      </div>
    </div>
    <pre id="outputBox">Hazır.</pre>
  </div>

  <div id="evidenceBasketCard" class="card">
    <div class="output-header">
      <div class="btn-group">
        <strong>Vaka Sepeti (Evidence Basket)</strong>
        <span id="basketCountBadge" class="badge">0 öğe</span>
      </div>
      <div class="btn-group">
        <button id="clearBasketBtn" class="btn-danger-sm" type="button" onclick="clearBasket()" disabled>Sepeti Temizle</button>
        <button id="sendBasketToChatBtn" class="btn-chat" type="button" onclick="sendBasketToExpertChat()" disabled>Tüm Sepeti Uzman Sohbete Gönder</button>
      </div>
    </div>
    <div id="basketList" class="basket-list">
      <span style="color:#8b949e; font-size:13px;">Sepet boş. Birden fazla tarama çıktısını birleştirip tek seferde Uzman Sohbete göndermek için "Vaka Sepetine Ekle" butonunu kullanın.</span>
    </div>
  </div>
</div>

<script>
const EVIDENCE_BASKET_KEY = 'siber_ajan_evidence_basket';
let lastValidScan = null;

function escHtml(v) {
  return String(v || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function loadBasket() {
  try {
    const raw = sessionStorage.getItem(EVIDENCE_BASKET_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) {
    return [];
  }
}

function saveBasket(items) {
  try {
    sessionStorage.setItem(EVIDENCE_BASKET_KEY, JSON.stringify(items));
  } catch (e) {}
}

function renderBasket() {
  const items = loadBasket();
  const listEl = document.getElementById('basketList');
  const badgeEl = document.getElementById('basketCountBadge');
  const sendBasketBtn = document.getElementById('sendBasketToChatBtn');
  const clearBtn = document.getElementById('clearBasketBtn');

  if (badgeEl) badgeEl.textContent = `${items.length} öğe`;
  if (sendBasketBtn) sendBasketBtn.disabled = items.length === 0;
  if (clearBtn) clearBtn.disabled = items.length === 0;
  if (!listEl) return;

  if (items.length === 0) {
    listEl.innerHTML = '<span style="color:#8b949e; font-size:13px;">Sepet boş. Birden fazla tarama çıktısını birleştirip tek seferde Uzman Sohbete göndermek için "Vaka Sepetine Ekle" butonunu kullanın.</span>';
    return;
  }

  listEl.innerHTML = items.map((item, idx) => `
    <div class="basket-item">
      <div>
        <div><strong>[${idx + 1}] ${escHtml(item.tool)}</strong> · <code>${escHtml(item.target)}</code></div>
        <div class="basket-meta">${escHtml(item.command || '')}</div>
      </div>
      <button type="button" class="btn-danger-sm" onclick="removeBasketItem(${idx})">Sil</button>
    </div>
  `).join('');
}

function addCurrentToBasket() {
  if (!lastValidScan) return;
  const items = loadBasket();
  items.push({
    tool: lastValidScan.tool_id || 'tool',
    target: lastValidScan.target || '',
    command: lastValidScan.command || '',
    output: lastValidScan.output || '',
    timestamp: lastValidScan.timestamp || new Date().toISOString()
  });
  saveBasket(items);
  renderBasket();
}

function removeBasketItem(index) {
  const items = loadBasket();
  items.splice(index, 1);
  saveBasket(items);
  renderBasket();
}

function clearBasket() {
  saveBasket([]);
  renderBasket();
}

function sendBasketToExpertChat() {
  const items = loadBasket();
  if (items.length === 0) return;
  const combinedOutput = items.map((item, idx) =>
    `--- [${idx + 1}] ${item.tool} | ${item.target} | ${item.command} ---\\n${item.output}`
  ).join('\\n\\n');
  const uniqueTargets = [...new Set(items.map(i => String(i.target || '').trim()).filter(Boolean))];
  const payload = {
    tool_id: 'evidence_basket',
    target: uniqueTargets.join(', '),
    command: `Vaka Sepeti (${items.length} çıktı): ${items.map(i => i.tool).join(' + ')}`,
    output: combinedOutput,
    timestamp: new Date().toISOString()
  };
  try {
    sessionStorage.setItem('siber_ajan_kali_transfer', JSON.stringify(payload));
  } catch (e) {
    alert('Tarayıcı oturum depolamasına erişilemedi.');
    return;
  }
  window.location.href = '/?tab=chat&from=kali';
}

function sendToExpertChat() {
  if (!lastValidScan) return;
  try {
    sessionStorage.setItem('siber_ajan_kali_transfer', JSON.stringify(lastValidScan));
  } catch (e) {
    alert('Tarayıcı oturum depolamasına erişilemedi.');
    return;
  }
  window.location.href = '/?tab=chat&from=kali';
}

async function init() {
  renderBasket();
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
  const sendBtn = document.getElementById('sendToChatBtn');
  const basketBtn = document.getElementById('addToBasketBtn');

  lastValidScan = null;
  if (sendBtn) sendBtn.disabled = true;
  if (basketBtn) basketBtn.disabled = true;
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
    const formattedOutput = `$ ${res.command}\\n\\n${res.stdout || ''}${res.stderr ? '\\n[STDERR]\\n' + res.stderr : ''}`;
    out.textContent = formattedOutput;
    if ((res.stdout && res.stdout.trim()) || (res.stderr && res.stderr.trim())) {
      lastValidScan = {
        tool_id,
        target,
        command: res.command || '',
        output: formattedOutput,
        timestamp: new Date().toISOString()
      };
      if (sendBtn) sendBtn.disabled = false;
      if (basketBtn) basketBtn.disabled = false;
    }
  }
}

init();
</script>
</body>
</html>"""