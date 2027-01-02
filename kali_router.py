from dataclasses import asdict
from typing import List
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from kali_bridge import ALLOWED_TOOLS, KaliBridge
from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard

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
def kali_run(req: KaliRunRequest, request: Request):
    bridge = KaliBridge()
    result = bridge.run_tool(
        tool_id=req.tool_id,
        target=req.target,
        extra_args=req.extra_args,
        user_approved=req.user_approved,
    )
    guard = SecurityGuard()
    AuditLogger(db_path=getattr(request.app.state, "audit_db", "logs/audit.db")).log_event(
        agent_name="kali_bridge",
        action="kali_tool_run",
        target=guard.redact_secrets(req.target)[:255],
        status=result.status.upper(),
        details={
            "tool": req.tool_id[:64],
            "command": guard.redact_secrets(result.command)[:1000],
            "user_approved": req.user_approved,
            "exit_code": result.exit_code if result.status in {"completed", "failed"} else None,
            "message": guard.redact_secrets(result.message)[:300],
        },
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
  .btn-cve { background: #0969da; color: #fff; font-size: 13px; padding: 7px 14px; }
  .btn-cve:disabled { background: #21262d; color: #6e7681; cursor: not-allowed; }
  .sev-badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .sev-CRITICAL { background: #da363333; color: #ff7b72; border: 1px solid #f85149; }
  .sev-HIGH { background: #d2992233; color: #f0883e; border: 1px solid #d29922; }
  .sev-MEDIUM { background: #9e6a0333; color: #e3b341; border: 1px solid #bb8009; }
  .sev-LOW { background: #23863633; color: #7ee787; border: 1px solid #2ea043; }
  .sev-UNKNOWN { background: #21262d; color: #8b949e; border: 1px solid #30363d; }
  .cve-item { background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 10px 12px; margin-top: 8px; font-size: 13px; }
  .cve-item a { color: #58a6ff; text-decoration: none; }
  .cve-item a:hover { text-decoration: underline; }
  .btn-danger-sm { background: #21262d; color: #ff7b72; border: 1px solid #f8514966; font-size: 12px; padding: 5px 10px; }
  .output-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; gap: 10px; flex-wrap: wrap; }
  .btn-group { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .basket-list { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
  .basket-item { display: flex; justify-content: space-between; align-items: center; gap: 10px; background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 8px 12px; font-size: 13px; }
  .basket-meta { color: #8b949e; font-size: 12px; font-family: monospace; margin-top: 2px; }
  .eng-bar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; padding-bottom: 12px; border-bottom: 1px solid #30363d; }
  .eng-bar select { flex: 1; min-width: 240px; margin-bottom: 0; }
  .eng-form { display: none; background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 12px; margin-bottom: 12px; }
  .eng-hint { font-size: 12px; color: #8b949e; margin-top: 4px; }
  .layer-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0; }
  @media (max-width: 720px) { .layer-grid { grid-template-columns: 1fr 1fr; } }
  .layer-pill { background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 10px; font-size: 12px; }
  .layer-pill strong { display: block; margin-bottom: 4px; color: #e6edf3; }
  .layer-pill.running { border-color: #388bfd; background: #1f6feb1f; }
  .layer-pill.ok { border-color: #2ea043; background: #23863622; }
  .layer-pill.err { border-color: #f85149; background: #f8514922; }
  .scan-report-bar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 12px; padding-top: 10px; border-top: 1px solid #30363d; }
  .btn-back { background: #21262d; color: #e6edf3; text-decoration: none; padding: 8px 14px; border-radius: 6px; font-size: 13px; }
  #approvalBox { display: none; border-color: #d29922; background: #d299221a; }
  pre { background: #010409; border: 1px solid #30363d; border-radius: 6px; padding: 14px; overflow-x: auto; white-space: pre-wrap; min-height: 160px; font-size: 13px; color: #7ee787; }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <h2>Kali Linux Lab Köprüsü</h2>
    <div class="btn-group">
      <span id="kaliVmStatusBadge" class="badge">Kali: Kontrol...</span>
      <button id="startKaliVmBtn" class="btn-primary" type="button" onclick="startKaliVm()" style="padding:6px 10px; font-size:12px;">Kali Başlat (Arka Plan)</button>
      <button id="stopKaliVmBtn" class="btn-danger-sm" type="button" onclick="stopKaliVm()">Kali Kapat</button>
      <span id="statusBadge" class="badge">Kontrol ediliyor...</span>
      <a class="btn-back" href="/">Ana Panele Dön</a>
    </div>
  </div>

  <div id="fourLayerScanCard" class="card">
    <div class="output-header">
      <strong>4 Katmanlı Yerel Lab Analizi</strong>
      <span id="fullScanStatusText" class="badge">Hazır</span>
    </div>
    <div class="row" style="grid-template-columns: 2fr 1fr auto; align-items: end;">
      <div>
        <label for="fullScanTargetInput">Yerel Hedef URL / IP</label>
        <input id="fullScanTargetInput" value="http://127.0.0.1:8000" placeholder="http://127.0.0.1:8000 veya 10.0.2.x" style="margin-bottom:0;" />
      </div>
      <div>
        <label for="fullScanProfileSelect">Tarama Profili</label>
        <select id="fullScanProfileSelect" style="margin-bottom:0;">
          <option value="fast" selected>Hızlı Keşif (fast)</option>
          <option value="deep">Derin Analiz (deep)</option>
        </select>
      </div>
      <div>
        <button id="startFullScanBtn" class="btn-primary" type="button" onclick="startFourLayerScan()">4 Katmanlı Analizi Başlat</button>
      </div>
    </div>
    <div class="layer-grid">
      <div id="layerStatus1" class="layer-pill"><strong>Katman 1: Ağ/Servis</strong><span>Bekliyor</span></div>
      <div id="layerStatus2" class="layer-pill"><strong>Katman 2: Teknoloji</strong><span>Bekliyor</span></div>
      <div id="layerStatus3" class="layer-pill"><strong>Katman 3: Şablonlar</strong><span>Bekliyor</span></div>
      <div id="layerStatus4" class="layer-pill"><strong>Katman 4: OWASP ZAP</strong><span>Bekliyor</span></div>
    </div>
    <div id="fullScanResultBox" style="display:none; margin-top:10px; background:#0d1117; border:1px solid #30363d; border-radius:8px; padding:12px; font-size:13px;"></div>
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
        <button id="enrichCveBtn" class="btn-cve" type="button" onclick="enrichCurrentOutputWithCves()" disabled>CVE / CVSS Zenginleştir</button>
        <button id="addToBasketBtn" class="btn-basket" type="button" onclick="addCurrentToBasket()" disabled>Vaka Sepetine Ekle</button>
        <button id="sendToChatBtn" class="btn-chat" type="button" onclick="sendToExpertChat()" disabled>Uzman Sohbete Gönder</button>
      </div>
    </div>
    <pre id="outputBox">Hazır.</pre>
  </div>

  <div id="cveResultCard" class="card" style="display:none;">
    <div class="output-header">
      <div class="btn-group">
        <strong>Pasif CVE &amp; CVSS İstihbaratı (NIST NVD 2.0)</strong>
        <span id="cveCountBadge" class="badge">0 CVE</span>
      </div>
      <div class="btn-group">
        <button id="addCveToBasketBtn" class="btn-basket" type="button" onclick="addCveSummaryToBasket()" disabled>CVE Özetini Vaka Sepetine Ekle</button>
      </div>
    </div>
    <div id="cveResultBody" style="font-size:13px; color:#8b949e;">Henüz sorgu yapılmadı.</div>
  </div>

  <div id="evidenceBasketCard" class="card">
    <div class="eng-bar">
      <div style="flex:1; min-width:240px;">
        <label for="engagementSelect" style="margin-bottom:4px;">Aktif Vaka (Kalıcı SQLite)</label>
        <select id="engagementSelect" onchange="onEngagementChanged()">
          <option value="">Geçici Oturum Sepeti (sessionStorage)</option>
        </select>
      </div>
      <div class="btn-group" style="margin-top:18px;">
        <button id="newEngagementBtn" class="btn-primary" type="button" onclick="toggleNewEngagementForm()">+ Yeni Vaka</button>
      </div>
    </div>

    <div id="newEngagementForm" class="eng-form">
      <div class="row">
        <div>
          <label for="newEngName">Vaka Adı</label>
          <input id="newEngName" placeholder="Örn: Juice Shop Web Pentest" />
        </div>
        <div>
          <label for="newEngTarget">Hedef IP / URL</label>
          <input id="newEngTarget" placeholder="Örn: 127.0.0.1:3000" />
        </div>
        <div>
          <label for="newEngNotes">Notlar (İsteğe Bağlı)</label>
          <input id="newEngNotes" placeholder="Kısa kapsam notu" />
        </div>
      </div>
      <div class="btn-group">
        <button type="button" class="btn-primary" onclick="createNewEngagement()">Vakayı Oluştur</button>
        <button type="button" class="btn-danger-sm" onclick="toggleNewEngagementForm(false)">Vazgeç</button>
      </div>
    </div>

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
    <div id="engagementHint" class="eng-hint">Mod: Geçici Oturum Sepeti (sessionStorage)</div>
    <div id="basketList" class="basket-list">
      <span style="color:#8b949e; font-size:13px;">Sepet boş. Birden fazla tarama çıktısını birleştirip tek seferde Uzman Sohbete göndermek için "Vaka Sepetine Ekle" butonunu kullanın.</span>
    </div>
  </div>
</div>

<script>
const EVIDENCE_BASKET_KEY = 'siber_ajan_evidence_basket';
const ACTIVE_ENGAGEMENT_KEY = 'siber_ajan_active_engagement_id';
let lastValidScan = null;
let lastCveResult = null;
let cachedEngagements = [];
let activeEngagement = null;

function escHtml(v) {
  return String(v || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function getSelectedEngagementId() {
  const sel = document.getElementById('engagementSelect');
  const raw = sel ? String(sel.value || '').trim() : '';
  return raw ? parseInt(raw, 10) : null;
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

function toggleNewEngagementForm(forceOpen) {
  const form = document.getElementById('newEngagementForm');
  if (!form) return;
  const shouldOpen = typeof forceOpen === 'boolean' ? forceOpen : form.style.display !== 'block';
  form.style.display = shouldOpen ? 'block' : 'none';
  if (shouldOpen) {
    const targetInput = document.getElementById('targetInput');
    const newTarget = document.getElementById('newEngTarget');
    if (newTarget && !newTarget.value.trim() && targetInput && targetInput.value.trim()) {
      newTarget.value = targetInput.value.trim();
    }
  }
}

async function loadEngagements(preferredId) {
  const sel = document.getElementById('engagementSelect');
  if (!sel) return;
  let savedId = preferredId;
  if (savedId === undefined) {
    try {
      savedId = localStorage.getItem(ACTIVE_ENGAGEMENT_KEY) || '';
    } catch (e) {
      savedId = '';
    }
  }
  try {
    const res = await fetch('/api/engagements');
    if (!res.ok) return;
    const data = await res.json();
    cachedEngagements = Array.isArray(data.engagements) ? data.engagements : [];
    sel.innerHTML = '<option value="">Geçici Oturum Sepeti (sessionStorage)</option>';
    for (const eng of cachedEngagements) {
      const opt = document.createElement('option');
      opt.value = String(eng.id);
      opt.textContent = `#${eng.id} ${eng.name} — ${eng.target} (${eng.evidence_count} kanıt)`;
      sel.appendChild(opt);
    }
    if (savedId && cachedEngagements.some(e => String(e.id) === String(savedId))) {
      sel.value = String(savedId);
    } else {
      sel.value = '';
    }
  } catch (e) {
    cachedEngagements = [];
  }
  await onEngagementChanged();
}

async function createNewEngagement() {
  const name = (document.getElementById('newEngName')?.value || '').trim();
  const target = (document.getElementById('newEngTarget')?.value || '').trim();
  const notes = (document.getElementById('newEngNotes')?.value || '').trim();
  if (!name || !target) {
    alert('Vaka adı ve hedef alanı zorunludur.');
    return;
  }
  try {
    const res = await fetch('/api/engagements', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, target, notes })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      alert(data.detail || 'Vaka oluşturulamadı.');
      return;
    }
    document.getElementById('newEngName').value = '';
    document.getElementById('newEngTarget').value = '';
    document.getElementById('newEngNotes').value = '';
    toggleNewEngagementForm(false);
    const createdId = data.engagement && data.engagement.id ? String(data.engagement.id) : '';
    try {
      localStorage.setItem(ACTIVE_ENGAGEMENT_KEY, createdId);
    } catch (e) {}
    await loadEngagements(createdId);
  } catch (e) {
    alert('Vaka oluşturma isteği başarısız oldu.');
  }
}

async function onEngagementChanged() {
  const engId = getSelectedEngagementId();
  try {
    localStorage.setItem(ACTIVE_ENGAGEMENT_KEY, engId ? String(engId) : '');
  } catch (e) {}
  if (!engId) {
    activeEngagement = null;
    renderBasket();
    return;
  }
  try {
    const res = await fetch(`/api/engagements/${engId}`);
    if (!res.ok) {
      activeEngagement = null;
      renderBasket();
      return;
    }
    const data = await res.json();
    activeEngagement = data.engagement || null;
  } catch (e) {
    activeEngagement = null;
  }
  renderBasket();
}

function getActiveBasketItems() {
  if (activeEngagement && Array.isArray(activeEngagement.evidences)) {
    return activeEngagement.evidences;
  }
  return loadBasket();
}

function renderBasket() {
  const items = getActiveBasketItems();
  const listEl = document.getElementById('basketList');
  const badgeEl = document.getElementById('basketCountBadge');
  const sendBasketBtn = document.getElementById('sendBasketToChatBtn');
  const clearBtn = document.getElementById('clearBasketBtn');
  const hintEl = document.getElementById('engagementHint');

  if (badgeEl) badgeEl.textContent = `${items.length} öğe`;
  if (sendBasketBtn) sendBasketBtn.disabled = items.length === 0;
  if (clearBtn) clearBtn.disabled = items.length === 0;
  if (hintEl) {
    hintEl.textContent = activeEngagement
      ? `Mod: Kalıcı SQLite Vaka (#${activeEngagement.id} ${activeEngagement.name} · Hedef: ${activeEngagement.target})`
      : 'Mod: Geçici Oturum Sepeti (sessionStorage)';
  }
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

async function addCurrentToBasket() {
  if (!lastValidScan) return;
  const engId = getSelectedEngagementId();
  if (engId) {
    try {
      const res = await fetch(`/api/engagements/${engId}/evidences`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tool: lastValidScan.tool_id || 'tool',
          target: lastValidScan.target || (activeEngagement ? activeEngagement.target : ''),
          command: lastValidScan.command || '',
          output: lastValidScan.output || ''
        })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        alert(err.detail || 'Kanıt vakaya kaydedilemedi.');
        return;
      }
      await loadEngagements(String(engId));
      return;
    } catch (e) {
      alert('Kanıt kaydetme isteği başarısız oldu.');
      return;
    }
  }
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

async function removeBasketItem(index) {
  if (activeEngagement && Array.isArray(activeEngagement.evidences)) {
    const targetItem = activeEngagement.evidences[index];
    if (!targetItem) return;
    try {
      await fetch(`/api/engagements/${activeEngagement.id}/evidences/${targetItem.id}`, {
        method: 'DELETE'
      });
      await loadEngagements(String(activeEngagement.id));
    } catch (e) {}
    return;
  }
  const items = loadBasket();
  items.splice(index, 1);
  saveBasket(items);
  renderBasket();
}

async function clearBasket() {
  if (activeEngagement && Array.isArray(activeEngagement.evidences)) {
    for (const ev of [...activeEngagement.evidences]) {
      try {
        await fetch(`/api/engagements/${activeEngagement.id}/evidences/${ev.id}`, {
          method: 'DELETE'
        });
      } catch (e) {}
    }
    await loadEngagements(String(activeEngagement.id));
    return;
  }
  saveBasket([]);
  renderBasket();
}

function sendBasketToExpertChat() {
  const items = getActiveBasketItems();
  if (items.length === 0) return;
  const combinedOutput = items.map((item, idx) =>
    `--- [${idx + 1}] ${item.tool} | ${item.target} | ${item.command} ---\\n${item.output}`
  ).join('\\n\\n');
  const uniqueTargets = [...new Set(items.map(i => String(i.target || '').trim()).filter(Boolean))];
  const resolvedTarget = (activeEngagement && activeEngagement.target)
    ? String(activeEngagement.target).trim()
    : uniqueTargets.join(', ');
  const payload = {
    tool_id: 'evidence_basket',
    target: resolvedTarget,
    engagement_id: activeEngagement ? activeEngagement.id : null,
    engagement_name: activeEngagement ? activeEngagement.name : '',
    command: activeEngagement
      ? `Vaka #${activeEngagement.id} (${activeEngagement.name} — ${items.length} kanıt): ${items.map(i => i.tool).join(' + ')}`
      : `Vaka Sepeti (${items.length} çıktı): ${items.map(i => i.tool).join(' + ')}`,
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
  const payload = {
    ...lastValidScan,
    target: lastValidScan.target || (activeEngagement ? activeEngagement.target : ''),
    engagement_id: activeEngagement ? activeEngagement.id : null,
    engagement_name: activeEngagement ? activeEngagement.name : ''
  };
  try {
    sessionStorage.setItem('siber_ajan_kali_transfer', JSON.stringify(payload));
  } catch (e) {
    alert('Tarayıcı oturum depolamasına erişilemedi.');
    return;
  }
  window.location.href = '/?tab=chat&from=kali';
}

async function enrichCurrentOutputWithCves() {
  if (!lastValidScan || !lastValidScan.output) return;
  const btn = document.getElementById('enrichCveBtn');
  const card = document.getElementById('cveResultCard');
  const bodyEl = document.getElementById('cveResultBody');
  const badgeEl = document.getElementById('cveCountBadge');
  const addCveBtn = document.getElementById('addCveToBasketBtn');

  lastCveResult = null;
  if (card) card.style.display = 'block';
  if (bodyEl) bodyEl.textContent = 'NIST NVD 2.0 üzerinden pasif CVE/CVSS sorgusu yapılıyor...';
  if (badgeEl) badgeEl.textContent = 'Sorgulanıyor...';
  if (addCveBtn) addCveBtn.disabled = true;
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'NVD Sorgulanıyor...';
  }

  try {
    const res = await fetch('/api/cve/enrich', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: lastValidScan.output })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (bodyEl) bodyEl.innerHTML = `<span style="color:#ff7b72;">${escHtml(data.detail || 'CVE zenginleştirme başarısız.')}</span>`;
      if (badgeEl) badgeEl.textContent = 'Hata';
      return;
    }

    lastCveResult = data;
    const detected = Array.isArray(data.detected) ? data.detected : [];
    const cves = Array.isArray(data.cves) ? data.cves : [];
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];

    if (badgeEl) badgeEl.textContent = `${cves.length} CVE`;
    if (addCveBtn) addCveBtn.disabled = !data.markdown_summary;

    const detHtml = detected.length > 0
      ? `<div style="margin-bottom:8px;"><strong>Tespit Edilen Sürümler:</strong> ${detected.map(d => `<span class="badge" style="margin-right:6px;">${escHtml(d.product)} ${escHtml(d.version)}</span>`).join('')}</div>`
      : '<div style="margin-bottom:8px;">Çıktıda bilinen yazılım sürümü tespit edilemedi.</div>';

    const warnHtml = warnings.length > 0
      ? `<div style="color:#f0883e; margin-top:6px;">${warnings.map(w => `<div>⚠ ${escHtml(w)}</div>`).join('')}</div>`
      : '';

    const cveHtml = cves.length > 0
      ? cves.map(c => {
          const sev = escHtml(c.severity || 'UNKNOWN');
          const score = c.cvss_score !== null && c.cvss_score !== undefined ? Number(c.cvss_score).toFixed(1) : 'N/A';
          return `
            <div class="cve-item">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
                <div>
                  <a href="${escHtml(c.nvd_url)}" target="_blank" rel="noopener noreferrer"><strong>${escHtml(c.cve_id)}</strong></a>
                  <span style="color:#8b949e;"> · ${escHtml(c.product)} ${escHtml(c.version)}</span>
                </div>
                <div>
                  <span class="sev-badge sev-${sev}">${sev} · CVSS ${score}</span>
                </div>
              </div>
              <div style="color:#c9d1d9; margin-top:6px;">${escHtml(c.summary || '')}</div>
            </div>
          `;
        }).join('')
      : '<div style="color:#8b949e;">NVD 2.0 üzerinde eşleşen CVE kaydı dönmedi.</div>';

    if (bodyEl) bodyEl.innerHTML = detHtml + cveHtml + warnHtml;
  } catch (e) {
    if (bodyEl) bodyEl.innerHTML = `<span style="color:#ff7b72;">NVD sorgu hatası: ${escHtml(e.message)}</span>`;
    if (badgeEl) badgeEl.textContent = 'Hata';
  } finally {
    if (btn) {
      btn.disabled = !lastValidScan;
      btn.textContent = 'CVE / CVSS Zenginleştir';
    }
  }
}

async function addCveSummaryToBasket() {
  if (!lastCveResult || !lastCveResult.markdown_summary) return;
  const engId = getSelectedEngagementId();
  const targetVal = (lastValidScan && lastValidScan.target) || (activeEngagement ? activeEngagement.target : '');
  const entry = {
    tool: 'nvd_cve_enricher',
    target: targetVal,
    command: 'POST /api/cve/enrich (NIST NVD 2.0)',
    output: lastCveResult.markdown_summary,
    timestamp: new Date().toISOString()
  };

  if (engId) {
    try {
      const res = await fetch(`/api/engagements/${engId}/evidences`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tool: entry.tool,
          target: entry.target,
          command: entry.command,
          output: entry.output
        })
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        alert(err.detail || 'CVE özeti vakaya kaydedilemedi.');
        return;
      }
      await loadEngagements(String(engId));
      return;
    } catch (e) {
      alert('CVE özeti kaydetme isteği başarısız oldu.');
      return;
    }
  }

  const items = loadBasket();
  items.push(entry);
  saveBasket(items);
  renderBasket();
}

let kaliVmPollHandle = null;

function updateKaliVmBadgeUi(data) {
  const badge = document.getElementById('kaliVmStatusBadge');
  const startBtn = document.getElementById('startKaliVmBtn');
  const stopBtn = document.getElementById('stopKaliVmBtn');
  if (!badge) return;
  if (data && data.zap_ready) {
    badge.textContent = 'Kali: ZAP Hazır';
    badge.className = 'badge ok';
    badge.style.background = '#23863633';
    badge.style.color = '#7ee787';
    badge.style.border = '1px solid #2ea043';
  } else if (data && data.vm_running) {
    badge.textContent = 'Kali: Çalışıyor';
    badge.className = 'badge';
    badge.style.background = '#d2992233';
    badge.style.color = '#f0883e';
    badge.style.border = '1px solid #d29922';
  } else {
    badge.textContent = 'Kali: Kapalı';
    badge.className = 'badge';
    badge.style.background = '#21262d';
    badge.style.color = '#8b949e';
    badge.style.border = '1px solid #30363d';
  }
  if (startBtn) startBtn.disabled = Boolean(data && data.vm_running && data.zap_ready);
  if (stopBtn) stopBtn.disabled = Boolean(data && !data.vm_running);
}

async function refreshKaliVmStatus() {
  try {
    const res = await fetch('/api/lab/kali/status');
    if (!res.ok) return null;
    const data = await res.json();
    updateKaliVmBadgeUi(data);
    return data;
  } catch (e) {
    return null;
  }
}

function pollKaliVm(mode) {
  if (kaliVmPollHandle) clearInterval(kaliVmPollHandle);
  let ticks = 0;
  kaliVmPollHandle = setInterval(async () => {
    ticks += 1;
    const st = await refreshKaliVmStatus();
    if ((mode === 'start' && st && st.zap_ready) || (mode === 'stop' && st && !st.vm_running) || ticks >= 15) {
      clearInterval(kaliVmPollHandle);
      kaliVmPollHandle = null;
    }
  }, 3000);
}

async function startKaliVm() {
  const btn = document.getElementById('startKaliVmBtn');
  if (btn) { btn.disabled = true; btn.textContent = 'Başlatılıyor...'; }
  try {
    const res = await fetch('/api/lab/kali/start', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      alert(data.detail || 'Kali VM başlatılamadı.');
    } else {
      updateKaliVmBadgeUi(data);
      if (!data.zap_ready) pollKaliVm('start');
    }
  } catch (e) {
    alert('Kali VM başlatma hatası.');
  } finally {
    if (btn) btn.textContent = 'Kali Başlat (Arka Plan)';
    refreshKaliVmStatus();
  }
}

async function stopKaliVm() {
  const btn = document.getElementById('stopKaliVmBtn');
  if (btn) { btn.disabled = true; btn.textContent = 'Kapatılıyor...'; }
  try {
    const res = await fetch('/api/lab/kali/stop', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      alert(data.detail || 'Kali VM kapatılamadı.');
    } else {
      pollKaliVm('stop');
    }
  } catch (e) {
    alert('Kali VM kapatma hatası.');
  } finally {
    if (btn) btn.textContent = 'Kali Kapat';
    refreshKaliVmStatus();
  }
}

function setLayerPillState(elId, title, stateClass, text) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.className = `layer-pill ${stateClass || ''}`.trim();
  el.innerHTML = `<strong>${escHtml(title)}</strong><span>${escHtml(text)}</span>`;
}

async function startFourLayerScan() {
  const targetInput = document.getElementById('fullScanTargetInput');
  const profileSel = document.getElementById('fullScanProfileSelect');
  const btn = document.getElementById('startFullScanBtn');
  const statusEl = document.getElementById('fullScanStatusText');
  const resultBox = document.getElementById('fullScanResultBox');

  const target = (targetInput ? targetInput.value : '').trim();
  const profile = (profileSel ? profileSel.value : 'fast') || 'fast';
  if (!target) {
    alert('Lütfen yerel bir hedef URL veya IP girin.');
    return;
  }

  if (btn) { btn.disabled = true; btn.textContent = 'Analiz Çalışıyor...'; }
  if (statusEl) { statusEl.textContent = '4 Katman + Ajan Analizi Sürüyor...'; statusEl.className = 'badge ok'; }
  if (resultBox) { resultBox.style.display = 'none'; resultBox.innerHTML = ''; }

  setLayerPillState('layerStatus1', 'Katman 1: Ağ/Servis', 'running', 'Çalışıyor...');
  setLayerPillState('layerStatus2', 'Katman 2: Teknoloji', 'running', 'Sırada / Çalışıyor...');
  setLayerPillState('layerStatus3', 'Katman 3: Şablonlar', 'running', 'Sırada / Çalışıyor...');
  setLayerPillState('layerStatus4', 'Katman 4: OWASP ZAP', 'running', 'Sırada / Çalışıyor...');

  try {
    const res = await fetch('/api/lab/kali/full-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, profile })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const errMsg = data.detail || '4 katmanlı analiz başarısız oldu.';
      if (statusEl) { statusEl.textContent = 'Hata'; statusEl.className = 'badge err'; }
      setLayerPillState('layerStatus1', 'Katman 1: Ağ/Servis', 'err', 'Durduruldu');
      setLayerPillState('layerStatus2', 'Katman 2: Teknoloji', 'err', 'Durduruldu');
      setLayerPillState('layerStatus3', 'Katman 3: Şablonlar', 'err', 'Durduruldu');
      setLayerPillState('layerStatus4', 'Katman 4: OWASP ZAP', 'err', 'Durduruldu');
      if (resultBox) {
        resultBox.style.display = 'block';
        resultBox.innerHTML = `<div style="color:#ff7b72;"><strong>Hata:</strong> ${escHtml(errMsg)}</div>`;
      }
      return;
    }

    const ls = data.layers_summary || {};
    const layerMeta = [
      ['layerStatus1', 'Katman 1: Ağ/Servis', ls.layer_1_nmap],
      ['layerStatus2', 'Katman 2: Teknoloji', ls.layer_2_whatweb],
      ['layerStatus3', 'Katman 3: Şablonlar', ls.layer_3_nuclei],
      ['layerStatus4', 'Katman 4: OWASP ZAP', ls.layer_4_zap]
    ];
    for (const [elId, title, info] of layerMeta) {
      if (!info) continue;
      if (info.ok) {
        setLayerPillState(elId, title, 'ok', `Tamamlandı (${info.findings_count || 0} bulgu)`);
      } else {
        setLayerPillState(elId, title, 'err', info.error ? `Hata: ${info.error.slice(0, 60)}` : 'Hata');
      }
    }

    const gaps = data.coverage_gaps || [];
    if (statusEl) {
      statusEl.textContent = gaps.length ? 'Eksik Tamamlandı' : 'Tamamlandı';
      statusEl.className = gaps.length ? 'badge err' : 'badge ok';
    }
    if (resultBox) {
      const dist = data.risk_distribution || { high: 0, medium: 0, low: 0 };
      const gate = (data.quality_gate && data.quality_gate.status) || 'UNKNOWN';
      const gapNote = gaps.length
        ? `<div style="color:#ff7b72; margin-bottom:8px;"><strong>Eksik kapsam:</strong> ${gaps.length} katman sonuç üretmedi. Bulgu olmaması hedefin güvenli olduğu anlamına gelmez.</div>`
        : '';
      const reportLinks = data.report_filename
        ? `<div class="scan-report-bar">
             <strong>Oluşturulan Rapor:</strong> <code>${escHtml(data.report_filename)}</code>
             <a class="btn-back" href="${escHtml(data.report_download_url)}" download>Raporu İndir (.md)</a>
             <a class="btn-back" href="${escHtml(data.report_pdf_url)}" download>PDF İndir</a>
             <a class="btn-back" href="/">Ana Panelde Görüntüle</a>
           </div>`
        : '';

      const layerRows = layerMeta.map(([, title, info]) => {
        if (!info) return '';
        const preview = info.ok
          ? (info.stdout_preview ? `<div class="basket-meta">${escHtml(info.stdout_preview.slice(0, 260))}</div>` : '')
          : `<div style="color:#ff7b72; font-size:12px;">${escHtml(info.error || 'Katman çalıştırılamadı.')}</div>`;
        return `<div class="cve-item">
          <div><strong>${escHtml(title)}</strong> · ${info.ok ? '<span style="color:#7ee787;">OK</span>' : '<span style="color:#ff7b72;">HATA</span>'} (${info.findings_count || 0} bulgu)</div>
          ${preview}
        </div>`;
      }).join('');

      resultBox.style.display = 'block';
      resultBox.innerHTML = `
        <div style="display:flex; gap:12px; flex-wrap:wrap; align-items:center; margin-bottom:8px;">
          <span><strong>Hedef:</strong> <code>${escHtml(data.target)}</code></span>
          <span><strong>Doğrulanan:</strong> ${data.verified_count || 0}</span>
          <span><strong>Elenen FP:</strong> ${data.false_positives_filtered || 0}</span>
          <span><strong>Risk:</strong> H:${dist.high || 0} · M:${dist.medium || 0} · L:${dist.low || 0}</span>
          <span class="badge ${gate === 'PASS' ? 'ok' : 'err'}">Gate: ${escHtml(gate)}</span>
        </div>
        ${gapNote}
        ${layerRows}
        ${reportLinks}
      `;
    }
  } catch (e) {
    if (statusEl) { statusEl.textContent = 'Bağlantı Hatası'; statusEl.className = 'badge err'; }
    if (resultBox) {
      resultBox.style.display = 'block';
      resultBox.innerHTML = `<div style="color:#ff7b72;">İstek hatası: ${escHtml(e.message)}</div>`;
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '4 Katmanlı Analizi Başlat'; }
  }
}

async function init() {
  renderBasket();
  await loadEngagements();
  refreshKaliVmStatus();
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
  const cveBtn = document.getElementById('enrichCveBtn');

  lastValidScan = null;
  lastCveResult = null;
  if (sendBtn) sendBtn.disabled = true;
  if (basketBtn) basketBtn.disabled = true;
  if (cveBtn) cveBtn.disabled = true;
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
      if (cveBtn) cveBtn.disabled = false;
    }
  }
}

init();
</script>
</body>
</html>"""