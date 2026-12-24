/* =============================================
   SIEM Rule Tester - Frontend App
   ============================================= */
const API = '/api';

let allRules = [];
let config = {};
let monitorInterval = null;
let clockInterval = null;
let countdownInterval = null;
let currentMonResults = [];
let scheduleData = {};
let historySessions = [];

function getApiHeaders(extra = {}) {
  const headers = { ...extra };
  const token = sessionStorage.getItem('siem_api_token');
  if (token) headers['X-API-Key'] = token;
  return headers;
}

async function apiFetch(path, options = {}) {
  const opts = { ...options, headers: getApiHeaders(options.headers || {}) };
  let resp = await fetch(`${API}${path}`, opts);
  if (resp.status === 401) {
    const token = window.prompt('กรุณากรอก API Token (SIEM_API_TOKEN):');
    if (token) {
      sessionStorage.setItem('siem_api_token', token.trim());
      opts.headers = getApiHeaders(options.headers || {});
      resp = await fetch(`${API}${path}`, opts);
    }
  }
  return resp;
}

// ============================================================
// Init
// ============================================================
document.addEventListener('DOMContentLoaded', async () => {
  initParticles();
  startClock();
  await loadConfig();
  await loadRules();
  renderCategoryList();
  renderRulesGrid();
  renderIPList();
  loadScheduleUI();
  loadHistory();
  loadSettings();
  checkServerStatus();
  setInterval(checkServerStatus, 5000);
  startMonitorPolling();
});

// ============================================================
// Particles
// ============================================================
function initParticles() {
  const container = document.getElementById('particles');
  for (let i = 0; i < 30; i++) {
    const p = document.createElement('div');
    p.className = 'particle';
    p.style.left = Math.random() * 100 + 'vw';
    p.style.animationDuration = (Math.random() * 15 + 10) + 's';
    p.style.animationDelay = (Math.random() * 15) + 's';
    p.style.width = p.style.height = (Math.random() * 3 + 1) + 'px';
    container.appendChild(p);
  }
}

// ============================================================
// Clock
// ============================================================
function startClock() {
  const update = () => {
    const now = new Date();
    const timeStr = now.toLocaleTimeString('th-TH', { hour12: false });
    const dateStr = now.toLocaleDateString('th-TH');
    document.getElementById('clock').textContent = `${dateStr} ${timeStr}`;
  };
  update();
  clockInterval = setInterval(update, 1000);
}

// ============================================================
// Navigation
// ============================================================
function showPage(pageId) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById(`page-${pageId}`).classList.add('active');
  document.querySelector(`[data-page="${pageId}"]`).classList.add('active');
  document.getElementById('breadcrumb').textContent = getBreadcrumb(pageId);
}

function getBreadcrumb(pageId) {
  const names = {
    dashboard: 'Dashboard', monitor: 'Live Monitor', rules: 'SIEM Rules',
    targets: 'Target IPs', schedule: 'Auto Schedule', history: 'History', settings: 'Settings'
  };
  return names[pageId] || pageId;
}

function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('open');
}

// ============================================================
// Server Status
// ============================================================
async function checkServerStatus() {
  try {
    const resp = await apiFetch('/rules', { signal: AbortSignal.timeout(3000) });
    if (resp.ok) {
      document.getElementById('server-status-dot').className = 'status-dot online';
      document.getElementById('server-status-text').textContent = 'Connected';
    }
  } catch {
    document.getElementById('server-status-dot').className = 'status-dot offline';
    document.getElementById('server-status-text').textContent = 'Offline';
  }
}

// ============================================================
// Load Data
// ============================================================
async function loadConfig() {
  try {
    const resp = await apiFetch('/config');
    config = await resp.json();
  } catch {
    config = {};
  }
}

async function loadRules() {
  try {
    const resp = await apiFetch('/rules');
    allRules = await resp.json();
  } catch {
    allRules = [];
  }
}

// ============================================================
// Dashboard
// ============================================================
function updateDashboardStats(results) {
  const total = results.length;
  const pass = results.filter(r => r.status === 'PASS').length;
  const fail = results.filter(r => r.status === 'FAIL').length + results.filter(r => r.status === 'ERROR').length;
  const rate = total > 0 ? Math.round(pass / total * 100) : null;

  document.getElementById('stat-total').textContent = total || allRules.length;
  document.getElementById('stat-pass').textContent = pass;
  document.getElementById('stat-fail').textContent = fail;
  document.getElementById('stat-rate').textContent = rate !== null ? rate + '%' : '—';

  // Ring
  const ring = document.getElementById('ring-path');
  if (rate !== null) {
    const circ = 100;
    ring.style.strokeDasharray = `${rate} ${circ - rate}`;
    ring.style.stroke = rate >= 80 ? '#00f5a0' : rate >= 50 ? '#ffa94d' : '#ff4d6d';
  }

  // Recent results
  const recentEl = document.getElementById('recent-results-list');
  if (results.length > 0) {
    const recent = results.slice(-8).reverse();
    recentEl.innerHTML = recent.map(r => `
      <div class="recent-item">
        <span class="badge ${getBadgeClass(r.status)}">${escapeHtml(r.status)}</span>
        <span class="recent-rule">#${escapeHtml(r.rule_id)} ${escapeHtml(r.rule_name)}</span>
        <span class="recent-ip">${escapeHtml(r.ip)}</span>
      </div>
    `).join('');
  } else {
    recentEl.innerHTML = '<div class="empty-state">ยังไม่มีผลการทดสอบ</div>';
  }
}

function renderCategoryList() {
  const cats = {};
  allRules.forEach(r => {
    cats[r.category] = (cats[r.category] || 0) + 1;
  });
  const total = allRules.length || 1;
  const el = document.getElementById('category-list');
  el.innerHTML = Object.entries(cats).map(([cat, count]) => `
    <div class="category-item">
      <span class="category-name">${escapeHtml(cat)}</span>
      <div class="category-bar-wrap">
        <div class="category-bar" style="width:${(count/total*100).toFixed(1)}%"></div>
      </div>
      <span class="category-count">${count}</span>
    </div>
  `).join('');
}

// ============================================================
// ============================================================
// Rules Grid & Per-Rule Configuration
// ============================================================
let editingRuleId = null;
let editingRuleTempIps = [];
let editingRuleUseCustom = false;
let editingRuleIdForEdit = null;

function renderRulesGrid(filter = '', catFilter = '') {
  const enabledRules = config.enabled_rules || allRules.map(r => r.id);
  const ruleIpMap = config.rule_ip_map || {};
  const globalIps = config.target_ips || [];
  const cats = [...new Set(allRules.map(r => r.category))];

  // Update header count
  const countHeader = document.getElementById('rule-count-header');
  if (countHeader) countHeader.textContent = allRules.length;

  // Update custom IP badge in header
  const customCount = Object.keys(ruleIpMap).filter(k => Array.isArray(ruleIpMap[k]) && ruleIpMap[k].length > 0).length;
  const customSummaryEl = document.getElementById('custom-ip-summary');
  if (customSummaryEl) {
    if (customCount > 0) {
      customSummaryEl.style.display = 'inline-flex';
      customSummaryEl.textContent = `🎯 ${customCount} Custom IP Rules`;
    } else {
      customSummaryEl.style.display = 'none';
    }
  }

  // Populate category filter
  const catSel = document.getElementById('rule-cat-filter');
  if (catSel) {
    const currentVal = catSel.value;
    catSel.innerHTML = '<option value="">หมวดหมู่ทั้งหมด</option>';
    cats.forEach(cat => {
      const opt = document.createElement('option');
      opt.value = cat; opt.textContent = cat;
      if (cat === currentVal) opt.selected = true;
      catSel.appendChild(opt);
    });
  }

  const filtered = allRules.filter(r => {
    const searchTarget = `${r.name} ${r.description} ${r.condition || ''} ${r.device || ''} ${r.category}`.toLowerCase();
    const matchText = !filter || searchTarget.includes(filter.toLowerCase());
    const matchCat = !catFilter || r.category === catFilter;
    return matchText && matchCat;
  });

  const grid = document.getElementById('rules-grid');
  if (filtered.length === 0) {
    grid.innerHTML = '<div class="empty-state" style="grid-column: 1/-1;">ไม่พบ Rule ที่ตรงกับเงื่อนไขการค้นหา</div>';
    return;
  }

  grid.innerHTML = filtered.map(r => {
    const ruleIdNum = Number(r.id) || 0;
    const enabled = enabledRules.includes(r.id);
    const customIps = ruleIpMap[String(r.id)];
    const hasCustom = Array.isArray(customIps) && customIps.length > 0;
    const safePriority = ['P1', 'P2', 'P3'].includes(r.priority) ? r.priority : 'P2';
    
    let ipBadgeHtml = '';
    if (hasCustom) {
      ipBadgeHtml = `<span class="rule-ip-info custom" title="Custom IPs: ${escapeHtml(customIps.join(', '))}">🎯 ${customIps.length} Custom IP${customIps.length > 1 ? 's' : ''}</span>`;
    } else {
      ipBadgeHtml = `<span class="rule-ip-info" title="Using Global Targets (${escapeHtml(globalIps.join(', '))})">🎯 Global (${globalIps.length})</span>`;
    }

    const pathBadge = r.path ? `<span class="rule-tag mono" title="HTTP Path">${escapeHtml(r.path)}</span>` : '';

    return `
      <div class="rule-card ${enabled ? 'selected' : ''}" onclick="toggleRuleCard(${ruleIdNum}, this)">
        <div class="rule-card-header">
          <input type="checkbox" class="rule-checkbox" id="rule-cb-${ruleIdNum}" ${enabled ? 'checked' : ''}
            onclick="event.stopPropagation(); toggleRuleCheck(${ruleIdNum}, this)">
          <div style="flex:1;">
            <div class="rule-id">Rule #${ruleIdNum}</div>
            <div class="rule-name">${escapeHtml(r.name)}</div>
          </div>
        </div>

        <div class="rule-desc">${escapeHtml(r.description || 'ไม่มีคำอธิบาย')}</div>

        <div class="rule-condition-box">
          <div class="rule-condition-title">🔍 เงื่อนไข:</div>
          <div class="rule-condition-text">${escapeHtml(r.condition || 'ตามค่ามาตรฐาน')}</div>
          <div class="rule-device-text">🖥️ อุปกรณ์: <strong>${escapeHtml(r.device || 'ทั่วไป')}</strong></div>
        </div>

        <div class="rule-meta">
          <span class="rule-tag">${escapeHtml(r.category)}</span>
          <span class="rule-tag badge-${safePriority.toLowerCase()}">${safePriority}</span>
          <span class="rule-tag mono">${escapeHtml(r.method)}:${r.port !== undefined ? escapeHtml(r.port) : 'any'}</span>
          ${pathBadge}
        </div>

        <div class="rule-card-footer" onclick="event.stopPropagation()">
          ${ipBadgeHtml}
          <div style="display:flex; gap:4px;">
            <button class="btn-rule-edit" onclick="openRuleEditModal(${ruleIdNum})" title="แก้ไขเงื่อนไขและพารามิเตอร์ Rule นี้">✏️ แก้ไข</button>
            <button class="btn-rule-ip" onclick="openRuleIpModal(${ruleIdNum})" title="กำหนด IP ปลายทางเฉพาะ Rule">🎯 IP</button>
            <button class="btn-rule-test" onclick="testSingleRule(${ruleIdNum})" title="ทดสอบเฉพาะ Rule นี้ทันที">⚡ Test</button>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

// ============================================================
// Rule Edit & Condition Customization
// ============================================================
function openRuleEditModal(ruleId) {
  editingRuleIdForEdit = ruleId;
  const rule = allRules.find(r => r.id === ruleId);
  if (!rule) return;

  document.getElementById('rule-edit-modal-title').textContent = `✏️ ปรับแต่งเงื่อนไข Rule #${rule.id}: ${rule.name}`;
  document.getElementById('btn-delete-rule').style.display = allRules.length > 1 ? 'inline-block' : 'none';

  const body = document.getElementById('rule-edit-modal-body');
  body.innerHTML = `
    <div class="form-row-2">
      <div class="form-group">
        <label>ชื่อ Rule (Rule Name) *</label>
        <input type="text" id="edit-rule-name" class="form-input" value="${escapeHtml(rule.name || '')}" placeholder="เช่น SSH Login Failed">
      </div>
      <div class="form-group">
        <label>หมวดหมู่ (Category) *</label>
        <input type="text" id="edit-rule-cat" class="form-input" value="${escapeHtml(rule.category || 'Authentication')}" placeholder="เช่น Authentication, Blacklist, VPN">
      </div>
    </div>

    <div class="form-row-3">
      <div class="form-group">
        <label>Priority *</label>
        <select id="edit-rule-priority" class="form-input">
          <option value="P1" ${rule.priority === 'P1' ? 'selected' : ''}>P1 (Critical)</option>
          <option value="P2" ${rule.priority === 'P2' ? 'selected' : ''}>P2 (High)</option>
          <option value="P3" ${rule.priority === 'P3' ? 'selected' : ''}>P3 (Medium)</option>
        </select>
      </div>
      <div class="form-group">
        <label>Method / Protocol *</label>
        <select id="edit-rule-method" class="form-input" onchange="onMethodChange(this.value)">
          <option value="SSH" ${rule.method === 'SSH' ? 'selected' : ''}>SSH</option>
          <option value="HTTPS" ${rule.method === 'HTTPS' ? 'selected' : ''}>HTTPS</option>
          <option value="HTTP" ${rule.method === 'HTTP' ? 'selected' : ''}>HTTP</option>
          <option value="TCP" ${rule.method === 'TCP' ? 'selected' : ''}>TCP Socket</option>
          <option value="UDP" ${rule.method === 'UDP' ? 'selected' : ''}>UDP</option>
          <option value="LDAP" ${rule.method === 'LDAP' ? 'selected' : ''}>LDAP</option>
        </select>
      </div>
      <div class="form-group">
        <label>Port (0 = Any/Ping) *</label>
        <input type="number" id="edit-rule-port" class="form-input" value="${rule.port !== undefined ? rule.port : 80}" min="0" max="65535">
      </div>
    </div>

    <div class="form-group" id="edit-path-wrap" style="display:${['HTTP', 'HTTPS'].includes(rule.method) ? 'block' : 'none'};">
      <label>URL Path / Endpoint (สำหรับ HTTP/HTTPS)</label>
      <input type="text" id="edit-rule-path" class="form-input mono" value="${escapeHtml(rule.path || '')}" placeholder="เช่น / หรือ /api/v1/login หรือ /admin">
      <span class="form-hint">ระบุ Path เพิ่มเติมสำหรับการทดสอบ HTTP Endpoint</span>
    </div>

    <div class="form-group">
      <label>🔍 เงื่อนไขการตรวจจับ (Detection Condition / Trigger) *</label>
      <input type="text" id="edit-rule-condition" class="form-input" value="${escapeHtml(rule.condition || '')}" placeholder="เช่น Login fail >= 1 ครั้ง, Traffic สูงผิดปกติ, Bypass terminal">
      <span class="form-hint">กำหนดเงื่อนไขที่ SIEM Rule ใช้ในการตรวจจับหรือแจ้งเตือน</span>
    </div>

    <div class="form-group">
      <label>🖥️ อุปกรณ์ / ระบบเป้าหมาย (Target Device / System)</label>
      <input type="text" id="edit-rule-device" class="form-input" value="${escapeHtml(rule.device || '')}" placeholder="เช่น Vcenter, Host, Firewall Fortigate, Active Directory">
    </div>

    <div class="form-group">
      <label>คำอธิบายรายละเอียด (Description)</label>
      <textarea id="edit-rule-desc" class="form-textarea" rows="3" placeholder="อธิบายรายละเอียดการทำงานของ Rule">${escapeHtml(rule.description || '')}</textarea>
    </div>
  `;

  document.getElementById('rule-edit-modal').classList.add('open');
}

function openNewRuleModal() {
  editingRuleIdForEdit = null;
  document.getElementById('rule-edit-modal-title').textContent = '+ สร้าง SIEM Rule ใหม่';
  document.getElementById('btn-delete-rule').style.display = 'none';

  const body = document.getElementById('rule-edit-modal-body');
  body.innerHTML = `
    <div class="form-row-2">
      <div class="form-group">
        <label>ชื่อ Rule (Rule Name) *</label>
        <input type="text" id="edit-rule-name" class="form-input" placeholder="เช่น Custom Port Scan Alert">
      </div>
      <div class="form-group">
        <label>หมวดหมู่ (Category) *</label>
        <input type="text" id="edit-rule-cat" class="form-input" value="Custom" placeholder="เช่น Authentication, Network, Security">
      </div>
    </div>

    <div class="form-row-3">
      <div class="form-group">
        <label>Priority *</label>
        <select id="edit-rule-priority" class="form-input">
          <option value="P1">P1 (Critical)</option>
          <option value="P2" selected>P2 (High)</option>
          <option value="P3">P3 (Medium)</option>
        </select>
      </div>
      <div class="form-group">
        <label>Method / Protocol *</label>
        <select id="edit-rule-method" class="form-input" onchange="onMethodChange(this.value)">
          <option value="TCP" selected>TCP Socket</option>
          <option value="HTTPS">HTTPS</option>
          <option value="HTTP">HTTP</option>
          <option value="SSH">SSH</option>
          <option value="UDP">UDP</option>
          <option value="LDAP">LDAP</option>
        </select>
      </div>
      <div class="form-group">
        <label>Port *</label>
        <input type="number" id="edit-rule-port" class="form-input" value="80" min="0" max="65535">
      </div>
    </div>

    <div class="form-group" id="edit-path-wrap" style="display:none;">
      <label>URL Path / Endpoint (สำหรับ HTTP/HTTPS)</label>
      <input type="text" id="edit-rule-path" class="form-input mono" placeholder="เช่น / หรือ /api/health">
    </div>

    <div class="form-group">
      <label>🔍 เงื่อนไขการตรวจจับ (Detection Condition) *</label>
      <input type="text" id="edit-rule-condition" class="form-input" placeholder="เช่น ตรวจพบ connection ไปยัง sensitive port">
    </div>

    <div class="form-group">
      <label>🖥️ อุปกรณ์ / ระบบเป้าหมาย (Target Device)</label>
      <input type="text" id="edit-rule-device" class="form-input" placeholder="เช่น Database Server, Core Switch">
    </div>

    <div class="form-group">
      <label>คำอธิบายรายละเอียด (Description)</label>
      <textarea id="edit-rule-desc" class="form-textarea" rows="3" placeholder="อธิบายรายละเอียดการทำงาน"></textarea>
    </div>
  `;

  document.getElementById('rule-edit-modal').classList.add('open');
}

function onMethodChange(method) {
  const pathWrap = document.getElementById('edit-path-wrap');
  if (pathWrap) {
    pathWrap.style.display = ['HTTP', 'HTTPS'].includes(method) ? 'block' : 'none';
  }
}

function closeRuleEditModal() {
  document.getElementById('rule-edit-modal').classList.remove('open');
  editingRuleIdForEdit = null;
}

async function saveRuleEdit() {
  const name = document.getElementById('edit-rule-name')?.value?.trim();
  const category = document.getElementById('edit-rule-cat')?.value?.trim() || 'General';
  const priority = document.getElementById('edit-rule-priority')?.value || 'P2';
  const method = document.getElementById('edit-rule-method')?.value || 'TCP';
  const port = parseInt(document.getElementById('edit-rule-port')?.value) || 0;
  const path = document.getElementById('edit-rule-path')?.value?.trim() || '';
  const condition = document.getElementById('edit-rule-condition')?.value?.trim() || '';
  const device = document.getElementById('edit-rule-device')?.value?.trim() || '';
  const description = document.getElementById('edit-rule-desc')?.value?.trim() || '';

  if (!name) {
    toast('กรุณากรอกชื่อ Rule', 'error');
    return;
  }

  const payload = {
    name,
    category,
    priority,
    method,
    port,
    path,
    condition,
    device,
    description
  };

  try {
    let resp;
    if (editingRuleIdForEdit !== null) {
      payload.id = editingRuleIdForEdit;
      resp = await apiFetch('/rules/update', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    } else {
      resp = await apiFetch('/rules/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    }

    const data = await resp.json();
    if (data.error) {
      toast(data.error, 'error');
      return;
    }

    if (data.rules) {
      allRules = data.rules;
    } else {
      await loadRules();
    }

    // Ensure enabled_rules includes the rule
    if (payload.id && config.enabled_rules && !config.enabled_rules.includes(payload.id)) {
      config.enabled_rules.push(payload.id);
      await saveConfig();
    }

    renderCategoryList();
    renderRulesGrid();
    closeRuleEditModal();
    toast(editingRuleIdForEdit !== null ? `บันทึกเงื่อนไข Rule #${editingRuleIdForEdit} เรียบร้อย` : `สร้าง Rule ใหม่เรียบร้อย`, 'success');
  } catch(e) {
    toast(`Error saving rule: ${e.message}`, 'error');
  }
}

async function deleteCurrentRule() {
  if (!editingRuleIdForEdit) return;
  if (!confirm(`ยืนยันการลบ Rule #${editingRuleIdForEdit}?`)) return;

  try {
    const resp = await apiFetch('/rules/delete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: editingRuleIdForEdit })
    });
    const data = await resp.json();
    if (data.rules) allRules = data.rules;
    else await loadRules();

    if (config.enabled_rules) {
      config.enabled_rules = config.enabled_rules.filter(id => id !== editingRuleIdForEdit);
      await saveConfig();
    }

    renderCategoryList();
    renderRulesGrid();
    closeRuleEditModal();
    toast(`ลบ Rule เรียบร้อย`, 'info');
  } catch(e) {
    toast(`Error deleting rule: ${e.message}`, 'error');
  }
}

async function restoreDefaultRules() {
  if (!confirm('ยืนยันการคืนค่า 30 SIEM Rules กลับเป็นค่าเริ่มต้นจากระบบ? การปรับแต่งเงื่อนไขทั้งหมดจะถูกรีเซ็ต')) return;

  try {
    const resp = await apiFetch('/rules/reset-defaults', { method: 'POST' });
    const data = await resp.json();
    if (data.error) {
      toast(data.error, 'error');
      return;
    }
    if (data.rules) allRules = data.rules;
    else await loadRules();

    config.enabled_rules = allRules.map(r => r.id);
    await saveConfig();

    renderCategoryList();
    renderRulesGrid();
    toast('คืนค่า 30 SIEM Rules เริ่มต้นเรียบร้อย', 'success');
  } catch(e) {
    toast(`Error restoring default rules: ${e.message}`, 'error');
  }
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function toggleRuleCard(ruleId, cardEl) {
  const cb = document.getElementById(`rule-cb-${ruleId}`);
  if (!cb) return;
  cb.checked = !cb.checked;
  toggleRuleCheck(ruleId, cb);
  cardEl.classList.toggle('selected', cb.checked);
}

function toggleRuleCheck(ruleId, cb) {
  if (!config.enabled_rules) config.enabled_rules = allRules.map(r => r.id);
  if (cb.checked) {
    if (!config.enabled_rules.includes(ruleId)) config.enabled_rules.push(ruleId);
  } else {
    config.enabled_rules = config.enabled_rules.filter(id => id !== ruleId);
  }
  const card = document.querySelector(`.rule-card:has(#rule-cb-${ruleId})`);
  if (card) card.classList.toggle('selected', cb.checked);
}

function filterRules() {
  const filter = document.getElementById('rule-search').value;
  const catFilter = document.getElementById('rule-cat-filter').value;
  renderRulesGrid(filter, catFilter);
}

function selectAllRules(select) {
  allRules.forEach(r => {
    const cb = document.getElementById(`rule-cb-${r.id}`);
    if (cb) {
      cb.checked = select;
      const card = cb.closest('.rule-card');
      if (card) card.classList.toggle('selected', select);
    }
  });
  config.enabled_rules = select ? allRules.map(r => r.id) : [];
}

async function saveRuleSelection() {
  config.enabled_rules = allRules
    .filter(r => document.getElementById(`rule-cb-${r.id}`)?.checked)
    .map(r => r.id);
  await saveConfig();
  toast('บันทึก Rule Selection เรียบร้อย', 'success');
}

// ============================================================
// Rule IP Assignment Modal Logic
// ============================================================
function openRuleIpModal(ruleId) {
  editingRuleId = ruleId;
  const rule = allRules.find(r => r.id === ruleId);
  if (!rule) return;

  const globalIps = config.target_ips || [];
  const ruleIpMap = config.rule_ip_map || {};
  const currentCustomIps = ruleIpMap[String(ruleId)];

  editingRuleUseCustom = Array.isArray(currentCustomIps) && currentCustomIps.length > 0;
  editingRuleTempIps = editingRuleUseCustom ? [...currentCustomIps] : [...globalIps];

  document.getElementById('rule-ip-modal-title').textContent = `🎯 กำหนด IP ปลายทาง: Rule #${rule.id} (${rule.name})`;
  renderRuleIpModalContent();
  document.getElementById('rule-ip-modal').classList.add('open');
}

function renderRuleIpModalContent() {
  const rule = allRules.find(r => r.id === editingRuleId);
  if (!rule) return;
  const globalIps = config.target_ips || [];

  const body = document.getElementById('rule-ip-modal-body');
  body.innerHTML = `
    <div style="margin-bottom:16px; padding:10px 14px; background:rgba(255,255,255,0.03); border-radius:8px; border:1px solid var(--border); font-size:12px;">
      <div style="color:var(--text-muted); margin-bottom:4px;">Rule Information</div>
      <div style="font-weight:600; color:var(--text-primary);">#${escapeHtml(rule.id)} ${escapeHtml(rule.name)}</div>
      <div style="color:var(--text-secondary); margin-top:2px;">Method: <span class="mono">${escapeHtml(rule.method)}:${escapeHtml(rule.port || 'any')}</span> | Category: ${escapeHtml(rule.category)} | Priority: ${escapeHtml(rule.priority)}</div>
    </div>

    <!-- Option A: Global IPs -->
    <div class="ip-picker-opt ${!editingRuleUseCustom ? 'active' : ''}" onclick="setRuleIpMode(false)">
      <input type="radio" name="rule-ip-mode" class="ip-picker-radio" ${!editingRuleUseCustom ? 'checked' : ''}>
      <div style="flex:1;">
        <div style="font-size:13px; font-weight:600; color:var(--text-primary);">🌐 ใช้ Global Target IPs ทั้งหมด (Default)</div>
        <div style="font-size:11px; color:var(--text-muted); margin-top:4px;">
          ใช้ IP ส่วนกลางจากหน้า Target IPs: <span class="mono" style="color:var(--accent-cyan)">${globalIps.length > 0 ? escapeHtml(globalIps.join(', ')) : 'ยังไม่มี Global IP'}</span>
        </div>
      </div>
    </div>

    <!-- Option B: Custom IPs for this rule -->
    <div class="ip-picker-opt ${editingRuleUseCustom ? 'active' : ''}" onclick="setRuleIpMode(true)">
      <input type="radio" name="rule-ip-mode" class="ip-picker-radio" ${editingRuleUseCustom ? 'checked' : ''}>
      <div style="flex:1;">
        <div style="font-size:13px; font-weight:600; color:var(--text-primary);">🎯 กำหนด IP เฉพาะสำหรับ Rule นี้</div>
        <div style="font-size:11px; color:var(--text-muted); margin-top:4px;">
          เลือกจากรายการ Global IPs หรือกรอก IP เฉพาะสำหรับ Rule นี้
        </div>
      </div>
    </div>

    <!-- Custom IP Selector Section (shown when custom mode is active) -->
    <div id="custom-ip-controls" style="display:${editingRuleUseCustom ? 'block' : 'none'}; margin-top:16px; padding:14px; background:rgba(0,0,0,0.25); border-radius:10px; border:1px solid var(--border);">
      <div style="font-size:12px; font-weight:600; color:var(--text-secondary); margin-bottom:8px;">
        1. ติ๊กเลือกจาก Global Target IPs:
      </div>
      <div class="ip-checkbox-grid">
        ${globalIps.length === 0 ? '<div style="color:var(--text-muted); font-size:11px; padding:8px;">ไม่มี Global IP ในระบบ (ไปเพิ่มได้ที่หน้า Target IPs)</div>' : ''}
        ${globalIps.map(ip => {
          const isChecked = editingRuleTempIps.includes(ip);
          const safeIp = escapeHtml(ip);
          return `
            <label class="ip-check-item ${isChecked ? 'checked' : ''}" onclick="event.stopPropagation()">
              <input type="checkbox" data-ip="${safeIp}" ${isChecked ? 'checked' : ''} onchange="toggleIpInModal(this.dataset.ip, this.checked)">
              <span>${safeIp}</span>
            </label>
          `;
        }).join('')}
      </div>

      <div style="font-size:12px; font-weight:600; color:var(--text-secondary); margin-top:14px; margin-bottom:8px;">
        2. หรือพิมพ์เพิ่ม IP เฉพาะสำหรับ Rule นี้:
      </div>
      <div style="display:flex; gap:8px;">
        <input type="text" id="modal-custom-ip-input" class="form-input" placeholder="เช่น 10.0.0.50 หรือ server.local" style="flex:1; padding:8px 12px; font-size:12px;" onkeydown="if(event.key==='Enter') addCustomIpToModal()">
        <button class="btn-primary" onclick="addCustomIpToModal()" style="padding:8px 16px; font-size:12px;">+ Add IP</button>
      </div>

      <div style="font-size:12px; font-weight:600; color:var(--text-secondary); margin-top:14px; margin-bottom:6px;">
        รายการ IP ที่จะทดสอบกับ Rule นี้ (${editingRuleTempIps.length}):
      </div>
      <div class="ip-chips-wrap">
        ${editingRuleTempIps.length === 0 ? '<span style="color:var(--accent-orange); font-size:11px;">⚠️ ยังไม่ได้เลือก IP สำหรับ Rule นี้</span>' : ''}
        ${editingRuleTempIps.map(ip => {
          const safeIp = escapeHtml(ip);
          return `
          <span class="ip-chip">
            <span>${safeIp}</span>
            <button class="ip-chip-remove" data-ip="${safeIp}" onclick="removeCustomIpFromModal(this.dataset.ip)" title="ลบ IP นี้">✕</button>
          </span>
        `;
        }).join('')}
      </div>
    </div>
  `;
}

function setRuleIpMode(isCustom) {
  editingRuleUseCustom = isCustom;
  if (!isCustom) {
    editingRuleTempIps = [...(config.target_ips || [])];
  }
  renderRuleIpModalContent();
}

function toggleIpInModal(ip, checked) {
  if (checked) {
    if (!editingRuleTempIps.includes(ip)) editingRuleTempIps.push(ip);
  } else {
    editingRuleTempIps = editingRuleTempIps.filter(item => item !== ip);
  }
  renderRuleIpModalContent();
}

function addCustomIpToModal() {
  const input = document.getElementById('modal-custom-ip-input');
  const ip = input ? input.value.trim() : '';
  if (!ip) return;
  if (!editingRuleTempIps.includes(ip)) {
    editingRuleTempIps.push(ip);
  }
  input.value = '';
  renderRuleIpModalContent();
}

function removeCustomIpFromModal(ip) {
  editingRuleTempIps = editingRuleTempIps.filter(item => item !== ip);
  renderRuleIpModalContent();
}

function closeRuleIpModal() {
  document.getElementById('rule-ip-modal').classList.remove('open');
  editingRuleId = null;
}

async function saveCurrentRuleIp() {
  if (!editingRuleId) return;
  if (!config.rule_ip_map) config.rule_ip_map = {};

  if (!editingRuleUseCustom || editingRuleTempIps.length === 0) {
    delete config.rule_ip_map[String(editingRuleId)];
  } else {
    config.rule_ip_map[String(editingRuleId)] = editingRuleTempIps;
  }

  await saveConfig();
  renderRulesGrid();
  closeRuleIpModal();
  toast(`บันทึกการตั้งค่า IP สำหรับ Rule #${editingRuleId} เรียบร้อย`, 'success');
}

async function resetCurrentRuleIp() {
  if (!editingRuleId) return;
  if (config.rule_ip_map) {
    delete config.rule_ip_map[String(editingRuleId)];
  }
  await saveConfig();
  renderRulesGrid();
  closeRuleIpModal();
  toast(`รีเซ็ต Rule #${editingRuleId} เป็น Global IPs แล้ว`, 'info');
}

async function resetAllRuleIps() {
  if (!confirm('ยืนยันการรีเซ็ตทุก Rule ให้ใช้ Global Target IPs ทั้งหมด?')) return;
  config.rule_ip_map = {};
  await saveConfig();
  renderRulesGrid();
  toast('รีเซ็ตทุก Rule กลับเป็น Global Target IPs เรียบร้อย', 'success');
}

async function testSingleRule(ruleId) {
  const rule = allRules.find(r => r.id === ruleId);
  if (!rule) return;

  const ruleIpMap = config.rule_ip_map || {};
  const globalIps = config.target_ips || [];
  const ips = ruleIpMap[String(ruleId)] || globalIps;

  if (!ips || ips.length === 0) {
    toast(`กรุณากำหนด IP สำหรับ Rule #${ruleId} ก่อนทดสอบ`, 'error');
    openRuleIpModal(ruleId);
    return;
  }

  const targetIp = ips[0];
  toast(`⚡ กำลังทดสอบ Rule #${ruleId} กับ ${targetIp}...`, 'info');

  try {
    const resp = await apiFetch('/rules/test-single', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule_id: ruleId, ip: targetIp })
    });
    const result = await resp.json();
    if (result.status === 'PASS') {
      toast(`✅ Rule #${ruleId} PASS (${result.response_time}s) on ${targetIp}`, 'success');
    } else {
      toast(`❌ Rule #${ruleId} ${result.status}: ${result.error || 'Failed'}`, 'error');
    }
  } catch(e) {
    toast(`Error testing rule: ${e.message}`, 'error');
  }
}

// ============================================================
// Target IPs
// ============================================================
function renderIPList() {
  const ips = config.target_ips || [];
  const el = document.getElementById('ip-list');
  if (ips.length === 0) {
    el.innerHTML = '<div class="empty-state">ยังไม่มี IP เป้าหมาย</div>';
    return;
  }
  el.innerHTML = ips.map((ip, i) => `
    <div class="ip-item">
      <div>
        <div class="ip-addr">${escapeHtml(ip)}</div>
      </div>
      <button class="ip-delete" onclick="removeIP(${i})">🗑</button>
    </div>
  `).join('');
}

function addTargetIP() {
  const ip = document.getElementById('new-ip').value.trim();
  if (!ip) { toast('กรุณากรอก IP Address', 'error'); return; }
  if (!config.target_ips) config.target_ips = [];
  if (config.target_ips.includes(ip)) { toast('IP นี้มีอยู่แล้ว', 'error'); return; }
  config.target_ips.push(ip);
  document.getElementById('new-ip').value = '';
  document.getElementById('new-ip-note').value = '';
  renderIPList();
  toast(`เพิ่ม ${ip} เรียบร้อย`, 'success');
}

function addBulkIPs() {
  const text = document.getElementById('bulk-ips').value.trim();
  if (!text) return;
  const ips = text.split('\n').map(l => l.trim()).filter(l => l);
  let added = 0;
  if (!config.target_ips) config.target_ips = [];
  ips.forEach(ip => {
    if (ip && !config.target_ips.includes(ip)) {
      config.target_ips.push(ip);
      added++;
    }
  });
  document.getElementById('bulk-ips').value = '';
  renderIPList();
  toast(`เพิ่ม ${added} IPs เรียบร้อย`, 'success');
}

function removeIP(index) {
  config.target_ips.splice(index, 1);
  renderIPList();
}

function clearAllIPs() {
  if (!confirm('ยืนยันการลบ IP ทั้งหมด?')) return;
  config.target_ips = [];
  renderIPList();
  toast('ลบ IP ทั้งหมดแล้ว', 'info');
}

async function saveTargetSettings() {
  config.test_count = parseInt(document.getElementById('test-count').value) || 1;
  config.timeout = parseInt(document.getElementById('test-timeout').value) || 5;
  config.delay_between_tests = parseFloat(document.getElementById('test-delay').value) || 1;
  await saveConfig();
  renderIPList();
  toast('บันทึก Target Settings เรียบร้อย', 'success');
}

function loadTargetUI() {
  document.getElementById('test-count').value = config.test_count || 1;
  document.getElementById('test-timeout').value = config.timeout || 5;
  document.getElementById('test-delay').value = config.delay_between_tests || 1;
}

// ============================================================
// Test Execution
// ============================================================
async function startTest() {
  const enabledRules = config.enabled_rules || allRules.map(r => r.id);
  const ruleIpMap = config.rule_ip_map || {};
  const globalIps = config.target_ips || [];

  let hasValidTarget = globalIps.length > 0;
  if (!hasValidTarget) {
    for (const rId of enabledRules) {
      if (ruleIpMap[String(rId)] && ruleIpMap[String(rId)].length > 0) {
        hasValidTarget = true;
        break;
      }
    }
  }

  if (!hasValidTarget) {
    toast('กรุณาเพิ่ม Target IP หรือกำหนด IP ให้กับ Rule ก่อนทดสอบ', 'error');
    showPage('targets');
    return;
  }
  try {
    const resp = await apiFetch('/test/start', { method: 'POST' });
    const data = await resp.json();
    if (data.error) {
      toast(data.error, 'error');
    } else {
      toast('เริ่มการทดสอบแล้ว', 'success');
      showPage('monitor');
      document.getElementById('running-badge').style.display = 'inline';
    }
  } catch(e) {
    toast('ไม่สามารถเชื่อมต่อ server ได้', 'error');
  }
}

async function stopTest() {
  try {
    await apiFetch('/test/stop', { method: 'POST' });
    toast('หยุดการทดสอบแล้ว', 'info');
  } catch { toast('Error stopping test', 'error'); }
}

// ============================================================
// Monitor Polling
// ============================================================
function startMonitorPolling() {
  if (monitorInterval) clearInterval(monitorInterval);
  monitorInterval = setInterval(pollMonitor, 1500);
}

async function pollMonitor() {
  try {
    const resp = await apiFetch('/test/status');
    const state = await resp.json();

    // Update monitor page
    const running = state.running;
    const progress = state.progress || 0;
    const total = state.total || 0;
    const pct = total > 0 ? Math.round(progress / total * 100) : 0;

    document.getElementById('mon-progress-bar').style.width = pct + '%';
    document.getElementById('mon-progress-text').textContent = `${progress} / ${total}`;
    document.getElementById('mon-current-rule').textContent = state.current_rule || (running ? 'กำลังทดสอบ...' : 'Waiting...');
    document.getElementById('mon-current-ip').textContent = state.current_ip || '—';
    document.getElementById('mon-session-id').textContent = state.session_id || '—';

    if (state.start_time) {
      document.getElementById('mon-start-time').textContent = new Date(state.start_time).toLocaleString('th-TH');
    }

    // Status badge
    const badge = document.getElementById('mon-status-badge');
    if (running) {
      badge.innerHTML = '<span class="badge badge-running">▶ Running</span>';
      document.getElementById('running-badge').style.display = 'inline';
    } else {
      badge.innerHTML = '<span class="badge badge-idle">● Idle</span>';
      document.getElementById('running-badge').style.display = 'none';
    }

    // Update results table
    if (state.results && state.results.length > 0) {
      currentMonResults = state.results;
      renderMonTable(currentMonResults);
      updateDashboardStats(currentMonResults);
    }

    // When done, refresh history
    if (!running && state.progress > 0 && state.progress === state.total) {
      loadHistory();
    }
  } catch { /* silent */ }
}

function renderMonTable(results) {
  const search = document.getElementById('mon-search')?.value?.toLowerCase() || '';
  const statusFilter = document.getElementById('mon-filter-status')?.value || '';

  const filtered = results.filter(r => {
    const matchSearch = !search || r.rule_name.toLowerCase().includes(search) || r.ip.includes(search);
    const matchStatus = !statusFilter || r.status === statusFilter;
    return matchSearch && matchStatus;
  });

  const tbody = document.getElementById('mon-results-body');
  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-row">ยังไม่มีผลการทดสอบ</td></tr>';
    return;
  }

  // Show newest first
  const sorted = [...filtered].reverse();
  tbody.innerHTML = sorted.map(r => `
    <tr>
      <td><strong>#${escapeHtml(r.rule_id)}</strong> ${escapeHtml(r.rule_name)}</td>
      <td class="mono">${escapeHtml(r.ip)}</td>
      <td>${escapeHtml(r.method || '—')}</td>
      <td class="mono">${escapeHtml(r.port || '—')}</td>
      <td><span class="badge ${getBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
      <td class="mono">${escapeHtml(r.response_time)}s</td>
      <td style="color:${r.status === 'PASS' ? 'var(--text-muted)' : 'var(--accent-red)'}; font-size:11px; max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(r.error || '')}">${escapeHtml(r.error || '—')}</td>
      <td style="font-size:11px; color:var(--text-muted)">${escapeHtml(new Date(r.timestamp).toLocaleTimeString('th-TH'))}</td>
    </tr>
  `).join('');
}

function filterMonResults() {
  if (currentMonResults.length > 0) renderMonTable(currentMonResults);
}

// ============================================================
// Schedule & Pre-Test Notifications
// ============================================================
async function loadScheduleUI() {
  try {
    const resp = await apiFetch('/schedule');
    scheduleData = await resp.json();
  } catch { scheduleData = {}; }

  const mode = scheduleData.mode || 'quarterly';
  document.getElementById('sched-enabled').checked = scheduleData.enabled || false;
  document.getElementById('sched-mode').value = mode;
  document.getElementById('sched-quarterly-days').value = scheduleData.quarterly_days || 90;
  document.getElementById('sched-monthly-days').value = scheduleData.monthly_days || 30;
  document.getElementById('sched-interval').value = scheduleData.interval_minutes || 60;
  document.getElementById('sched-pre-notify').checked = scheduleData.pre_notify_enabled !== false;
  document.getElementById('sched-pre-advance').value = scheduleData.pre_notify_advance_minutes || 1440;

  scheduleToggle();
  schedModeChange();
  preNotifyToggle();
  updateSchedStatus();
}

function scheduleToggle() {
  const enabled = document.getElementById('sched-enabled').checked;
  document.getElementById('sched-status-text').textContent = enabled ? 'Enabled' : 'Disabled';
}

function preNotifyToggle() {
  const enabled = document.getElementById('sched-pre-notify').checked;
  const wrap = document.getElementById('pre-notify-advance-wrap');
  if (wrap) wrap.style.display = enabled ? 'block' : 'none';
}

function schedModeChange() {
  const mode = document.getElementById('sched-mode').value;
  document.getElementById('sched-quarterly-wrap').style.display = mode === 'quarterly' ? 'block' : 'none';
  document.getElementById('sched-monthly-wrap').style.display = mode === 'monthly' ? 'block' : 'none';
  document.getElementById('sched-interval-wrap').style.display = mode === 'interval' ? 'block' : 'none';
  document.getElementById('sched-daily-wrap').style.display = mode === 'daily' ? 'block' : 'none';
  document.getElementById('sched-weekly-wrap').style.display = mode === 'weekly' ? 'block' : 'none';
}

async function saveSchedule() {
  const enabled = document.getElementById('sched-enabled').checked;
  const mode = document.getElementById('sched-mode').value;
  const quarterly_days = parseInt(document.getElementById('sched-quarterly-days')?.value) || 90;
  const monthly_days = parseInt(document.getElementById('sched-monthly-days')?.value) || 30;
  const interval_minutes = parseInt(document.getElementById('sched-interval')?.value) || 60;
  const pre_notify_enabled = document.getElementById('sched-pre-notify').checked;
  const pre_notify_advance_minutes = parseInt(document.getElementById('sched-pre-advance').value) || 1440;

  const data = {
    enabled,
    mode,
    quarterly_days,
    monthly_days,
    interval_minutes,
    pre_notify_enabled,
    pre_notify_advance_minutes,
  };

  try {
    const resp = await apiFetch('/schedule', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    const result = await resp.json();
    if (result.schedule) {
      scheduleData = result.schedule;
    } else {
      scheduleData = data;
    }
    updateSchedStatus();
    toast('บันทึก Schedule เรียบร้อย', 'success');
  } catch { toast('Error saving schedule', 'error'); }
}

async function testPreNotify() {
  toast('กำลังส่งข้อความทดสอบ Pre-Alert...', 'info');
  try {
    const resp = await apiFetch('/schedule/test-pre-notify', { method: 'POST' });
    const data = await resp.json();
    if (data.success) {
      toast('✅ ส่ง Pre-Alert แจ้งเตือนล่วงหน้าสำเร็จ!', 'success');
    } else {
      toast('❌ ส่งไม่สำเร็จ กรุณาตรวจสอบการตั้งค่า Discord/LINE ใน Settings', 'error');
    }
  } catch(e) {
    toast(`Error: ${e.message}`, 'error');
  }
}

function updateSchedStatus() {
  const enabled = scheduleData.enabled;
  document.getElementById('sched-info-status').innerHTML = enabled
    ? '<span class="badge badge-running">● Active</span>'
    : '<span class="badge badge-idle">○ Disabled</span>';

  const mode = scheduleData.mode || 'quarterly';
  const modeText = {
    'quarterly': 'รอบ 3 เดือน (Quarterly)',
    'monthly': 'รอบรายเดือน (Monthly)',
    'weekly': 'รอบรายสัปดาห์ (Weekly)',
    'daily': 'รอบรายวัน (Daily)',
    'interval': `ทุกๆ ${scheduleData.interval_minutes || 60} นาที`
  }[mode] || mode;

  const modeEl = document.getElementById('sched-info-mode');
  if (modeEl) modeEl.textContent = modeText;

  // Pre-Alert Status
  const preEnabled = scheduleData.pre_notify_enabled !== false;
  const preAdv = scheduleData.pre_notify_advance_minutes || 1440;
  let preAdvText = '';
  if (preAdv >= 1440) preAdvText = `${preAdv / 1440} วันล่วงหน้า`;
  else if (preAdv >= 60) preAdvText = `${preAdv / 60} ชม.ล่วงหน้า`;
  else preAdvText = `${preAdv} นาทีล่วงหน้า`;

  const preAlertEl = document.getElementById('sched-info-pre-alert');
  if (preAlertEl) {
    preAlertEl.innerHTML = preEnabled
      ? `<span class="badge badge-pass">🔔 ${preAdvText}</span>`
      : '<span class="badge badge-idle">○ ปิดแจ้งเตือน</span>';
  }

  const lastRun = scheduleData.last_run;
  document.getElementById('sched-info-last').textContent = lastRun && lastRun > 0
    ? new Date(lastRun * 1000).toLocaleString('th-TH') : '—';

  const nextRun = scheduleData.next_run;
  document.getElementById('sched-info-next').textContent = nextRun && nextRun > 0
    ? new Date(nextRun * 1000).toLocaleString('th-TH') : '—';

  // Countdown
  if (countdownInterval) clearInterval(countdownInterval);
  if (enabled && nextRun && nextRun > 0) {
    const update = () => {
      const now = Date.now() / 1000;
      const diff = Math.max(0, nextRun - now);
      const d = Math.floor(diff / 86400);
      const h = Math.floor((diff % 86400) / 3600);
      const m = Math.floor((diff % 3600) / 60);
      const s = Math.floor(diff % 60);
      if (d > 0) {
        document.getElementById('countdown').textContent =
          `${d} วัน ${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}:${String(s).padStart(2,'0')}`;
      } else {
        document.getElementById('countdown').textContent =
          `${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}:${String(s).padStart(2,'0')}`;
      }
    };
    update();
    countdownInterval = setInterval(update, 1000);
  } else {
    document.getElementById('countdown').textContent = '--:--:--';
  }
}

// ============================================================
// History
// ============================================================
async function loadHistory() {
  try {
    const resp = await apiFetch('/results');
    const data = await resp.json();
    const sessions = (data.sessions || []).reverse();
    historySessions = sessions;

    const el = document.getElementById('history-list');
    if (sessions.length === 0) {
      el.innerHTML = '<div class="empty-state">ยังไม่มีประวัติการทดสอบ</div>';
      return;
    }

    el.innerHTML = sessions.map((s, idx) => {
      const sum = s.summary || {};
      const rate = sum.total > 0 ? Math.round(sum.pass / sum.total * 100) : 0;
      const rateClass = rate >= 80 ? 'rate-high' : rate >= 50 ? 'rate-mid' : 'rate-low';
      return `
        <div class="history-item" onclick="showSessionDetail(${idx})">
          <div>
            <div class="history-session-id">#${escapeHtml(s.session_id)}</div>
            <div class="history-time">${escapeHtml(new Date(s.timestamp).toLocaleString('th-TH'))}</div>
          </div>
          <div class="history-summary">
            <span class="badge badge-pass">✅ ${Number(sum.pass) || 0}</span>
            <span class="badge badge-fail">❌ ${Number(sum.fail) || 0}</span>
            <span class="badge badge-error">⚠ ${Number(sum.error) || 0}</span>
            <span class="history-rate ${rateClass}">${rate}%</span>
          </div>
        </div>
      `;
    }).join('');
  } catch { toast('Error loading history', 'error'); }
}

function showSessionDetail(sessionIdx) {
  const session = historySessions[sessionIdx];
  if (!session) return;
  const modal = document.getElementById('session-modal');
  document.getElementById('modal-title').textContent = `Session #${session.session_id}`;
  const results = session.results || [];
  const sum = session.summary || {};

  document.getElementById('modal-body').innerHTML = `
    <div class="progress-meta" style="margin-bottom:20px">
      <div class="meta-item"><span class="meta-label">Total</span><span class="meta-value">${Number(sum.total) || 0}</span></div>
      <div class="meta-item"><span class="meta-label">Pass</span><span class="meta-value" style="color:var(--accent-green)">${Number(sum.pass) || 0}</span></div>
      <div class="meta-item"><span class="meta-label">Fail</span><span class="meta-value" style="color:var(--accent-red)">${Number(sum.fail) || 0}</span></div>
      <div class="meta-item"><span class="meta-label">Pass Rate</span><span class="meta-value">${sum.total > 0 ? Math.round(sum.pass/sum.total*100) : 0}%</span></div>
    </div>
    <div class="table-wrap">
      <table class="data-table">
        <thead><tr><th>Rule</th><th>IP</th><th>Status</th><th>Time</th><th>Error</th></tr></thead>
        <tbody>
          ${results.map(r => `
            <tr>
              <td>#${escapeHtml(r.rule_id)} ${escapeHtml(r.rule_name)}</td>
              <td class="mono">${escapeHtml(r.ip)}</td>
              <td><span class="badge ${getBadgeClass(r.status)}">${escapeHtml(r.status)}</span></td>
              <td class="mono">${escapeHtml(r.response_time)}s</td>
              <td style="font-size:11px;color:var(--accent-red)">${escapeHtml(r.error || '—')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
  modal.classList.add('open');
}

function closeModal() {
  document.getElementById('session-modal').classList.remove('open');
}

async function clearHistory() {
  if (!confirm('ยืนยันการลบประวัติทั้งหมด?')) return;
  try {
    await apiFetch('/results/clear', { method: 'POST' });
    toast('ลบประวัติเรียบร้อย', 'success');
    loadHistory();
    updateDashboardStats([]);
  } catch { toast('Error', 'error'); }
}

// ============================================================
// Settings
// ============================================================
function loadSettings() {
  document.getElementById('discord-webhook').value = config.discord_webhook || '';
  document.getElementById('discord-enabled').checked = config.discord_enabled || false;
  document.getElementById('line-token').value = config.line_token || '';
  document.getElementById('line-enabled').checked = config.line_enabled || false;
  document.getElementById('notify-pass').checked = config.notify_on_pass || false;
  document.getElementById('notify-fail').checked = config.notify_on_fail !== false;
  loadTargetUI();
}

async function saveSettings() {
  config.discord_webhook = document.getElementById('discord-webhook').value.trim();
  config.discord_enabled = document.getElementById('discord-enabled').checked;
  config.line_token = document.getElementById('line-token').value.trim();
  config.line_enabled = document.getElementById('line-enabled').checked;
  config.notify_on_pass = document.getElementById('notify-pass').checked;
  config.notify_on_fail = document.getElementById('notify-fail').checked;
  config.test_count = parseInt(document.getElementById('test-count').value) || 1;
  config.timeout = parseInt(document.getElementById('test-timeout').value) || 5;
  config.delay_between_tests = parseFloat(document.getElementById('test-delay').value) || 1;
  await saveConfig();
  const msg = document.getElementById('settings-save-msg');
  msg.textContent = '✅ Saved!';
  setTimeout(() => msg.textContent = '', 3000);
  toast('บันทึก Settings เรียบร้อย', 'success');
}

async function testDiscord() {
  const webhook = document.getElementById('discord-webhook').value.trim();
  if (!webhook) { toast('กรุณากรอก Discord Webhook URL', 'error'); return; }
  toast('กำลังทดสอบ Discord...', 'info');
  try {
    const resp = await apiFetch('/notify/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: 'discord', webhook })
    });
    const data = await resp.json();
    toast(data.success ? '✅ Discord ส่งสำเร็จ!' : `❌ ส่งไม่สำเร็จ${data.error ? ': ' + data.error : ''}`, data.success ? 'success' : 'error');
  } catch { toast('Error testing Discord', 'error'); }
}

async function testLine() {
  const token = document.getElementById('line-token').value.trim();
  if (!token) { toast('กรุณากรอก LINE Token', 'error'); return; }
  toast('กำลังทดสอบ LINE...', 'info');
  try {
    const resp = await apiFetch('/notify/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: 'line', token })
    });
    const data = await resp.json();
    toast(data.success ? '✅ LINE ส่งสำเร็จ!' : '❌ ส่งไม่สำเร็จ', data.success ? 'success' : 'error');
  } catch { toast('Error testing LINE', 'error'); }
}

function updateNotifyPreview() {}

// ============================================================
// Config Save
// ============================================================
async function saveConfig() {
  try {
    const resp = await apiFetch('/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config)
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      toast(`Error saving config: ${err.error || resp.status}`, 'error');
    }
  } catch { toast('Error saving config', 'error'); }
}

// ============================================================
// Helpers
// ============================================================
function getBadgeClass(status) {
  switch (status) {
    case 'PASS': return 'badge-pass';
    case 'FAIL': return 'badge-fail';
    case 'ERROR': return 'badge-error';
    default: return 'badge-idle';
  }
}

function toast(msg, type = 'info') {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  const icon = type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️';
  el.className = `toast toast-${type}`;
  const iconSpan = document.createElement('span');
  iconSpan.textContent = icon;
  const msgSpan = document.createElement('span');
  msgSpan.textContent = String(msg ?? '');
  el.appendChild(iconSpan);
  el.appendChild(msgSpan);
  container.appendChild(el);
  setTimeout(() => {
    el.style.animation = 'slideOut 0.3s ease forwards';
    setTimeout(() => el.remove(), 300);
  }, 3500);
}
