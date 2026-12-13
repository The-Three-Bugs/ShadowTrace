/* ===================== SHADOWTRACE FRONTEND ===================== */

const state = {
  currentRunId: null,
  page: 1,
  perPage: 50,
  logSearch: '',
  logSeverity: 'All',
  threatSearch: '',
  threatSeverity: 'All',
  charts: {}
};

/* ===================== CSRF FETCH GUARD (ST-BB-006) ===================== */
window.__csrfToken = (document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '').trim();
window.setCsrfToken = (tok) => {
  if (tok && typeof tok === 'string') {
    window.__csrfToken = tok.trim();
    const m = document.querySelector('meta[name="csrf-token"]');
    if (m) m.setAttribute('content', window.__csrfToken);
  }
};
(function installCsrfInterceptor() {
  const nativeFetch = window.fetch.bind(window);
  window.fetch = function(input, init = {}) {
    const url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    const method = (init.method || (input && input.method) || 'GET').toUpperCase();
    const isSameOriginApi = url.startsWith('/api/') || url.startsWith(window.location.origin + '/api/');
    if (isSameOriginApi && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
      if (window.__csrfToken && !headers.has('X-CSRF-Token')) {
        headers.set('X-CSRF-Token', window.__csrfToken);
      }
      init = { ...init, headers };
    }
    return nativeFetch(input, init);
  };
})();

/* ===================== CLIENT-SIDE SWR CACHE & SKELETONS ===================== */
(function initPerfLayer() {
  const mem = new Map();
  const inFlight = new Map();
  const SS_PREFIX = 'st_cache:';

  function readStorage(key) {
    try {
      const raw = sessionStorage.getItem(SS_PREFIX + key);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.exp > Date.now()) return parsed;
      sessionStorage.removeItem(SS_PREFIX + key);
    } catch (_) {}
    return null;
  }

  function writeStorage(key, entry) {
    try {
      sessionStorage.setItem(SS_PREFIX + key, JSON.stringify(entry));
    } catch (_) {}
  }

  const stCache = {
    get(key) {
      const m = mem.get(key);
      if (m && m.exp > Date.now()) return m.data;
      if (m) mem.delete(key);
      const s = readStorage(key);
      if (s) {
        mem.set(key, s);
        return s.data;
      }
      return null;
    },
    set(key, data, ttlMs = 60000, { memoryOnly = false } = {}) {
      const entry = { data, exp: Date.now() + ttlMs, ts: Date.now() };
      mem.set(key, entry);
      if (!memoryOnly) writeStorage(key, entry);
      return data;
    },
    invalidate(prefix = '') {
      for (const k of Array.from(mem.keys())) {
        if (!prefix || k.startsWith(prefix)) mem.delete(k);
      }
      try {
        for (let i = sessionStorage.length - 1; i >= 0; i--) {
          const sk = sessionStorage.key(i);
          if (sk && sk.startsWith(SS_PREFIX + prefix)) sessionStorage.removeItem(sk);
        }
      } catch (_) {}
    },
    async swr(key, fetcher, { ttlMs = 60000, onData, force = false, memoryOnly = false } = {}) {
      const cached = !force ? this.get(key) : null;
      if (cached !== null && typeof onData === 'function') {
        onData(cached, true);
      }
      let p = inFlight.get(key);
      if (!p) {
        p = Promise.resolve()
          .then(fetcher)
          .then((fresh) => {
            if (fresh !== undefined && fresh !== null) {
              this.set(key, fresh, ttlMs, { memoryOnly });
            }
            return fresh;
          })
          .finally(() => {
            inFlight.delete(key);
          });
        inFlight.set(key, p);
      }
      const fresh = await p;
      if (typeof onData === 'function' && fresh !== undefined && fresh !== null) {
        onData(fresh, false);
      }
      return fresh;
    }
  };

  window.stCache = stCache;
  window.stSkeletonRows = (cols = 5, count = 5) => {
    const widths = ['65%', '82%', '54%', '74%', '46%', '68%', '58%', '70%', '50%'];
    return Array.from({ length: count }).map((_, r) => `
      <tr class="st-skel-row">
        ${Array.from({ length: cols }).map((__, c) => {
          const w = widths[(r + c) % widths.length];
          return `<td><div class="st-skel st-skel-cell" style="width:${w};"></div></td>`;
        }).join('')}
      </tr>`).join('');
  };
  window.stSkeletonAuditCards = (count = 6) =>
    Array.from({ length: count }).map(() => `
      <div class="st-skel-audit-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <div class="st-skel st-skel-line" style="width:36px;"></div>
          <div class="st-skel st-skel-line" style="width:110px;height:20px;border-radius:999px;"></div>
        </div>
        <div class="st-skel st-skel-line" style="width:92%;"></div>
        <div class="st-skel st-skel-line" style="width:68%;"></div>
        <div style="display:flex;justify-content:space-between;margin-top:auto;padding-top:8px;border-top:1px solid rgba(255,255,255,0.05);">
          <div class="st-skel st-skel-line" style="width:120px;height:10px;"></div>
          <div class="st-skel st-skel-line" style="width:85px;height:18px;"></div>
        </div>
      </div>`).join('');
})();

/* ===================== UTILITIES ===================== */
const $ = (id) => document.getElementById(id);

function toast(type, title, msg) {
  const stack = $('toastStack');
  if (!stack) return;
  const el = document.createElement('div');
  const safeType = ['success', 'error', 'info', 'warning'].includes(type) ? type : 'info';
  el.className = `toast ${safeType}`;
  const icon = safeType === 'success' ? 'check-circle-2' : safeType === 'error' ? 'alert-octagon' : 'info';
  el.innerHTML = `
    <i data-lucide="${icon}" class="toast-icon"></i>
    <div class="toast-body">
      <div class="toast-title">${escapeHtml(title)}</div>
      <div class="toast-msg">${escapeHtml(msg)}</div>
    </div>`;
  stack.appendChild(el);
  if (window.lucide) lucide.createIcons();
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 350); }, 4200);
}

function setLoader(active, label) {
  const ov = $('loaderOverlay');
  if (!ov) return;
  const lbl = ov.querySelector('.loader-label');
  if (lbl && label) lbl.textContent = label;
  ov.classList.toggle('active', active);
}

function setBtnLoading(btn, isLoading, loadingText = '') {
  if (!btn) return;
  if (isLoading) {
    if (!btn.dataset.origHtml) btn.dataset.origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.classList.add('st-btn-loading');
    btn.innerHTML = `<span class="st-spinner"></span>${loadingText ? `<span>${loadingText}</span>` : ''}`;
  } else {
    btn.disabled = false;
    btn.classList.remove('st-btn-loading');
    if (btn.dataset.origHtml !== undefined) {
      btn.innerHTML = btn.dataset.origHtml;
      delete btn.dataset.origHtml;
      if (window.lucide) lucide.createIcons();
    }
  }
}
window.setBtnLoading = setBtnLoading;

function setPipeline(step, note) {
  document.querySelectorAll('.pipe-step').forEach((el) => {
    const s = parseInt(el.dataset.step, 10);
    el.classList.toggle('done', s < step);
    el.classList.toggle('active', s === step);
  });
  if (note) $('pipelineNote').textContent = note;
}

function resetPipeline() {
  document.querySelectorAll('.pipe-step').forEach((el) => el.classList.remove('active', 'done'));
  $('pipelineNote').textContent = 'Awaiting input…';
}

function countUp(el, target) {
  const start = parseInt(el.textContent.replace(/\D/g, ''), 10) || 0;
  const duration = 700;
  const startTime = performance.now();
  function tick(now) {
    const t = Math.min((now - startTime) / duration, 1);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = Math.round(start + (target - start) * eased).toLocaleString();
    if (t < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/* ===================== NAVIGATION ===================== */
const viewMeta = {
  dashboard: { title: 'Security Overview', crumb: 'Dashboard' },
  analyzer: { title: 'Log Analyzer', crumb: 'Log Analyzer' },
  investigations: { title: 'Investigation Management', crumb: 'Investigations' },
  threats: { title: 'Threat Detection', crumb: 'Threat Detection' },
  reports: { title: 'Reports & Export', crumb: 'Reports & Export' },
  audit: { title: 'Audit Trail', crumb: 'Audit Trail' },
  settings: { title: 'Settings', crumb: 'Settings' }
};

function switchView(view) {
  document.querySelectorAll('.nav-item').forEach((el) =>
    el.classList.toggle('active', el.dataset.view === view));
  document.querySelectorAll('.view').forEach((el) =>
    el.classList.toggle('active', el.id === `view-${view}`));

  const meta = viewMeta[view] || viewMeta.dashboard;
  $('pageTitle').textContent = meta.title;
  $('crumbCurrent').textContent = meta.crumb;

  if (view === 'dashboard') loadStats();
  if (view === 'analyzer') { loadLogs(); loadUploadHistory(); }
  if (view === 'investigations') loadInvestigations();
  if (view === 'threats') loadThreats();
  if (view === 'reports' && typeof window.populateReportRuns === 'function') window.populateReportRuns();
  if (view === 'audit' && typeof window.loadAuditTrail === 'function') window.loadAuditTrail();
}

document.querySelectorAll('.nav-item').forEach((el) => {
  el.addEventListener('click', () => switchView(el.dataset.view));
  el.addEventListener('mousemove', (e) => {
    const r = el.getBoundingClientRect();
    el.style.setProperty('--mx', `${e.clientX - r.left}px`);
    el.style.setProperty('--my', `${e.clientY - r.top}px`);
  });
});

/* ===================== API ===================== */
const api = {
  // Auth API (Member 1 - SECURITY-1)
  async me() {
    const r = await fetch('/api/auth/me');
    return r.json();
  },
  async login(username, password) {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await r.json();
    return { status: r.status, data };
  },
  async logout() {
    const r = await fetch('/api/auth/logout', { method: 'POST' });
    return r.json();
  },
  async changePassword(currentPassword, newPassword) {
    const r = await fetch('/api/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword
      })
    });
    const data = await r.json();
    return { status: r.status, data };
  },
  async stats(runId) {
    const rId = runId || state.currentRunId;
    const url = rId ? `/api/stats?run_id=${rId}` : '/api/stats';
    const r = await fetch(url);
    return r.json();
  },
  async logs(runId) {
    const p = new URLSearchParams({
      search: state.logSearch,
      severity: state.logSeverity,
      page: state.page,
      per_page: state.perPage
    });
    const rId = runId || state.currentRunId;
    if (rId) p.set('run_id', rId);
    const r = await fetch(`/api/logs?${p}`);
    return r.json();
  },
  async detections(runId) {
    const p = new URLSearchParams({
      search: state.threatSearch,
      severity: state.threatSeverity
    });
    if (state.currentRunId) p.set('run_id', state.currentRunId);
    const rId = runId || state.currentRunId;
    if (rId) p.set('run_id', rId);
    const r = await fetch(`/api/detections?${p}`);
    return r.json();
  },
  async runs() {
    const r = await fetch('/api/runs');
    return r.json();
  },
  async activateRun(runId) {
    const r = await fetch(`/api/runs/${runId}/activate`, { method: 'POST' });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Failed to activate file.');
    return data;
  },
  async upload(file) {
    const fd = new FormData();
    fd.append('file', file);
    const r = await fetch('/api/upload', { method: 'POST', body: fd });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Upload failed.');
    return data;
  },
  async loadSample(scenario = 'mixed') {
    const r = await fetch('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario })
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Failed to run live simulation.');
    return data;
  },
  async getInvestigations(search = '', status = 'All') {
    const p = new URLSearchParams({ search, status });
    const r = await fetch(`/api/investigations?${p}`);
    return r.json();
  },
  async createInvestigation(payload) {
    const r = await fetch('/api/investigations', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error?.message || 'Failed to create investigation.');
    return data;
  },
  async getInvestigation(id) {
    const r = await fetch(`/api/investigations/${id}`);
    const data = await r.json();
    if (!r.ok) throw new Error(data.error?.message || 'Failed to fetch investigation.');
    return data;
  },
  async updateInvestigation(id, payload) {
    const r = await fetch(`/api/investigations/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error?.message || 'Failed to update investigation.');
    return data;
  },
  async uploadEvidence(invId, file) {
    const fd = new FormData();
    fd.append('file', file);
    const r = await fetch(`/api/investigations/${invId}/evidence`, { method: 'POST', body: fd });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error?.message || 'Failed to upload evidence.');
    return data;
  }
};

/* ===================== INVESTIGATIONS & EVIDENCE ===================== */
let currentInvestigationId = null;

async function loadInvestigations(force = false) {
  const search = $('invSearchInput') ? $('invSearchInput').value : '';
  const status = $('invStatusFilter') ? $('invStatusFilter').value : 'All';
  const tbody = $('investigationsTableBody');
  if (!tbody) return;

  const cacheKey = `investigations:${status}:${search}`;
  if (!window.stCache.get(cacheKey)) {
    tbody.innerHTML = window.stSkeletonRows(7, 5);
  }

  const renderInvs = (res) => {
    if (!res || !res.ok) return;
    const invs = res.data.investigations || [];

    if ($('invCountLabel')) {
      $('invCountLabel').textContent = `${invs.length} total investigations`;
    }
    if ($('navInvBadge')) {
      const openInvs = invs.filter((inv) => !['Completed', 'Closed', 'Resolved'].includes(inv.status)).length;
      $('navInvBadge').textContent = openInvs;
      $('navInvBadge').dataset.zero = openInvs === 0;
    }

    if (invs.length === 0) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="7">No investigations found. Create one to begin.</td></tr>`;
      return;
    }

    tbody.innerHTML = invs.map(inv => `
      <tr class="clickable-row" data-id="${inv.id}" style="cursor: pointer;">
        <td><strong style="color: #22d3ee;">${escapeHtml(inv.investigation_uid)}</strong></td>
        <td>${escapeHtml(inv.title)}</td>
        <td><span class="status-pill status-${String(inv.status || '').toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, '')}">${escapeHtml(inv.status)}</span></td>
        <td style="font-size: 12px; color: #8a99ad;">${escapeHtml(inv.created_at)}</td>
        <td><span style="background: rgba(34,211,238,0.1); color: #22d3ee; padding: 2px 8px; border-radius: 4px; font-weight: 500;">${inv.evidence_count} files</span></td>
        <td><span style="background: rgba(239,68,68,0.1); color: #f87171; padding: 2px 8px; border-radius: 4px; font-weight: 500;">${inv.findings_count} findings</span></td>
        <td>
          <button class="btn ghost sm view-inv-btn" data-id="${inv.id}" style="padding: 4px 10px; font-size: 12px;">
            <i data-lucide="eye" style="width:14px;height:14px;"></i> Inspect
          </button>
        </td>
      </tr>
    `).join('');
    lucide.createIcons();

    tbody.querySelectorAll('.clickable-row, .view-inv-btn').forEach(el => {
      el.addEventListener('click', (e) => {
        e.stopPropagation();
        const id = el.dataset.id || el.closest('tr').dataset.id;
        loadInvestigationDetails(id);
      });
    });
  };

  try {
    await window.stCache.swr(cacheKey, () => api.getInvestigations(search, status), {
      ttlMs: 120000,
      force,
      onData: renderInvs
    });
  } catch (err) {
    console.error(err);
    toast('error', 'Error', 'Failed to load investigations.');
  }
}

async function loadInvestigationDetails(id) {
  currentInvestigationId = id;
  setLoader(true);
  try {
    const res = await api.getInvestigation(id);
    setLoader(false);
    if (res.ok) {
      const inv = res.data.item;
      $('detInvTitle').textContent = inv.title;
      $('detInvUid').textContent = `UID: ${inv.investigation_uid}`;
      $('detInvDesc').textContent = inv.description || 'No description provided.';
      $('detInvCreated').textContent = inv.created_at;
      $('detInvUpdated').textContent = inv.updated_at;
      $('detInvStatusSelect').value = inv.status;
      
      // Evidence list
      const evTbody = $('evidenceTableBody');
      if (inv.evidence_files.length === 0) {
        evTbody.innerHTML = `<tr class="empty-row"><td colspan="6">No evidence uploaded to this investigation yet.</td></tr>`;
      } else {
        evTbody.innerHTML = inv.evidence_files.map(ev => {
          const safeHash = escapeHtml(ev.sha256_hash || '');
          const shortHash = safeHash ? `${safeHash.substring(0, 16)}...` : '—';
          return `
          <tr>
            <td>#${parseInt(ev.id, 10) || 0}</td>
            <td><strong>${escapeHtml(ev.original_filename)}</strong></td>
            <td>${((Number(ev.file_size) || 0) / 1024).toFixed(1)} KB</td>
            <td><code style="font-family: 'JetBrains Mono', monospace; font-size: 11px; color: #22d3ee;" title="${safeHash}">${shortHash}</code></td>
            <td style="font-size: 12px; color: #8a99ad;">${escapeHtml(ev.upload_timestamp || '—')}</td>
            <td><span class="status-pill status-${ev.integrity_status && ev.integrity_status.includes('Verified') ? 'success' : 'danger'}">${escapeHtml(ev.integrity_status || 'Unknown')}</span></td>
          </tr>`;
        }).join('');
      }
      
      $('invListCard').style.display = 'none';
      $('invDetailsCard').style.display = 'block';
      lucide.createIcons();
    }
  } catch (err) {
    setLoader(false);
    console.error(err);
    toast('error', 'Error', 'Failed to load investigation details.');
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

function bindInvestigations() {
  const searchInput = $('invSearchInput');
  const statusFilter = $('invStatusFilter');
  if (searchInput) {
    searchInput.addEventListener('input', () => loadInvestigations());
  }
  if (statusFilter) {
    statusFilter.addEventListener('change', () => loadInvestigations());
  }
  
  const openModalBtn = $('openCreateInvModalBtn');
  const modal = $('createInvModal');
  const cancelModalBtn = $('cancelCreateInvBtn');
  const submitModalBtn = $('submitCreateInvBtn');
  
  if (openModalBtn && modal) {
    openModalBtn.addEventListener('click', () => {
      $('newInvTitle').value = '';
      $('newInvDesc').value = '';
      $('newInvStatus').value = 'Open';
      modal.classList.add('active');
    });
  }
  if (cancelModalBtn && modal) {
    cancelModalBtn.addEventListener('click', () => modal.classList.remove('active'));
  }
  if (submitModalBtn) {
    submitModalBtn.addEventListener('click', async () => {
      const title = $('newInvTitle').value.trim();
      const description = $('newInvDesc').value.trim();
      const status = $('newInvStatus').value;
      if (!title) {
        toast('error', 'Validation Error', 'Investigation title is required.');
        return;
      }

      // Optimistic UI: close modal & prepend row immediately before server responds
      modal.classList.remove('active');
      const tbody = $('investigationsTableBody');
      const prevHtml = tbody ? tbody.innerHTML : '';
      const tempRowId = `opt-inv-${Date.now()}`;
      if (tbody) {
        if (tbody.querySelector('.empty-row')) tbody.innerHTML = '';
        const optRow = document.createElement('tr');
        optRow.id = tempRowId;
        optRow.className = 'st-optimistic-row';
        optRow.innerHTML = `
          <td><strong style="color: #22d3ee;">INV-SYNC…</strong></td>
          <td>${escapeHtml(title)}</td>
          <td><span class="status-pill status-${status.toLowerCase().replace(/\s+/g, '-')}">${escapeHtml(status)}</span></td>
          <td style="font-size: 12px; color: #8a99ad;">Just now</td>
          <td><span style="background: rgba(34,211,238,0.1); color: #22d3ee; padding: 2px 8px; border-radius: 4px; font-weight: 500;">0 files</span></td>
          <td><span style="background: rgba(239,68,68,0.1); color: #f87171; padding: 2px 8px; border-radius: 4px; font-weight: 500;">0 findings</span></td>
          <td style="font-size:11.5px;color:var(--txt-2);">Saving…</td>
        `;
        tbody.prepend(optRow);
      }

      try {
        const res = await api.createInvestigation({ title, description, status });
        if (res.ok) {
          window.stCache.invalidate('investigations:');
          toast('success', 'Success', 'Investigation created successfully.');
          loadInvestigations(true);
        } else {
          if (tbody) tbody.innerHTML = prevHtml;
          toast('error', 'Error', res.error?.message || 'Failed to create investigation.');
        }
      } catch (err) {
        if (tbody) tbody.innerHTML = prevHtml;
        toast('error', 'Error', err.message || 'Failed to create investigation.');
      }
    });
  }
  
  const backBtn = $('backToInvListBtn');
  if (backBtn) {
    backBtn.addEventListener('click', () => {
      $('invDetailsCard').style.display = 'none';
      $('invListCard').style.display = 'block';
      currentInvestigationId = null;
      loadInvestigations();
    });
  }
  
  const updateStatusBtn = $('updateInvStatusBtn');
  if (updateStatusBtn) {
    updateStatusBtn.addEventListener('click', async () => {
      if (!currentInvestigationId) return;
      const statusEl = $('detInvStatusSelect');
      const status = statusEl.value;
      const prevUpdated = $('detInvUpdated')?.textContent || '';
      // Optimistic UI: reflect update immediately without full-screen blocking loader
      if ($('detInvUpdated')) $('detInvUpdated').textContent = 'Just now';
      toast('success', 'Updated', `Status set to ${status}.`);
      try {
        const res = await api.updateInvestigation(currentInvestigationId, { status });
        if (res.ok) {
          window.stCache.invalidate('investigations:');
          loadInvestigationDetails(currentInvestigationId);
        } else {
          if ($('detInvUpdated')) $('detInvUpdated').textContent = prevUpdated;
          toast('error', 'Error', res.error?.message || 'Failed to update status.');
        }
      } catch (err) {
        if ($('detInvUpdated')) $('detInvUpdated').textContent = prevUpdated;
        toast('error', 'Error', err.message || 'Failed to update status.');
      }
    });
  }
  
  const triggerUploadBtn = $('triggerEvidenceUploadBtn');
  const fileInput = $('evidenceFileInput');
  if (triggerUploadBtn && fileInput) {
    triggerUploadBtn.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file || !currentInvestigationId) return;
      if (!file.name.toLowerCase().endswith('.csv')) {
        toast('error', 'Invalid File', 'Only CSV files are supported.');
        return;
      }
      try {
        setLoader(true);
        await api.uploadEvidence(currentInvestigationId, file);
        setLoader(false);
        fileInput.value = '';
        toast('success', 'Evidence Uploaded', 'CSV evidence uploaded and SHA-256 integrity hash calculated.');
        loadInvestigationDetails(currentInvestigationId);
      } catch (err) {
        setLoader(false);
        fileInput.value = '';
        toast('error', 'Upload Failed', err.message || 'Failed to upload evidence.');
      }
    });
  }
}


/* ===================== DASHBOARD ===================== */
const chartDefaults = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: {
      labels: {
        color: '#c3cbe4',
        font: { family: 'Inter', size: 12, weight: '500' },
        boxWidth: 10, boxHeight: 10, usePointStyle: true, pointStyle: 'circle', padding: 16
      }
    },
    tooltip: {
      backgroundColor: 'rgba(10,15,30,0.95)',
      titleColor: '#f1f5ff',
      bodyColor: '#c3cbe4',
      borderColor: 'rgba(34,211,238,0.3)',
      borderWidth: 1,
      padding: 12,
      cornerRadius: 10,
      titleFont: { family: 'Inter', size: 12, weight: '600' },
      bodyFont: { family: 'JetBrains Mono', size: 11 }
    }
  }
};

function gradient(ctx, c1, c2) {
  const g = ctx.createLinearGradient(0, 0, 0, 240);
  g.addColorStop(0, c1);
  g.addColorStop(1, c2);
  return g;
}

function renderNormalChart(data) {
  const ctx = $('chartNormalVsSuspicious').getContext('2d');
  if (state.charts.normal) state.charts.normal.destroy();
  state.charts.normal = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['Normal', 'Suspicious'],
      datasets: [{
        data: [data.Normal, data.Suspicious],
        backgroundColor: [
          gradient(ctx, 'rgba(34,211,238,0.95)', 'rgba(139,92,246,0.75)'),
          gradient(ctx, 'rgba(244,63,94,0.95)', 'rgba(245,158,11,0.85)')
        ],
        borderColor: 'rgba(10,15,30,1)',
        borderWidth: 3,
        hoverOffset: 8,
        hoverBorderColor: '#22d3ee'
      }]
    },
    options: {
      ...chartDefaults,
      cutout: '68%',
      plugins: {
        ...chartDefaults.plugins,
        legend: { ...chartDefaults.plugins.legend, position: 'bottom' }
      }
    }
  });
}

function renderSeverityChart(data) {
  const ctx = $('chartSeverity').getContext('2d');
  if (state.charts.severity) state.charts.severity.destroy();
  const labels = ['Critical', 'High', 'Medium', 'Low'];
  const colors = [
    gradient(ctx, 'rgba(244,63,94,0.9)', 'rgba(244,63,94,0.15)'),
    gradient(ctx, 'rgba(245,158,11,0.9)', 'rgba(245,158,11,0.15)'),
    gradient(ctx, 'rgba(59,130,246,0.9)', 'rgba(59,130,246,0.15)'),
    gradient(ctx, 'rgba(16,185,129,0.9)', 'rgba(16,185,129,0.15)')
  ];
  state.charts.severity = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Events',
        data: labels.map((l) => data[l] || 0),
        backgroundColor: colors,
        borderColor: ['#f43f5e', '#f59e0b', '#3b82f6', '#10b981'],
        borderWidth: 1.5,
        borderRadius: 8,
        borderSkipped: false,
        barThickness: 36
      }]
    },
    options: {
      ...chartDefaults,
      plugins: { ...chartDefaults.plugins, legend: { display: false } },
      scales: {
        x: {
          grid: { display: false },
          ticks: { color: '#7f8aab', font: { family: 'Inter', size: 11, weight: '500' } }
        },
        y: {
          grid: { color: 'rgba(120,145,200,0.08)', drawBorder: false },
          ticks: { color: '#7f8aab', font: { family: 'JetBrains Mono', size: 11 }, precision: 0 }
        }
      }
    }
  });
}

function renderTimelineChart(data) {
  const ctx = $('chartTimeline').getContext('2d');
  if (state.charts.timeline) state.charts.timeline.destroy();
  const entries = Object.entries(data || {});
  const labels = entries.map(([k]) => k.replace('T', ' ').slice(5));
  const values = entries.map(([, v]) => v);
  if (!labels.length) {
    state.charts.timeline = new Chart(ctx, {
      type: 'line',
      data: { labels: ['—'], datasets: [{ data: [0], borderColor: 'rgba(34,211,238,0.3)', borderWidth: 2 }] },
      options: { ...chartDefaults, plugins: { ...chartDefaults.plugins, legend: { display: false } } }
    });
    return;
  }
  const g = ctx.createLinearGradient(0, 0, 0, 260);
  g.addColorStop(0, 'rgba(34,211,238,0.45)');
  g.addColorStop(1, 'rgba(34,211,238,0)');

  state.charts.timeline = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label: 'Events',
        data: values,
        borderColor: '#22d3ee',
        backgroundColor: g,
        borderWidth: 2,
        fill: true,
        tension: 0.4,
        pointBackgroundColor: '#0a0f1e',
        pointBorderColor: '#22d3ee',
        pointBorderWidth: 2,
        pointRadius: 4,
        pointHoverRadius: 7,
        pointHoverBackgroundColor: '#22d3ee',
        pointHoverBorderColor: '#fff',
        pointHoverBorderWidth: 2
      }]
    },
    options: {
      ...chartDefaults,
      plugins: { ...chartDefaults.plugins, legend: { display: false } },
      interaction: { intersect: false, mode: 'index' },
      scales: {
        x: {
          grid: { color: 'rgba(120,145,200,0.06)', drawBorder: false },
          ticks: { color: '#7f8aab', font: { family: 'JetBrains Mono', size: 10 }, maxRotation: 0, autoSkipPadding: 24 }
        },
        y: {
          grid: { color: 'rgba(120,145,200,0.08)', drawBorder: false },
          ticks: { color: '#7f8aab', font: { family: 'JetBrains Mono', size: 11 }, precision: 0 },
          beginAtZero: true
        }
      }
    }
  });
}

function sevBadge(sev) {
  const safe = ['Critical', 'High', 'Medium', 'Low', 'Informational'].includes(sev) ? sev : 'Low';
  return `<span class="sev ${safe}">${safe}</span>`;
}

async function loadStats(force = false) {
  const statsSection = $('dashboardStatsSection');
  const emptyState = $('dashboardEmptyState');
  const skel = $('dashboardSkeleton');
  const cacheKey = `stats:${state.currentRunId || 'latest'}`;

  if (!window.stCache.get(cacheKey) && skel) {
    skel.style.display = 'block';
    if (statsSection) statsSection.style.display = 'none';
    if (emptyState) emptyState.style.display = 'none';
  }

  const renderStats = (s) => {
    if (skel) skel.style.display = 'none';
    const hasData = Boolean(s && (s.has_data === true || (s.total_events || 0) > 0));

    if (!hasData) {
      if (statsSection) statsSection.style.display = 'none';
      if (emptyState) emptyState.style.display = 'flex';
      if (state.charts.normal) { state.charts.normal.destroy(); state.charts.normal = null; }
      if (state.charts.severity) { state.charts.severity.destroy(); state.charts.severity = null; }
      if (state.charts.timeline) { state.charts.timeline.destroy(); state.charts.timeline = null; }
      $('lastRunLabel').textContent = 'No analysis yet';
      $('engineStatus').textContent = 'Engine Idle';
      if (window.lucide && lucide.createIcons) lucide.createIcons();
      return;
    }

    if (emptyState) emptyState.style.display = 'none';
    if (statsSection) statsSection.style.display = 'block';

    countUp($('kpiTotal'), s.total_events || 0);
    countUp($('kpiSuspicious'), s.suspicious_events || 0);
    countUp($('kpiCritical'), s.critical_alerts || 0);
    $('kpiStatus').textContent = s.last_status || 'Idle';
    $('kpiFilename').textContent = s.filename || 'No dataset loaded';
    $('lastRunLabel').textContent = s.filename ? `Last run · ${s.filename}` : 'No analysis yet';
    $('engineStatus').textContent = s.total_events > 0 ? 'Engine Ready' : 'Engine Idle';

    renderNormalChart(s.normal_vs_suspicious || { Normal: 0, Suspicious: 0 });
    renderSeverityChart(s.severity_breakdown || {});
    renderTimelineChart(s.events_over_time || {});

    const tbody = $('recentBody');
    const rows = s.recent_activity || [];
    if (!rows.length) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="5">No events analyzed yet.</td></tr>`;
    } else {
      tbody.innerHTML = rows.map((r) => `
        <tr>
          <td class="mono">${escapeHtml(r.timestamp || '—')}</td>
          <td class="mono">${escapeHtml(r.source_ip || '—')}</td>
          <td>${escapeHtml(r.event_type || '—')}</td>
          <td>${sevBadge(r.severity)}</td>
          <td style="color:var(--txt-2);font-size:12px;">${escapeHtml(r.detection_reason || '—')}</td>
        </tr>`).join('');
    }
    lucide.createIcons();
  };

  try {
    await window.stCache.swr(cacheKey, () => api.stats(), {
      ttlMs: 120000,
      force,
      onData: renderStats
    });
  } catch (e) {
    if (skel) skel.style.display = 'none';
    console.error(e);
  }
}

/* ===================== LOG ANALYZER ===================== */
async function loadLogs(force = false) {
  const tbody = $('logsBody');
  const cacheKey = `logs:${state.currentRunId || 'latest'}:${state.page}:${state.logSeverity}:${state.logSearch}`;
  if (tbody && !window.stCache.get(cacheKey)) {
    tbody.innerHTML = window.stSkeletonRows(7, 6);
  }

  const renderLogs = (data) => {
    const rows = data.logs || [];
    $('logCountLabel').textContent = `${data.total || 0} records`;

    if (!rows.length) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="7">No events yet. Upload a CSV or load the sample dataset.</td></tr>`;
    } else {
      tbody.innerHTML = rows.map((r) => `
        <tr>
          <td class="mono">${escapeHtml(r.timestamp || '—')}</td>
          <td class="mono">${escapeHtml(r.source_ip || '—')}</td>
          <td>${escapeHtml(r.username || '—')}</td>
          <td>${escapeHtml(r.event_type || '—')}</td>
          <td>${escapeHtml(r.status || '—')}</td>
          <td>${sevBadge(r.severity)}</td>
          <td style="color:var(--txt-2);font-size:12px;max-width:280px;">${escapeHtml(r.detection_reason || '—')}</td>
        </tr>`).join('');
    }

    const totalPages = Math.max(1, Math.ceil((data.total || 0) / state.perPage));
    $('pageInfo').textContent = `Page ${state.page} of ${totalPages}`;
    $('prevPage').disabled = state.page <= 1;
    $('nextPage').disabled = state.page >= totalPages;
  };

  try {
    await window.stCache.swr(cacheKey, () => api.logs(), {
      ttlMs: 90000,
      force,
      onData: renderLogs
    });
  } catch (e) {
    console.error(e);
  }
}

function bindAnalyzerFilters() {
  let t1, t2;
  $('logSearch').addEventListener('input', (e) => {
    clearTimeout(t1);
    t1 = setTimeout(() => { state.logSearch = e.target.value.trim(); state.page = 1; loadLogs(); }, 280);
  });
  $('logSeverity').addEventListener('change', (e) => {
    state.logSeverity = e.target.value; state.page = 1; loadLogs();
  });
  $('prevPage').addEventListener('click', () => { if (state.page > 1) { state.page--; loadLogs(); } });
  $('nextPage').addEventListener('click', () => { state.page++; loadLogs(); });
}

/* ===================== UPLOAD & SAMPLE ===================== */
async function runUpload(file) {
  setLoader(true);
  resetPipeline();
  setPipeline(1, 'Receiving file…');
  try {
    const res = await api.upload(file);
    setPipeline(2, 'Validating records…');
    await new Promise((r) => setTimeout(r, 250));
    setPipeline(3, 'Applying detection rules…');
    await new Promise((r) => setTimeout(r, 250));
    setPipeline(4, 'Saving results…');
    await new Promise((r) => setTimeout(r, 200));

    showRunStats(res.stats);
    toast('success', 'Analysis Complete', `Processed ${res.stats.valid} valid records · ${res.stats.suspicious} suspicious events flagged.`);
    state.currentRunId = null; // show newly uploaded run
    window.stCache.invalidate('');
    await Promise.all([loadUploadHistory(true), loadStats(true), loadLogs(true), loadThreats(true)]);
    if (typeof window.populateReportRuns === 'function') window.populateReportRuns(true);
    setPipeline(5, 'Done.');
    switchView('analyzer');
  } catch (e) {
    toast('error', 'Upload Failed', e.message || 'Unable to process file.');
    setPipeline(0, 'Failed.');
  } finally {
    setLoader(false);
  }
}

async function runSample() {
  const scenarioEl = $('simScenarioSelect');
  const scenario = scenarioEl ? scenarioEl.value : 'mixed';
  const scenarioLabel = scenarioEl ? scenarioEl.options[scenarioEl.selectedIndex].text.replace('Scenario: ', '') : 'Mixed SOC Attack';

  const existing = document.getElementById('simProgressOverlay');
  if (existing) existing.remove();

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const nowStamp = () => {
    const d = new Date();
    return d.toTimeString().slice(0, 8);
  };

  const scenarioProfiles = {
    mixed: {
      ips: ['185.220.101.44:22', '45.155.205.91:443', '91.132.147.203:8080', '203.0.113.55:3306', '192.168.1.22:443', '10.0.0.34:445'],
      users: ['admin', 'root', 'ckent', 'jdoe', 'asmith', 'sec_ops'],
      alerts: [
        'Rule 1 triggered: 8 rapid failed logins on admin from 185.220.101.44',
        'Rule 3 triggered: Post-failure account takeover pattern on ckent',
        'Rule 2 triggered: Perimeter port_scan burst from 203.0.113.55'
      ]
    },
    brute_force: {
      ips: ['185.220.101.44:22', '45.155.205.91:22', '91.132.147.203:3389', '194.26.135.88:22', '192.168.1.50:443'],
      users: ['admin', 'root', 'sysadmin', 'db_admin', 'deploy_bot', 'sec_ops'],
      alerts: [
        'Rule 1 triggered: Credential stuffing wave across 4 external IPs',
        'Rule 1 triggered: High-velocity SSH auth failures targeting root & sysadmin',
        'Escalating brute-force sources to Critical severity'
      ]
    },
    takeover: {
      ips: ['185.220.101.44:443', '91.132.147.203:8080', '194.26.135.88:443', '10.0.0.15:445', '192.168.1.80:443'],
      users: ['tstark', 'bwayne', 'dprince', 'ckent', 'nromanoff'],
      alerts: [
        'Rule 3 triggered: Failed login spike followed by sudden login success on tstark',
        'Rule 3 triggered: Anomalous post-compromise file_access & api_request on bwayne',
        'Lateral session correlation flagged for dprince'
      ]
    },
    ddos_probe: {
      ips: ['185.220.101.44:80', '45.155.205.91:443', '91.132.147.203:8080', '194.26.135.88:3306', '203.0.113.55:22'],
      users: ['unknown', 'api_gateway', 'edge_proxy', 'jdoe', 'pparker'],
      alerts: [
        'Rule 2 triggered: High-frequency port_scan & unauthorized_access bursts',
        'Rule 2 triggered: Perimeter firewall access_denied flood from 4 external IPs',
        'Correlating DDoS probe signatures across edge endpoints'
      ]
    }
  };
  const profile = scenarioProfiles[scenario] || scenarioProfiles.mixed;

  const overlay = document.createElement('div');
  overlay.id = 'simProgressOverlay';
  overlay.style.cssText = 'position:fixed;inset:0;z-index:999999;background:rgba(4,7,15,0.86);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;';
  overlay.innerHTML = `
    <div class="sim-modal-card">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;">
        <span id="simLiveBadge" style="display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#22d3ee;background:rgba(34,211,238,0.12);border:1px solid rgba(34,211,238,0.35);padding:4px 10px;border-radius:999px;">
          <span style="width:7px;height:7px;border-radius:50%;background:#22d3ee;box-shadow:0 0 8px #22d3ee;animation:pulse 1s infinite;"></span>
          Live Telemetry Simulation
        </span>
        <span id="simPctText" style="font-family:'JetBrains Mono',monospace;font-size:17px;font-weight:700;color:#22d3ee;">0%</span>
      </div>
      <h3 id="simModalTitle" style="margin:0 0 4px;color:#fff;font-size:18px;">${escapeHtml(scenarioLabel)}</h3>
      <p id="simStepText" style="margin:0;font-size:12.5px;color:var(--txt-2);">Bootstrapping real-time SOC threat telemetry engine…</p>

      <div class="sim-visual-row">
        <div class="sim-radar" id="simRadar">
          <div class="sim-radar-ring"></div>
          <div class="sim-radar-ring inner"></div>
          <div class="sim-radar-crosshair"></div>
          <div class="sim-radar-sweep"></div>
          <span class="sim-radar-blip b1"></span>
          <span class="sim-radar-blip b2"></span>
          <span class="sim-radar-blip b3"></span>
        </div>
        <div>
          <div class="sim-stage-pills" id="simStagePills">
            <span class="sim-stage-pill" data-stage="1">1. Telemetry Init</span>
            <span class="sim-stage-pill" data-stage="2">2. Scanning IPs</span>
            <span class="sim-stage-pill" data-stage="3">3. Scanning Users</span>
            <span class="sim-stage-pill" data-stage="4">4. Threat Rules</span>
            <span class="sim-stage-pill" data-stage="5">5. Persist</span>
          </div>
          <div style="font-size:10.5px;text-transform:uppercase;letter-spacing:0.08em;color:var(--txt-3);margin-bottom:6px;font-weight:600;" id="simScannerLabel">Active Targets</div>
          <div class="sim-scanner-chips" id="simScannerChips"></div>
        </div>
      </div>

      <div class="sim-terminal" id="simTerminal"></div>

      <div style="width:100%;height:10px;background:rgba(15,23,42,0.9);border-radius:999px;overflow:hidden;border:1px solid rgba(120,145,200,0.2);margin-bottom:16px;">
        <div id="simProgressBar" style="width:0%;height:100%;background:linear-gradient(90deg,#22d3ee,#8b5cf6,#34d399);box-shadow:0 0 12px rgba(34,211,238,0.6);transition:width 0.35s ease;"></div>
      </div>

      <div id="simResultsBox" style="display:none;background:rgba(10,15,30,0.78);border:1px solid rgba(52,211,153,0.35);border-radius:12px;padding:14px;margin-bottom:16px;">
        <div style="color:#34d399;font-weight:700;font-size:13px;margin-bottom:10px;">✓ Simulation Complete — Verified Results Summary</div>
        <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;text-align:center;">
          <div style="background:rgba(255,255,255,0.03);padding:8px;border-radius:8px;">
            <div style="font-size:10.5px;color:var(--txt-3);text-transform:uppercase;">Total Events</div>
            <div id="simResTotal" style="font-size:16px;font-weight:700;color:#fff;margin-top:2px;">0</div>
          </div>
          <div style="background:rgba(255,255,255,0.03);padding:8px;border-radius:8px;">
            <div style="font-size:10.5px;color:var(--txt-3);text-transform:uppercase;">Valid Logs</div>
            <div id="simResValid" style="font-size:16px;font-weight:700;color:#22d3ee;margin-top:2px;">0</div>
          </div>
          <div style="background:rgba(244,63,94,0.08);padding:8px;border-radius:8px;border:1px solid rgba(244,63,94,0.2);">
            <div style="font-size:10.5px;color:#fda4af;text-transform:uppercase;">Suspicious</div>
            <div id="simResSuspicious" style="font-size:16px;font-weight:700;color:#fb7185;margin-top:2px;">0</div>
          </div>
        </div>
      </div>

      <div id="simModalFooter" style="display:none;justify-content:flex-end;gap:10px;">
        <button type="button" class="btn ghost" id="simCloseBtn">Close</button>
        <button type="button" class="btn primary" id="simViewResultsBtn">View Results</button>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);

  const barEl = overlay.querySelector('#simProgressBar');
  const pctEl = overlay.querySelector('#simPctText');
  const stepEl = overlay.querySelector('#simStepText');
  const badgeEl = overlay.querySelector('#simLiveBadge');
  const radarEl = overlay.querySelector('#simRadar');
  const chipsEl = overlay.querySelector('#simScannerChips');
  const scannerLabelEl = overlay.querySelector('#simScannerLabel');
  const termEl = overlay.querySelector('#simTerminal');

  const setProgress = (pct, msg) => {
    barEl.style.width = `${pct}%`;
    pctEl.textContent = `${pct}%`;
    if (msg) stepEl.textContent = msg;
  };

  const setStage = (stageNum) => {
    overlay.querySelectorAll('.sim-stage-pill').forEach((el) => {
      const n = parseInt(el.dataset.stage, 10);
      el.classList.toggle('done', n < stageNum);
      el.classList.toggle('active', n === stageNum);
    });
  };

  const pushTerm = (tag, tagClass, msg) => {
    const line = document.createElement('div');
    line.className = 'sim-term-line';
    line.innerHTML = `<span class="sim-term-ts">[${nowStamp()}]</span><span class="sim-term-tag ${tagClass}">${escapeHtml(tag)}</span><span class="sim-term-msg">${escapeHtml(msg)}</span>`;
    termEl.appendChild(line);
    termEl.scrollTop = termEl.scrollHeight;
  };

  const pushChip = (text, cls = '') => {
    const chip = document.createElement('span');
    chip.className = `sim-chip ${cls}`.trim();
    chip.textContent = text;
    chipsEl.appendChild(chip);
    while (chipsEl.children.length > 6) {
      chipsEl.removeChild(chipsEl.firstChild);
    }
  };

  resetPipeline();
  setPipeline(1, 'Generating real-time threat simulation…');

  try {
    // Stage 1: Telemetry Init (0% -> 16%)
    setStage(1);
    setProgress(8, 'Initializing real-time SOC threat stream & subnets…');
    scannerLabelEl.textContent = 'Subnets & Sensors';
    pushChip('192.168.1.0/24');
    pushChip('10.0.0.0/24');
    pushTerm('INIT', 'scan', `Loaded scenario profile: ${scenarioLabel}`);
    const apiPromise = api.loadSample(scenario);
    await wait(550);
    setProgress(16, 'Synchronizing packet capture & synthetic log stream…');
    pushTerm('STREAM', 'scan', 'Opening virtual SIEM collector & timestamp normalizer…');
    await wait(500);

    // Stage 2: Scanning IPs & Endpoints (16% -> 46%)
    setStage(2);
    chipsEl.innerHTML = '';
    scannerLabelEl.textContent = 'Scanning Source IPs & Ports';
    setPipeline(2, 'Scanning source IPs and network endpoints…');
    setProgress(22, 'Scanning source IPs, ports, and perimeter traffic…');
    for (let i = 0; i < profile.ips.length; i++) {
      const ipPort = profile.ips[i];
      const isExternal = !ipPort.startsWith('192.168.') && !ipPort.startsWith('10.0.');
      pushChip(ipPort, isExternal ? 'alert' : '');
      pushTerm(
        'SCAN IP',
        isExternal ? 'warn' : 'scan',
        `Probing ${ipPort} — ${isExternal ? 'external origin flagged for deep inspection' : 'internal host telemetry nominal'}`
      );
      const pct = Math.min(46, 22 + Math.round(((i + 1) / profile.ips.length) * 24));
      setProgress(pct, `Scanning endpoint ${ipPort} (${i + 1}/${profile.ips.length})…`);
      await wait(340);
    }

    // Stage 3: Scanning Users & Auth Sessions (46% -> 72%)
    setStage(3);
    chipsEl.innerHTML = '';
    scannerLabelEl.textContent = 'Auditing User Accounts & Sessions';
    setProgress(50, 'Auditing user accounts, login bursts, and privilege changes…');
    for (let i = 0; i < profile.users.length; i++) {
      const uname = profile.users[i];
      const isPriv = ['admin', 'root', 'sysadmin', 'db_admin', 'sec_ops', 'ckent', 'tstark', 'bwayne'].includes(uname);
      pushChip(`@${uname}`, isPriv ? 'user' : '');
      pushTerm(
        'SCAN USER',
        isPriv ? 'user' : 'scan',
        `Inspecting auth trail for user "${uname}" — ${isPriv ? 'checking failed logins & lateral access' : 'verifying baseline session activity'}`
      );
      const pct = Math.min(72, 50 + Math.round(((i + 1) / profile.users.length) * 22));
      setProgress(pct, `Auditing user account @${uname} (${i + 1}/${profile.users.length})…`);
      await wait(320);
    }

    // Stage 4: Evaluating Detection Rules & Hashing (72% -> 90%)
    setStage(4);
    chipsEl.innerHTML = '';
    scannerLabelEl.textContent = 'SOC Detection Rules & Hashing';
    setPipeline(3, 'Applying detection rules…');
    setProgress(76, 'Evaluating SOC detection rules & correlating attack chains…');
    for (let i = 0; i < profile.alerts.length; i++) {
      pushChip(`RULE-${i + 1} MATCH`, 'alert');
      pushTerm('DETECT', 'alert', profile.alerts[i]);
      const pct = Math.min(88, 76 + (i + 1) * 4);
      setProgress(pct, `Correlating threat signatures (${i + 1}/${profile.alerts.length})…`);
      await wait(440);
    }

    // Stage 5: Persisting Results (90% -> 100%)
    setStage(5);
    setPipeline(4, 'Saving results & cryptographic evidence…');
    setProgress(92, 'Computing SHA-256 evidence digest & persisting to SQLite…');
    const res = await apiPromise;
    const shortHash = res.sha256 ? `${res.sha256.slice(0, 18)}…` : 'verified';
    pushChip(`SHA-256 OK`);
    pushTerm('CRYPTO', 'ok', `Evidence sealed with SHA-256 (${shortHash})`);
    await wait(450);

    overlay.querySelectorAll('.sim-stage-pill').forEach((el) => {
      el.classList.remove('active');
      el.classList.add('done');
    });
    radarEl.classList.add('done');
    setProgress(100, 'Live simulation complete! All events and threats persisted.');
    pushTerm('DONE', 'ok', `Analyzed ${res.stats?.total ?? 0} events · ${res.stats?.suspicious ?? 0} suspicious flagged.`);

    badgeEl.style.color = '#34d399';
    badgeEl.style.background = 'rgba(16,185,129,0.12)';
    badgeEl.style.borderColor = 'rgba(16,185,129,0.35)';
    badgeEl.innerHTML = '✓ Simulation Complete';
    pctEl.style.color = '#34d399';

    overlay.querySelector('#simResTotal').textContent = res.stats?.total ?? 0;
    overlay.querySelector('#simResValid').textContent = res.stats?.valid ?? 0;
    overlay.querySelector('#simResSuspicious').textContent = res.stats?.suspicious ?? 0;
    overlay.querySelector('#simResultsBox').style.display = 'block';
    overlay.querySelector('#simModalFooter').style.display = 'flex';

    showRunStats(res.stats);
    state.currentRunId = null;
    window.stCache.invalidate('');
    await Promise.all([loadUploadHistory(true), loadStats(true), loadLogs(true), loadThreats(true)]);
    if (typeof window.populateReportRuns === 'function') window.populateReportRuns(true);
    setPipeline(5, 'Done.');

    overlay.querySelector('#simCloseBtn').addEventListener('click', () => {
      overlay.remove();
    });
    overlay.querySelector('#simViewResultsBtn').addEventListener('click', () => {
      overlay.remove();
      switchView('analyzer');
    });
  } catch (e) {
    overlay.remove();
    toast('error', 'Simulation Failed', e.message || 'Unable to run simulation.');
  }
}

function showRunStats(s) {
  const el = $('runStats');
  if (!el) return;
  if (!s || !(s.total > 0)) {
    el.style.display = 'none';
    return;
  }
  el.style.display = 'grid';
  $('rsTotal').textContent = s.total || 0;
  $('rsValid').textContent = s.valid || 0;
  $('rsInvalid').textContent = s.invalid || 0;
  $('rsSuspicious').textContent = s.suspicious || 0;
}

function bindUploader() {
  const dz = $('dropzone');
  const input = $('fileInput');
  const uploadTriggerBtn = $('uploadCsvTriggerBtn');

  if (uploadTriggerBtn) {
    uploadTriggerBtn.addEventListener('click', (e) => {
      e.preventDefault();
      input.click();
    });
  }

  dz.addEventListener('click', () => input.click());
  input.addEventListener('change', (e) => {
    if (e.target.files[0]) runUpload(e.target.files[0]);
    input.value = '';
  });

  ['dragenter', 'dragover'].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('dragover'); }));
  ['dragleave', 'drop'].forEach((ev) =>
    dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('dragover'); }));
  dz.addEventListener('drop', (e) => {
    const f = e.dataTransfer.files[0];
    if (f) runUpload(f);
  });

  $('loadSampleBtn').addEventListener('click', runSample);
  $('downloadTemplate').addEventListener('click', () => {
    window.location.href = '/api/download-template';
  });

  bindHistoryGrid();
}

/* ===================== UPLOAD HISTORY GRID ===================== */
let selectedHistoryRunId = null;
let historyRunsCache = [];

async function loadUploadHistory(force = false) {
  const tbody = $('uploadHistoryBody');
  const loadBtn = $('loadPreviousFileBtn');
  const selectedBar = $('historySelectedBar');
  if (!tbody) return;

  const cacheKey = 'runs:all';
  if (!window.stCache.get(cacheKey)) {
    tbody.innerHTML = window.stSkeletonRows(5, 4);
  }

  const renderRuns = (res) => {
    const runs = (res && res.data) ? res.data : [];
    historyRunsCache = runs;

    if (!runs.length) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="5">No files uploaded yet. Upload a CSV to view history.</td></tr>`;
      if (loadBtn) loadBtn.disabled = true;
      if (selectedBar) selectedBar.style.display = 'none';
      selectedHistoryRunId = null;
      return;
    }

    tbody.innerHTML = runs.map((r) => {
      const isSelected = selectedHistoryRunId === r.id;
      const isCurrentActive = state.currentRunId ? state.currentRunId === r.id : false;
      return `
        <tr class="history-row ${isSelected ? 'selected' : ''}" data-run-id="${r.id}">
          <td style="text-align: center;">
            <input type="radio" name="historyFileSelect" class="history-radio" value="${r.id}" ${isSelected ? 'checked' : ''} />
          </td>
          <td>
            <div class="history-fname">
              <i data-lucide="file-spreadsheet"></i>
              <span title="${escapeHtml(r.filename)}">${escapeHtml(r.filename)}</span>
              ${isCurrentActive ? '<span class="status-pill status-success" style="font-size: 10px; padding: 2px 6px; margin-left: 6px;">Active</span>' : ''}
            </div>
          </td>
          <td style="font-size: 12px; color: var(--txt-2); font-family: 'JetBrains Mono', monospace;">
            ${escapeHtml(r.timestamp || '—')}
          </td>
          <td>
            <span style="font-size: 12px; font-weight: 600; color: #22d3ee;">${r.total_records || 0}</span>
            ${r.suspicious_count > 0 ? `<span style="font-size: 11px; color: #fb7185; margin-left: 4px;">(${r.suspicious_count} flagged)</span>` : ''}
          </td>
          <td>
            <span class="status-pill status-success" style="font-size: 10.5px;">${escapeHtml(r.status || 'Completed')}</span>
          </td>
        </tr>
      `;
    }).join('');

    if (window.lucide) lucide.createIcons();
    updateHistorySelectionUI();
  };

  try {
    await window.stCache.swr(cacheKey, () => api.runs(), {
      ttlMs: 180000,
      force,
      onData: renderRuns
    });
  } catch (err) {
    console.warn('Failed to load upload history:', err);
    tbody.innerHTML = `<tr class="empty-row"><td colspan="5">Failed to load upload history.</td></tr>`;
  }
}

function selectHistoryRun(runId) {
  const parsedId = parseInt(runId, 10);
  // Toggle selection: if already selected, deselect it
  if (selectedHistoryRunId === parsedId) {
    deselectHistoryRun();
    return;
  }
  selectedHistoryRunId = parsedId;
  document.querySelectorAll('#uploadHistoryTable tr.history-row').forEach((tr) => {
    const id = parseInt(tr.dataset.runId, 10);
    const radio = tr.querySelector('input[type="radio"]');
    if (id === selectedHistoryRunId) {
      tr.classList.add('selected');
      if (radio) radio.checked = true;
    } else {
      tr.classList.remove('selected');
      if (radio) radio.checked = false;
    }
  });
  updateHistorySelectionUI();
}

function deselectHistoryRun() {
  selectedHistoryRunId = null;
  document.querySelectorAll('#uploadHistoryTable tr.history-row').forEach((tr) => {
    tr.classList.remove('selected');
    const radio = tr.querySelector('input[type="radio"]');
    if (radio) radio.checked = false;
  });
  updateHistorySelectionUI();
}

function updateHistorySelectionUI() {
  const loadBtn = $('loadPreviousFileBtn');
  const selectedBar = $('historySelectedBar');
  const nameEl = $('historySelectedName');
  const metaEl = $('historySelectedMeta');

  if (!selectedHistoryRunId) {
    if (loadBtn) loadBtn.disabled = true;
    if (selectedBar) selectedBar.style.display = 'none';
    return;
  }

  const run = historyRunsCache.find((r) => r.id === selectedHistoryRunId);
  if (loadBtn) loadBtn.disabled = false;
  if (selectedBar) {
    selectedBar.style.display = 'flex';
    if (nameEl) nameEl.textContent = run ? run.filename : `Run #${selectedHistoryRunId}`;
    if (metaEl) metaEl.textContent = run ? `(${run.timestamp} · ${run.total_records} records)` : '';
  }
}

async function loadSelectedPreviousFile() {
  if (!selectedHistoryRunId) {
    toast('info', 'No File Selected', 'Please click a CSV file in the history grid first.');
    return;
  }

  const run = historyRunsCache.find((r) => r.id === selectedHistoryRunId);
  const fname = run ? run.filename : `Run #${selectedHistoryRunId}`;

  setLoader(true);
  try {
    const res = await api.activateRun(selectedHistoryRunId);
    state.currentRunId = selectedHistoryRunId;
    state.page = 1;

    if (res.stats) {
      showRunStats(res.stats);
    }

    await loadStats(state.currentRunId);
    await loadLogs(state.currentRunId);
    await loadThreats();
    await loadUploadHistory();

    toast('success', 'File Loaded', `Successfully loaded previous file: "${fname}" with ${res.stats?.valid || res.run?.valid_records || 0} valid records.`);
  } catch (err) {
    toast('error', 'Load Failed', err.message || 'Failed to load selected previous file.');
  } finally {
    setLoader(false);
  }
}

function bindHistoryGrid() {
  const tbody = $('uploadHistoryBody');
  const loadBtn = $('loadPreviousFileBtn');
  const clearBtn = $('clearHistorySelectBtn');

  if (tbody) {
    tbody.addEventListener('click', (e) => {
      const row = e.target.closest('tr.history-row');
      if (row && row.dataset.runId) {
        selectHistoryRun(row.dataset.runId);
      }
    });
  }

  if (loadBtn) {
    loadBtn.addEventListener('click', (e) => {
      e.preventDefault();
      loadSelectedPreviousFile();
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', (e) => {
      e.preventDefault();
      deselectHistoryRun();
    });
  }
}

/* ===================== THREATS ===================== */
async function loadThreats(force = false) {
  const tbody = $('threatsBody');
  const p = new URLSearchParams({
    search: state.threatSearch,
    severity: state.threatSeverity
  });
  if (state.currentRunId) p.set('run_id', state.currentRunId);
  const cacheKey = `threats:${p.toString()}`;

  if (tbody && !window.stCache.get(cacheKey)) {
    tbody.innerHTML = window.stSkeletonRows(9, 5);
  }

  const renderThreats = (data) => {
    const rows = data.data || [];
    $('threatCountLabel').textContent = `${rows.length} findings`;
    const openCount = rows.filter((r) => !['Resolved', 'Completed', 'Closed', 'False Positive'].includes(r.status)).length;
    $('navThreatBadge').textContent = openCount;
    $('navThreatBadge').dataset.zero = openCount === 0;

    if (!rows.length) {
      tbody.innerHTML = `<tr class="empty-row"><td colspan="9">No threats detected yet.</td></tr>`;
    } else {
      const getAttackType = (ruleId) => {
        const id = (ruleId || '').toUpperCase();
        if (id === 'RULE-01') return { label: 'Brute Force', color: '#fb7185', bg: 'rgba(244,63,94,0.12)', border: 'rgba(244,63,94,0.35)' };
        if (id === 'RULE-02') return { label: 'Account Takeover', color: '#fbbf24', bg: 'rgba(245,158,11,0.12)', border: 'rgba(245,158,11,0.35)' };
        if (id === 'RULE-03') return { label: 'Anomalous Access / DDoS', color: '#60a5fa', bg: 'rgba(59,130,246,0.12)', border: 'rgba(59,130,246,0.35)' };
        return { label: 'Suspicious Activity', color: '#a78bfa', bg: 'rgba(139,92,246,0.12)', border: 'rgba(139,92,246,0.35)' };
      };
      tbody.innerHTML = rows.map((r) => {
        const atk = getAttackType(r.rule_id);
        const safeId = parseInt(r.id, 10) || 0;
        return `
        <tr class="clickable-row" data-finding-id="${safeId}" title="Click to inspect finding details">
          <td class="mono">#${safeId}</td>
          <td class="mono">${escapeHtml(r.detected_at || '—')}</td>
          <td class="mono">${escapeHtml(r.source_ip || '—')}</td>
          <td class="mono" style="color:var(--cyan);font-weight:600;">${escapeHtml(r.rule_id || '—')}</td>
          <td><span style="display:inline-block;padding:3px 9px;border-radius:6px;font-size:11px;font-weight:600;color:${atk.color};background:${atk.bg};border:1px solid ${atk.border};white-space:nowrap;">${escapeHtml(atk.label)}</span></td>
          <td style="color:var(--txt-0);font-weight:500;">${escapeHtml(r.rule_name || r.rule_id || '—')}</td>
          <td>${sevBadge(r.severity)}</td>
          <td style="color:var(--txt-2);font-size:12px;line-height:1.4;" class="threat-evidence-cell">${escapeHtml(r.description || '—')}</td>
          <td><span class="sev Informational finding-status-badge" style="color:#a78bfa;">${escapeHtml(r.status || 'New')}</span></td>
        </tr>`;
      }).join('');
      tbody.querySelectorAll('tr[data-finding-id]').forEach((rowEl) => {
        rowEl.addEventListener('click', () => openFindingModal(parseInt(rowEl.dataset.findingId, 10)));
      });
    }
  };

  try {
    await window.stCache.swr(cacheKey, async () => {
      const res = await fetch(`/api/investigations/1/findings?${p}`);
      return res.json();
    }, { ttlMs: 90000, force, onData: renderThreats });
  } catch (e) {
    console.error(e);
  }
}

let currentFindingId = null;

async function openFindingModal(id) {
  currentFindingId = id;
  try {
    const res = await fetch(`/api/findings/${id}`);
    const data = await res.json();
    if (!data.ok) throw new Error(data.error);
    const f = data.data;

    $('modalFindingTitle').textContent = `Finding #${f.id} — ${f.rule_id}`;
    $('modalRuleName').textContent = `${f.rule_id}: ${f.rule_name}`;
    $('modalSeverityBadge').innerHTML = sevBadge(f.severity);
    $('modalStatusSelect').value = f.status;
    $('modalDescription').textContent = f.description;
    $('modalEventCount').textContent = (f.supporting_events || []).length;

    const evBody = $('modalEventsBody');
    const evs = f.supporting_events || [];
    if (!evs.length) {
      evBody.innerHTML = `<tr class="empty-row"><td colspan="6">No supporting events.</td></tr>`;
    } else {
      evBody.innerHTML = evs.map((e) => `
        <tr>
          <td class="mono">#${parseInt(e.id, 10) || 0}</td>
          <td class="mono">${escapeHtml(e.timestamp || '—')}</td>
          <td class="mono">${escapeHtml(e.source_ip || '—')}</td>
          <td>${escapeHtml(e.username || '—')}</td>
          <td>${escapeHtml(e.event_type || '—')}</td>
          <td>${escapeHtml(e.status || '—')}</td>
        </tr>`).join('');
    }

    renderNotes(f.notes || []);
    $('findingModalOverlay').classList.add('active');
    lucide.createIcons();
  } catch (e) {
    toast('error', 'Error', e.message);
  }
}

function renderNotes(notes) {
  const list = $('modalNotesList');
  if (!notes.length) {
    list.innerHTML = `<div style="font-size:12px;color:var(--txt-2);">No investigation notes yet.</div>`;
    return;
  }
  list.innerHTML = notes.map((n) => `
    <div class="note-item">
      <div class="note-date">${escapeHtml(n.created_at || 'Just now')}</div>
      <div>${escapeHtml(n.note_text || '')}</div>
    </div>`).join('');
}

document.addEventListener('DOMContentLoaded', () => {
  if ($('modalCloseBtn')) {
    $('modalCloseBtn').addEventListener('click', () => {
      $('findingModalOverlay').classList.remove('active');
    });
  }
  if ($('findingModalOverlay')) {
    $('findingModalOverlay').addEventListener('click', (e) => {
      if (e.target === $('findingModalOverlay')) $('findingModalOverlay').classList.remove('active');
    });
  }
  if ($('modalStatusSelect')) {
    $('modalStatusSelect').addEventListener('change', async (e) => {
      if (!currentFindingId) return;
      const newStatus = e.target.value;
      const rowBadge = document.querySelector(`tr[data-finding-id="${currentFindingId}"] .finding-status-badge`);
      const prevStatus = rowBadge ? rowBadge.textContent : '';
      // Optimistic UI: update table status immediately before server responds
      if (rowBadge) rowBadge.textContent = newStatus;
      try {
        const res = await fetch(`/api/findings/${currentFindingId}/status`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status: newStatus })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        window.stCache.invalidate('threats:');
        toast('success', 'Status Updated', `Finding #${currentFindingId} status updated to ${newStatus}`);
        loadThreats(true);
      } catch (err) {
        if (rowBadge && prevStatus) rowBadge.textContent = prevStatus;
        e.target.value = prevStatus || e.target.value;
        toast('error', 'Update Failed', err.message);
      }
    });
  }
  if ($('modalAddNoteBtn')) {
    $('modalAddNoteBtn').addEventListener('click', async () => {
      if (!currentFindingId) return;
      const noteInput = $('modalNoteInput');
      const text = noteInput.value.trim();
      if (!text) return;

      // Optimistic UI: append note & clear input immediately
      const list = $('modalNotesList');
      const prevListHtml = list ? list.innerHTML : '';
      noteInput.value = '';
      if (list) {
        if (!list.querySelector('.note-item')) list.innerHTML = '';
        const optNote = document.createElement('div');
        optNote.className = 'note-item st-optimistic-row';
        optNote.innerHTML = `<div class="note-date">Just now</div><div>${escapeHtml(text)}</div>`;
        list.appendChild(optNote);
      }

      try {
        const res = await fetch(`/api/findings/${currentFindingId}/notes`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ note_text: text })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        window.stCache.invalidate('threats:');
        toast('success', 'Note Added', 'Investigation note saved successfully.');
        openFindingModal(currentFindingId);
      } catch (err) {
        if (list) list.innerHTML = prevListHtml;
        noteInput.value = text;
        toast('error', 'Failed to Add Note', err.message);
      }
    });
  }
});

function bindThreatFilters() {
  let t;
  $('threatSearch').addEventListener('input', (e) => {
    clearTimeout(t);
    t = setTimeout(() => { state.threatSearch = e.target.value.trim(); loadThreats(); }, 280);
  });
  $('threatSeverity').addEventListener('change', (e) => {
    state.threatSeverity = e.target.value; loadThreats();
  });
}

/* ===================== QUICK ACTIONS ===================== */
function bindQuickActions() {
  $('qaUpload').addEventListener('click', () => { switchView('analyzer'); setTimeout(() => $('fileInput').click(), 300); });
  $('qaSample').addEventListener('click', runSample);
  $('qaThreats').addEventListener('click', () => switchView('threats'));
  $('emptyUploadBtn')?.addEventListener('click', () => { switchView('analyzer'); setTimeout(() => $('fileInput').click(), 300); });
  $('emptySimBtn')?.addEventListener('click', runSample);
  $('refreshBtn').addEventListener('click', async () => {
    const btn = $('refreshBtn');
    const icon = btn.querySelector('svg, i');
    if (icon) icon.classList.add('st-spin');
    btn.disabled = true;
    try {
      window.stCache.invalidate('');
      await Promise.all([loadStats(true), loadLogs(true), loadThreats(true), loadUploadHistory(true)]);
      toast('info', 'Refreshed', 'Dashboard data reloaded.');
    } finally {
      if (icon) icon.classList.remove('st-spin');
      btn.disabled = false;
    }
  });
}

/* ===================== 3D TILT ===================== */
function bindTilt() {
  document.querySelectorAll('.tilt').forEach((el) => {
    el.addEventListener('mousemove', (e) => {
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - 0.5;
      const y = (e.clientY - r.top) / r.height - 0.5;
      el.style.transform = `perspective(900px) rotateY(${x * 8}deg) rotateX(${-y * 8}deg) translateY(-4px) scale(1.01)`;
    });
    el.addEventListener('mouseleave', () => {
      el.style.transform = '';
    });
  });
}

/* ===================== THREE BUGS TRANSITIONS ===================== */
function triggerScreenFlash() {
  const flash = $('screenCyberWarp');
  if (!flash) return;
  flash.classList.add('flash');
  setTimeout(() => flash.classList.remove('flash'), 450);
}

function animateLandingToLoginTransition(onComplete) {
  const stage = $('bugTeleportStage');
  const flyerBit = $('bugFlyerBit');
  const flyerGlitch = $('bugFlyerGlitch');
  const flyerScout = $('bugFlyerScout');
  const landingContent = document.querySelector('.landing-content');
  const loginContainer = document.querySelector('.neu-login-container');

  if (landingContent) landingContent.classList.add('trans-out');
  triggerScreenFlash();

  if (!stage || !flyerBit || !flyerGlitch || !flyerScout) {
    if (onComplete) onComplete();
    return;
  }

  // Measure start and destination positions
  const startCards = document.querySelectorAll('.landing-char-card');
  const targetPods = [$('charPodBit'), $('charPodGlitch'), $('charPodScout')];

  const w = window.innerWidth;
  const h = window.innerHeight;

  // Defaults if elements not yet rendered
  let bitStart = { x: w * 0.35, y: h * 0.55 };
  let glitchStart = { x: w * 0.5, y: h * 0.55 };
  let scoutStart = { x: w * 0.65, y: h * 0.55 };

  if (startCards.length >= 3) {
    const r0 = startCards[0].getBoundingClientRect();
    const r1 = startCards[1].getBoundingClientRect();
    const r2 = startCards[2].getBoundingClientRect();
    bitStart = { x: r0.left + r0.width / 2 - 36, y: r0.top + r0.height / 2 - 40 };
    glitchStart = { x: r1.left + r1.width / 2 - 36, y: r1.top + r1.height / 2 - 40 };
    scoutStart = { x: r2.left + r2.width / 2 - 36, y: r2.top + r2.height / 2 - 40 };
  }

  // Set initial flyer positions
  stage.classList.add('active');
  flyerBit.style.transform = `translate(${bitStart.x}px, ${bitStart.y}px) scale(0.6)`;
  flyerGlitch.style.transform = `translate(${glitchStart.x}px, ${glitchStart.y}px) scale(0.6)`;
  flyerScout.style.transform = `translate(${scoutStart.x}px, ${scoutStart.y}px) scale(0.6)`;
  flyerBit.style.opacity = '1';
  flyerGlitch.style.opacity = '1';
  flyerScout.style.opacity = '1';

  // Fly animation with hyperdrive swoop
  requestAnimationFrame(() => {
    setTimeout(() => {
      let bitEnd = { x: w * 0.38 - 36, y: h * 0.28 };
      let glitchEnd = { x: w * 0.5 - 36, y: h * 0.25 };
      let scoutEnd = { x: w * 0.62 - 36, y: h * 0.28 };

      if (targetPods[0] && targetPods[1] && targetPods[2]) {
        const tb0 = targetPods[0].getBoundingClientRect();
        const tb1 = targetPods[1].getBoundingClientRect();
        const tb2 = targetPods[2].getBoundingClientRect();
        if (tb0.width > 0) bitEnd = { x: tb0.left + tb0.width / 2 - 36, y: tb0.top + tb0.height / 2 - 40 };
        if (tb1.width > 0) glitchEnd = { x: tb1.left + tb1.width / 2 - 36, y: tb1.top + tb1.height / 2 - 40 };
        if (tb2.width > 0) scoutEnd = { x: tb2.left + tb2.width / 2 - 36, y: tb2.top + tb2.height / 2 - 40 };
      }

      flyerBit.style.transform = `translate(${bitEnd.x}px, ${bitEnd.y}px) scale(1.1) rotate(-8deg)`;
      flyerGlitch.style.transform = `translate(${glitchEnd.x}px, ${glitchEnd.y}px) scale(1.2) rotate(0deg)`;
      flyerScout.style.transform = `translate(${scoutEnd.x}px, ${scoutEnd.y}px) scale(1.1) rotate(8deg)`;
    }, 50);
  });

  setTimeout(() => {
    if (onComplete) onComplete();
    if (loginContainer) loginContainer.classList.add('trans-in');
    triggerScreenFlash();
    setTimeout(() => {
      flyerBit.style.opacity = '0';
      flyerGlitch.style.opacity = '0';
      flyerScout.style.opacity = '0';
      setTimeout(() => {
        stage.classList.remove('active');
        if (landingContent) landingContent.classList.remove('trans-out');
      }, 400);
    }, 300);
  }, 600);
}

function animateLoginToDashboardTransition(onComplete) {
  const overlay = $('neuLoginOverlay');
  const appShell = document.querySelector('.app-shell');
  const landingVideo = $('landingVideo');
  if (landingVideo) {
    try { landingVideo.pause(); } catch (_) {}
  }

  // Trigger cyber warp screen flash effect
  triggerScreenFlash();

  if (overlay) overlay.classList.add('login-unlocking');

  // Celebrate with flip animations, quote bubbles, and particle effects
  if (window.ThreeBugs) {
    if (typeof window.ThreeBugs.scatter === 'function') {
      window.ThreeBugs.scatter();
    }
    if (window.ThreeBugs.bugs && window.ThreeBugs.bugs.length >= 3) {
      window.ThreeBugs.bugs.forEach((b, idx) => {
        setTimeout(() => {
          if (typeof b.celebrate === 'function') b.celebrate();
        }, idx * 180);
      });
      window.ThreeBugs.bugs[0].say("Access Verified! Welcome Operator 🛡️");
      setTimeout(() => window.ThreeBugs.bugs[1].say("Initializing Threat Telemetry! ⚡"), 600);
      setTimeout(() => window.ThreeBugs.bugs[2].say("Security Console Nominal! 🔍"), 1200);
    }
  }

  setTimeout(() => {
    if (overlay) {
      overlay.classList.add('hidden');
      overlay.classList.remove('login-unlocking');
    }
    if (appShell) {
      appShell.classList.add('dashboard-unlocked');
      setTimeout(() => appShell.classList.remove('dashboard-unlocked'), 850);
    }
    if (onComplete) onComplete();
  }, 680);
}

/* ===================== LANDING INTRO ===================== */
function initLandingIntro() {
  const overlay = $('landingIntroOverlay');
  const video = $('landingVideo');
  const enterBtn = $('landingEnterBtn');
  const skipBtn = $('landingSkipBtn');
  const replayBtn = $('replayIntroBtn');

  function dismissIntro() {
    if (!overlay.classList.contains('fade-out')) {
      animateLandingToLoginTransition(() => {
        overlay.classList.add('fade-out');
        if (video) video.pause();
      });
    }
  }

  function showIntro() {
    overlay.classList.remove('fade-out');
    if (video) {
      video.currentTime = 0;
      video.play().catch(() => {});
    }
  }

  if (enterBtn) enterBtn.addEventListener('click', dismissIntro);
  if (skipBtn) skipBtn.addEventListener('click', dismissIntro);
  if (video) {
    video.addEventListener('ended', dismissIntro);
    video.play().catch(() => {});
  }
  if (replayBtn) {
    replayBtn.addEventListener('click', () => {
      showIntro();
      toast('info', 'Intro Replayed', 'Playing The Three Bugs animation.');
    });
  }

  const switchUserBtn = $('landingSwitchUserBtn');
  if (switchUserBtn) {
    switchUserBtn.addEventListener('click', async () => {
      try { await api.logout(); } catch (_) {}
      currentUser = null;
      updateAuthUI(null);
      const loginOverlay = $('neuLoginOverlay');
      if (loginOverlay) {
        loginOverlay.classList.remove('hidden', 'login-unlocking');
      }
      dismissIntro();
    });
  }
}

/* ===================== CYBER CANVAS PARTICLE NETWORK ===================== */
function initCyberCanvas() {
  const canvas = $('cyberCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let width = canvas.width = window.innerWidth;
  let height = canvas.height = window.innerHeight;

  window.addEventListener('resize', () => {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  }, { passive: true });

  const particles = [];
  // Optimized particle count for high frame-rates
  const count = Math.min(width > 1000 ? 32 : 18, 40);

  for (let i = 0; i < count; i++) {
    particles.push({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.7,
      vy: (Math.random() - 0.5) * 0.7,
      radius: Math.random() * 1.5 + 1
    });
  }

  let mouseX = -1000;
  let mouseY = -1000;
  let isMoving = false;
  window.addEventListener('mousemove', (e) => {
    mouseX = e.clientX;
    mouseY = e.clientY;
    isMoving = true;
  }, { passive: true });

  let lastFrame = 0;
  function animate(now) {
    requestAnimationFrame(animate);
    // Throttle canvas draw to ~35fps to avoid starving CPU/GPU
    if (now - lastFrame < 26) return;
    lastFrame = now;

    if (document.hidden) return;

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = 'rgba(34, 211, 238, 0.75)';

    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];
      p.x += p.vx;
      p.y += p.vy;

      if (p.x < 0 || p.x > width) p.vx *= -1;
      if (p.y < 0 || p.y > height) p.vy *= -1;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
      ctx.fill();

      for (let j = i + 1; j < particles.length; j++) {
        const p2 = particles[j];
        const dx = p.x - p2.x;
        const dy = p.y - p2.y;
        const distSq = dx * dx + dy * dy;
        // Compare squared distance to avoid expensive Math.sqrt() on every frame
        if (distSq < 10000) { // 100px
          const dist = Math.sqrt(distSq);
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(p2.x, p2.y);
          ctx.strokeStyle = `rgba(34, 211, 238, ${0.16 * (1 - dist / 100)})`;
          ctx.stroke();
        }
      }

      if (isMoving) {
        const mdx = p.x - mouseX;
        const mdy = p.y - mouseY;
        const mdistSq = mdx * mdx + mdy * mdy;
        if (mdistSq < 16900) { // 130px
          const mdist = Math.sqrt(mdistSq);
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(mouseX, mouseY);
          ctx.strokeStyle = `rgba(139, 92, 246, ${0.35 * (1 - mdist / 130)})`;
          ctx.stroke();
        }
      }
    }
  }
  requestAnimationFrame(animate);
}

/* ===================== CYBER CURSOR (60FPS GPU ACCELERATED) ===================== */
function initCyberCursor() {
  const cursor = $('cyberCursor');
  if (!cursor) return;

  let targetX = -100;
  let targetY = -100;
  let rafPending = false;
  let isHover = false;
  let isDown = false;

  function renderCursor() {
    // Center the whole paw directly on the mouse pointer (offset by half of 20px)
    const offsetX = targetX - 10;
    const offsetY = targetY - 10;
    const scale = isDown ? 0.8 : (isHover ? 1.2 : 1.0);
    const rotate = isDown ? -10 : (isHover ? -6 : 0);
    cursor.style.transform = `translate3d(${offsetX}px, ${offsetY}px, 0) scale(${scale}) rotate(${rotate}deg)`;
    rafPending = false;
  }

  function requestRender() {
    if (!rafPending) {
      rafPending = true;
      requestAnimationFrame(renderCursor);
    }
  }

  window.addEventListener('mousemove', (e) => {
    targetX = e.clientX;
    targetY = e.clientY;
    document.body.classList.add('cursor-active');
    requestRender();
  }, { passive: true });

  window.addEventListener('mousedown', () => {
    isDown = true;
    document.body.classList.add('cursor-down');
    requestRender();
  });

  window.addEventListener('mouseup', () => {
    isDown = false;
    document.body.classList.remove('cursor-down');
    requestRender();
  });

  document.addEventListener('mouseleave', () => {
    document.body.classList.remove('cursor-active');
  });

  const interactiveSelector = 'button, a, input, select, label, textarea, .qa, .dropzone, .nav-item, .kpi, .icon-btn, .clickable, .clickable-row, tr, .bug-entity, [role="button"], [onclick], .history-row';
  document.addEventListener('mouseover', (e) => {
    if (e.target.closest && e.target.closest(interactiveSelector)) {
      isHover = true;
      document.body.classList.add('cursor-hover');
      requestRender();
    }
  }, { passive: true });
  document.addEventListener('mouseout', (e) => {
    if (!e.relatedTarget || !e.relatedTarget.closest || !e.relatedTarget.closest(interactiveSelector)) {
      isHover = false;
      document.body.classList.remove('cursor-hover');
      requestRender();
    }
  }, { passive: true });
}

/* ===================== AUTH & NEUMORPHIC LOGIN CONTROLLER ===================== */
let currentUser = null;
let lockoutInterval = null;

function setCharacterMood(char, mood, text) {
  const pod = $(`charPod${char}`);
  const bubble = $(`charBubble${char}`);
  if (!pod || !bubble) return;

  if (text) bubble.textContent = text;
  pod.classList.add('speaking');
  clearTimeout(pod._speakTimeout);
  pod._speakTimeout = setTimeout(() => {
    pod.classList.remove('speaking');
  }, 3500);
}

function initNeumorphicAuth() {
  const overlay = $('neuLoginOverlay');
  const form = $('neuLoginForm');
  const usernameInput = $('neuUsername');
  const passwordInput = $('neuPassword');
  const togglePwdBtn = $('togglePasswordBtn');
  const togglePwdIcon = $('togglePasswordIcon');
  const alertBox = $('loginAlertBox');
  const alertText = $('loginAlertText');
  const lockoutBar = $('loginLockoutBar');
  const lockoutTimer = $('lockoutTimer');
  const topbarPill = $('authUserPill');
  const topbarUsername = $('topbarUsername');
  const topbarUserRole = $('topbarUserRole');
  const topbarLogoutBtn = $('topbarLogoutBtn');
  const settingsLogoutBtn = $('settingsLogoutBtn');
  const changePasswordForm = $('changePasswordForm');

  // Interactive Character Reactions on Input Focus & Typing
  if (usernameInput) {
    usernameInput.addEventListener('focus', () => {
      setCharacterMood('Bit', 'focus', 'Analyzing telemetry credentials... 👓');
    });
    usernameInput.addEventListener('input', () => {
      const val = usernameInput.value.trim().toLowerCase();
      if (val === 'admin') {
        setCharacterMood('Bit', 'alert', 'Administrator access profile detected! ⚡');
      } else if (val === 'analyst') {
        setCharacterMood('Bit', 'info', 'SOC Analyst operator profile ready.');
      } else if (val === 'viewer') {
        setCharacterMood('Bit', 'info', 'Read-Only Audit viewer profile.');
      }
    });
  }

  if (passwordInput) {
    passwordInput.addEventListener('focus', () => {
      setCharacterMood('Glitch', 'peek', 'Secret keyphrase! I will look away 🙈');
      const avatar = document.querySelector('#charPodGlitch .neu-char-avatar');
      if (avatar) avatar.style.transform = 'scale(0.92) rotate(-8deg)';
    });
    passwordInput.addEventListener('blur', () => {
      const avatar = document.querySelector('#charPodGlitch .neu-char-avatar');
      if (avatar) avatar.style.transform = '';
    });
    passwordInput.addEventListener('input', () => {
      if (passwordInput.value.length > 8) {
        setCharacterMood('Glitch', 'happy', 'High entropy keyphrase! Looking solid 🛡️');
      }
    });
  }

  // Password visibility toggle
  if (togglePwdBtn && passwordInput) {
    togglePwdBtn.addEventListener('click', () => {
      const isPwd = passwordInput.getAttribute('type') === 'password';
      passwordInput.setAttribute('type', isPwd ? 'text' : 'password');
      if (togglePwdIcon) {
        togglePwdIcon.setAttribute('data-lucide', isPwd ? 'eye-off' : 'eye');
        lucide.createIcons();
      }
    });
  }

  // Pre-configured credential chip click
  document.querySelectorAll('.neu-cred-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      if (usernameInput) usernameInput.value = chip.dataset.user;
      if (passwordInput) passwordInput.value = chip.dataset.pass;
      setCharacterMood('Scout', 'ready', `Autofilled ${chip.dataset.user} profile. Click Authenticate!`);
      if (alertBox) alertBox.style.display = 'none';
    });
  });

  // Login Form Submission
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = usernameInput ? usernameInput.value.trim() : '';
      const password = passwordInput ? passwordInput.value : '';

      if (!username || !password) {
        showLoginError('Please enter both username and password.');
        return;
      }

      if (alertBox) alertBox.style.display = 'none';
      setCharacterMood('Glitch', 'working', 'Verifying credentials...');
      const submitBtn = $('neuLoginSubmitBtn');
      setBtnLoading(submitBtn, true, 'Signing in…');

      try {
        const { status, data } = await api.login(username, password);

        if (status === 200 && data.ok && data.data?.mfa_required) {
          if (data.data.csrf_token) window.setCsrfToken(data.data.csrf_token);
          setBtnLoading(submitBtn, false);
          openLoginMfaModal(data.data.methods || { totp: true, email: false });
          return;
        }
        if (status === 200 && data.ok) {
          if (data.data.csrf_token) window.setCsrfToken(data.data.csrf_token);
          setBtnLoading(submitBtn, false);
          currentUser = data.data.user;
          updateAuthUI(currentUser);
          reloadAuthenticatedWorkspace();
          setCharacterMood('Scout', 'success', 'Identity confirmed!');
          toast('success', 'Signed In', `Welcome back, ${currentUser.username}.`);

          setTimeout(() => {
            animateLoginToDashboardTransition();
          }, 300);
        } else if (status === 429) {
          setBtnLoading(submitBtn, false);
          const retryIn = data.error?.retry_after || 60;
          startLockoutCountdown(retryIn);
          setCharacterMood('Scout', 'lockout', 'Too many attempts. Locked temporarily.');
        } else {
          setBtnLoading(submitBtn, false);
          showLoginError(data.error?.message || 'Invalid username or password.');
          setCharacterMood('Glitch', 'error', 'Access denied.');
          if (passwordInput) {
            passwordInput.value = '';
            passwordInput.focus();
          }
        }
      } catch (err) {
        setBtnLoading(submitBtn, false);
        showLoginError('Connection failed. Server may be unreachable.');
      }
    });
  }

  function showLoginError(msg) {
    if (alertBox && alertText) {
      alertText.textContent = msg;
      alertBox.style.display = 'flex';
      lucide.createIcons();
    }
  }

  function startLockoutCountdown(seconds) {
    if (lockoutInterval) clearInterval(lockoutInterval);
    let rem = seconds;
    if (lockoutBar && lockoutTimer) {
      lockoutTimer.textContent = rem;
      lockoutBar.style.display = 'flex';
    }
    const btn = $('neuLoginSubmitBtn');
    if (btn) btn.disabled = true;

    lockoutInterval = setInterval(() => {
      rem--;
      if (lockoutTimer) lockoutTimer.textContent = rem;
      if (rem <= 0) {
        clearInterval(lockoutInterval);
        if (lockoutBar) lockoutBar.style.display = 'none';
        if (btn) btn.disabled = false;
        if (alertBox) alertBox.style.display = 'none';
      }
    }, 1000);
  }

  // Logout Handlers
  async function performLogout() {
    if (window.stCache) window.stCache.invalidate('');
    try {
      await api.logout();
    } catch (_) {}
    currentUser = null;
    toast('info', 'Logged Out', 'Session ended safely.');

    const stage = $('bugTeleportStage');
    const flyerBit = $('bugFlyerBit');
    const flyerGlitch = $('bugFlyerGlitch');
    const flyerScout = $('bugFlyerScout');
    const appShell = document.querySelector('.app-shell');

    triggerScreenFlash();
    if (appShell) appShell.classList.remove('dashboard-unlocked');

    if (overlay) {
      overlay.classList.remove('hidden', 'login-unlocking');
    }

    if (stage && flyerBit && flyerGlitch && flyerScout) {
      const w = window.innerWidth;
      const h = window.innerHeight;
      stage.classList.add('active');
      flyerBit.style.transform = `translate(${-80}px, ${h * 0.2}px) scale(0.7)`;
      flyerGlitch.style.transform = `translate(${w * 0.5 - 36}px, ${-80}px) scale(0.7)`;
      flyerScout.style.transform = `translate(${w + 80}px, ${h * 0.2}px) scale(0.7)`;
      flyerBit.style.opacity = '1';
      flyerGlitch.style.opacity = '1';
      flyerScout.style.opacity = '1';

      requestAnimationFrame(() => {
        setTimeout(() => {
          flyerBit.style.transform = `translate(${w * 0.38 - 36}px, ${h * 0.28}px) scale(1.05) rotate(-6deg)`;
          flyerGlitch.style.transform = `translate(${w * 0.5 - 36}px, ${h * 0.25}px) scale(1.15) rotate(0deg)`;
          flyerScout.style.transform = `translate(${w * 0.62 - 36}px, ${h * 0.28}px) scale(1.05) rotate(6deg)`;
        }, 30);
        setTimeout(() => {
          flyerBit.style.opacity = '0';
          flyerGlitch.style.opacity = '0';
          flyerScout.style.opacity = '0';
          stage.classList.remove('active');
        }, 650);
      });
    }

    if (usernameInput) usernameInput.value = '';
    if (passwordInput) passwordInput.value = '';
    updateAuthUI(null);
  }

  if (topbarLogoutBtn) topbarLogoutBtn.addEventListener('click', performLogout);
  if (settingsLogoutBtn) settingsLogoutBtn.addEventListener('click', performLogout);

  // Reusable Password Policy Evaluator & Eye Visibility Helper
  const PASSWORD_POLICY_MSG = 'Password must be at least 8 characters and include an uppercase letter, a lowercase letter, and a special character.';

  function evaluatePasswordPolicy(pwd) {
    const val = String(pwd || '');
    const length = val.length >= 8;
    const upper = /[A-Z]/.test(val);
    const lower = /[a-z]/.test(val);
    const special = /[^A-Za-z0-9]/.test(val);
    return { length, upper, lower, special, valid: length && upper && lower && special };
  }

  function bindPasswordEyeToggles(root = document) {
    root.querySelectorAll('.pwd-eye-btn[data-toggle-pwd]').forEach((btn) => {
      if (btn.dataset.eyeBound === '1') return;
      btn.dataset.eyeBound = '1';
      btn.addEventListener('click', () => {
        const targetId = btn.dataset.togglePwd;
        const input = root.querySelector(`#${targetId}`) || document.getElementById(targetId);
        if (!input) return;
        const show = input.getAttribute('type') === 'password';
        input.setAttribute('type', show ? 'text' : 'password');
        btn.innerHTML = `<i data-lucide="${show ? 'eye-off' : 'eye'}"></i>`;
        if (window.lucide && lucide.createIcons) lucide.createIcons();
      });
    });
  }

  function bindPasswordPolicyTracker({ inputEl, confirmEl, rulesEl, submitBtn }) {
    if (!inputEl || !rulesEl) return () => {};
    const update = () => {
      const val = inputEl.value || '';
      const res = evaluatePasswordPolicy(val);
      const hasTyped = val.length > 0;
      ['length', 'upper', 'lower', 'special'].forEach((key) => {
        const item = rulesEl.querySelector(`.pwd-rule-item[data-rule="${key}"]`);
        if (!item) return;
        item.classList.toggle('met', res[key]);
        item.classList.toggle('unmet', hasTyped && !res[key]);
      });
      if (submitBtn) {
        const confirmOk = !confirmEl || (confirmEl.value.length > 0 && confirmEl.value === val);
        submitBtn.disabled = !(res.valid && confirmOk);
      }
    };
    inputEl.addEventListener('input', update);
    if (confirmEl) confirmEl.addEventListener('input', update);
    update();
    return update;
  }

  window.evaluatePasswordPolicy = evaluatePasswordPolicy;
  window.bindPasswordEyeToggles = bindPasswordEyeToggles;
  window.bindPasswordPolicyTracker = bindPasswordPolicyTracker;
  bindPasswordEyeToggles(document);

  // Change Password Handler (Settings View)
  const updateChangePwdRules = bindPasswordPolicyTracker({
    inputEl: $('newPasswordInput'),
    confirmEl: $('confirmPasswordInput'),
    rulesEl: $('changePwdRules'),
    submitBtn: $('changePasswordBtn')
  });

  if (changePasswordForm) {
    changePasswordForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const curr = $('currentPasswordInput') ? $('currentPasswordInput').value : '';
      const newP = $('newPasswordInput') ? $('newPasswordInput').value : '';
      const confP = $('confirmPasswordInput') ? $('confirmPasswordInput').value : '';

      if (!evaluatePasswordPolicy(newP).valid) {
        toast('error', 'Weak Password', PASSWORD_POLICY_MSG);
        return;
      }
      if (newP !== confP) {
        toast('error', 'Validation Error', 'New passwords do not match.');
        return;
      }

      const pwdBtn = $('changePasswordBtn');
      setBtnLoading(pwdBtn, true, 'Updating…');
      try {
        const { status, data } = await api.changePassword(curr, newP);
        if (status === 200 && data.ok && data.data?.mfa_required) {
          openLoginMfaModal(data.data.methods || { totp: true, email: false });
          return;
        }
        if (status === 200 && data.ok) {
          toast('success', 'Password Updated', 'Please sign in with your new password.');
          changePasswordForm.reset();
          updateChangePwdRules();
          setTimeout(() => {
            performLogout();
          }, 1200);
        } else {
          toast('error', 'Update Failed', data.error?.message || 'Failed to change password.');
        }
      } catch (err) {
        toast('error', 'Error', 'Failed to communicate with authentication server.');
      } finally {
        setBtnLoading(pwdBtn, false);
        updateChangePwdRules();
      }
    });
  }

  // Check initial session
  checkSession();
}

async function checkSession() {
  const overlay = $('neuLoginOverlay');
  // Enforce fresh authentication on every page load/refresh for SOC security
  try { await api.logout(); } catch (_) {}
  currentUser = null;
  if (overlay) overlay.classList.remove('hidden');
  updateAuthUI(null);
}

function reloadAuthenticatedWorkspace() {
  if (window.stCache) window.stCache.invalidate('');
  loadStats(true);
  loadLogs(true);
  loadUploadHistory(true);
  loadThreats(true);
  loadInvestigations(true);
  if (typeof window.populateReportRuns === 'function') window.populateReportRuns(true);
}

function updateAuthUI(user) {
  const topbarUser = $('topbarUsername');
  const topbarRole = $('topbarUserRole');
  const settingsUser = $('settingsUsername');
  const settingsRole = $('settingsUserRoleBadge');
  const landingActiveRow = $('landingActiveUserRow');
  const landingActiveUser = $('landingActiveUsername');
  const toggleMfaBtn = $('toggleMfaBtn');
  const toggleMfaLabel = $('toggleMfaLabel');

  if (user) {
    if (topbarUser) topbarUser.textContent = user.username;
    if (topbarRole) topbarRole.textContent = user.role;
    if (settingsUser) settingsUser.textContent = user.username;
    if (settingsRole) settingsRole.textContent = user.role;
    if (landingActiveRow) landingActiveRow.style.display = 'block';
    if (landingActiveUser) landingActiveUser.textContent = `${user.username} (${user.role})`;
    if (toggleMfaBtn) {
      const enabled = !!user.mfa_enabled;
      toggleMfaBtn.dataset.mfaEnabled = enabled ? '1' : '0';
      toggleMfaBtn.classList.toggle('primary', enabled);
      if (toggleMfaLabel) toggleMfaLabel.textContent = enabled ? 'Disable MFA' : 'Enable MFA';
    }
    const mfaEmailInput = $('mfaEmailInput');
    const mfaEmailBadge = $('mfaEmailStatusBadge');
    if (mfaEmailInput) mfaEmailInput.value = user.email || '';
    if (mfaEmailBadge) {
      if (user.email) {
        mfaEmailBadge.textContent = 'Configured';
        mfaEmailBadge.style.color = '#22d3ee';
      } else {
        mfaEmailBadge.textContent = 'Not set';
        mfaEmailBadge.style.color = 'var(--txt-2)';
      }
    }
  } else {
    if (topbarUser) topbarUser.textContent = 'Guest';
    if (topbarRole) topbarRole.textContent = 'Unauthenticated';
    if (settingsUser) settingsUser.textContent = 'Not Logged In';
    if (settingsRole) settingsRole.textContent = 'None';
    if (landingActiveRow) landingActiveRow.style.display = 'none';
  }
  applyRbacUi(user);
}

let currentActiveUser = null;

function applyRbacUi(user) {
  currentActiveUser = user || null;
  const role = user ? user.role : 'Viewer';
  const isAdmin = role === 'Admin' || role === 'Administrator';
  const adminControls = $('rbacAdminControls');
  const adminNotice = $('rbacAdminLockedNotice');

  if (isAdmin) {
    if (adminControls) adminControls.style.display = 'block';
    if (adminNotice) adminNotice.style.display = 'none';
    loadRbacUsers();
  } else {
    if (adminControls) adminControls.style.display = 'none';
    if (adminNotice) adminNotice.style.display = 'block';
  }

  // Enforce Viewer read-only restrictions on mutating controls
  const isViewer = role === 'Viewer';
  const mutatingIds = ['uploadCsvTriggerBtn', 'loadSampleBtn', 'newInvBtn', 'createInvBtn'];
  mutatingIds.forEach((id) => {
    const el = $(id);
    if (el) {
      el.disabled = isViewer;
      el.style.opacity = isViewer ? '0.45' : '';
      el.style.pointerEvents = isViewer ? 'none' : '';
      if (isViewer) el.title = 'Viewer role is read-only';
    }
  });
}

async function loadRbacUsers(force = false) {
  const tbody = $('rbacUsersBody');
  if (!tbody) return;
  const cacheKey = 'rbac:users';
  if (!window.stCache.get(cacheKey)) {
    tbody.innerHTML = window.stSkeletonRows(4, 4);
  }

  const renderUsers = (json) => {
    if (!json || !json.ok) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="4">Unable to load users (Admin access required).</td></tr>';
      return;
    }
    const users = json.data || [];
    if (!users.length) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="4">No users found.</td></tr>';
      return;
    }
    const usersById = new Map(users.map((u) => [u.id, u]));
    tbody.innerHTML = users.map((u) => {
      const isSelf = currentActiveUser && currentActiveUser.id === u.id;
      const safeId = parseInt(u.id, 10) || 0;
      return `
        <tr data-user-row="${safeId}">
          <td class="mono">#${safeId}</td>
          <td style="font-weight:600;color:var(--txt-0);">
            ${escapeHtml(u.username)} ${isSelf ? '<span style="font-size:10px;color:var(--cyan);margin-left:4px;">(You)</span>' : ''}
            ${u.email ? `<div style="font-size:11px;color:var(--txt-2);font-weight:400;">${escapeHtml(u.email)}</div>` : '<div style="font-size:11px;color:var(--txt-3);font-weight:400;">No email</div>'}
          </td>
          <td>
            <select class="select rbac-role-select" data-user-id="${safeId}" style="padding:4px 8px;font-size:12px;" ${isSelf ? 'disabled title="Cannot change your own active role"' : ''}>
              <option value="Admin" ${u.role === 'Admin' || u.role === 'Administrator' ? 'selected' : ''}>Admin</option>
              <option value="Analyst" ${u.role === 'Analyst' ? 'selected' : ''}>Analyst</option>
              <option value="Viewer" ${u.role === 'Viewer' ? 'selected' : ''}>Viewer</option>
            </select>
          </td>
          <td style="text-align:right;white-space:nowrap;">
            <button type="button" class="btn ghost rbac-edit-btn" data-user-id="${safeId}" style="padding:4px 10px;font-size:11.5px;color:var(--cyan);border-color:rgba(34,211,238,0.3);margin-right:6px;">
              <i data-lucide="pencil" style="width:13px;height:13px;"></i> Edit
            </button>
            <button type="button" class="btn ghost rbac-delete-btn" data-user-id="${safeId}" style="padding:4px 10px;font-size:11.5px;color:#fb7185;border-color:rgba(244,63,94,0.3);" ${isSelf ? 'disabled title="Cannot delete your own account"' : ''}>
              <i data-lucide="trash-2" style="width:13px;height:13px;"></i> Delete
            </button>
          </td>
        </tr>`;
    }).join('');
    tbody.querySelectorAll('.rbac-role-select').forEach((sel) => {
      sel.addEventListener('change', () => updateSocUserRole(parseInt(sel.dataset.userId, 10), sel.value));
    });
    tbody.querySelectorAll('.rbac-edit-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const u = usersById.get(parseInt(btn.dataset.userId, 10));
        if (!u) return;
        const isSelf = !!(currentActiveUser && currentActiveUser.id === u.id);
        openEditSocUserModal(u.id, u.username, u.email || '', u.role, isSelf);
      });
    });
    tbody.querySelectorAll('.rbac-delete-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const u = usersById.get(parseInt(btn.dataset.userId, 10));
        if (u) deleteSocUser(u.id, u.username);
      });
    });
    if (window.lucide) lucide.createIcons();
  };

  try {
    await window.stCache.swr(cacheKey, async () => {
      const res = await fetch('/api/users');
      if (!res.ok) return { ok: false, data: [] };
      return res.json();
    }, { ttlMs: 180000, force, memoryOnly: true, onData: renderUsers });
  } catch (e) {
    console.error('Failed to load RBAC users:', e);
  }
}

function openEditSocUserModal(userId, username, email, role, isSelf) {
  const existing = document.getElementById('editSocUserOverlay');
  if (existing) existing.remove();
  const normalizedRole = role === 'Administrator' ? 'Admin' : role;
  const overlay = document.createElement('div');
  overlay.id = 'editSocUserOverlay';
  overlay.style.cssText = 'position:fixed;inset:0;z-index:999999;background:rgba(4,7,15,0.82);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;';
  overlay.innerHTML = `
    <div style="width:100%;max-width:420px;background:linear-gradient(160deg,rgba(18,24,42,0.98),rgba(9,13,24,0.98));border:1px solid rgba(34,211,238,0.4);border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,0.8);">
      <h3 style="margin:0 0 14px;color:#fff;font-size:17px;">Edit SOC User #${userId}</h3>
      <div style="margin-bottom:12px;">
        <label class="modal-label">Username</label>
        <input type="text" id="editSocUsername" value="${escapeHtml(username)}" minlength="3" style="width:100%;background:rgba(15,23,42,0.8);border:1px solid var(--border);border-radius:8px;padding:8px 12px;color:#fff;" />
      </div>
      <div style="margin-bottom:12px;">
        <label class="modal-label">Email (for OTP)</label>
        <input type="email" id="editSocEmail" value="${escapeHtml(email)}" placeholder="user@org.com" style="width:100%;background:rgba(15,23,42,0.8);border:1px solid var(--border);border-radius:8px;padding:8px 12px;color:#fff;" />
      </div>
      <div style="margin-bottom:18px;">
        <label class="modal-label">Role</label>
        <select id="editSocRole" class="select" style="width:100%;" ${isSelf ? 'disabled title="Cannot change your own active role"' : ''}>
          <option value="Admin" ${normalizedRole === 'Admin' ? 'selected' : ''}>Admin</option>
          <option value="Analyst" ${normalizedRole === 'Analyst' ? 'selected' : ''}>Analyst</option>
          <option value="Viewer" ${normalizedRole === 'Viewer' ? 'selected' : ''}>Viewer</option>
        </select>
      </div>
      <div style="display:flex;gap:10px;justify-content:flex-end;">
        <button type="button" class="btn ghost" id="editSocCancelBtn">Cancel</button>
        <button type="button" class="btn primary" id="editSocSaveBtn">Save Changes</button>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);

  overlay.querySelector('#editSocCancelBtn').addEventListener('click', () => overlay.remove());
  overlay.querySelector('#editSocSaveBtn').addEventListener('click', async () => {
    const saveBtn = overlay.querySelector('#editSocSaveBtn');
    const newUsername = overlay.querySelector('#editSocUsername').value.trim();
    const newEmail = overlay.querySelector('#editSocEmail').value.trim();
    const newRole = overlay.querySelector('#editSocRole').value;
    setBtnLoading(saveBtn, true, 'Saving…');
    try {
      const res = await fetch(`/api/users/${userId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: newUsername, email: newEmail, role: newRole })
      });
      const json = await res.json();
      if (res.ok && json.ok) {
        toast('success', 'User Updated', `Saved changes for ${json.data.username}.`);
        if (isSelf && currentUser) {
          currentUser.username = json.data.username;
          currentUser.email = json.data.email || '';
          updateAuthUI(currentUser);
        }
        overlay.remove();
        window.stCache.invalidate('rbac:');
        loadRbacUsers(true);
      } else {
        setBtnLoading(saveBtn, false);
        toast('error', 'Update Failed', json.error?.message || 'Could not update user.');
      }
    } catch (e) {
      setBtnLoading(saveBtn, false);
      toast('error', 'Error', 'Failed to communicate with server.');
    }
  });
}

async function updateSocUserRole(userId, newRole) {
  // Optimistic UI: confirm immediately, rollback on failure
  toast('info', 'Role Updated', `Updating role to ${newRole}…`);
  try {
    const res = await fetch(`/api/users/${userId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: newRole })
    });
    const json = await res.json();
    if (res.ok && json.ok) {
      window.stCache.invalidate('rbac:');
      toast('success', 'Role Saved', `${json.data.username} is now ${newRole}.`);
      loadRbacUsers(true);
    } else {
      toast('error', 'Update Failed', json.error?.message || 'Could not update role.');
      loadRbacUsers(true);
    }
  } catch (e) {
    toast('error', 'Error', 'Failed to communicate with server.');
    loadRbacUsers(true);
  }
}

function showCyberConfirm(title, message, confirmLabel = 'Confirm', onConfirm) {
  const existing = document.getElementById('cyberConfirmOverlay');
  if (existing) existing.remove();

  const overlay = document.createElement('div');
  overlay.id = 'cyberConfirmOverlay';
  overlay.style.cssText = 'position:fixed;inset:0;z-index:99999;background:rgba(4,7,15,0.78);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;animation:fadeIn 0.2s ease;';
  overlay.innerHTML = `
    <div style="width:100%;max-width:420px;background:linear-gradient(160deg,rgba(18,24,42,0.98),rgba(9,13,24,0.98));border:1px solid rgba(244,63,94,0.45);border-radius:16px;padding:22px 24px;box-shadow:0 20px 50px rgba(0,0,0,0.75),0 0 28px rgba(244,63,94,0.2);">
      <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px;">
        <div style="width:38px;height:38px;border-radius:10px;background:rgba(244,63,94,0.14);border:1px solid rgba(244,63,94,0.4);display:grid;place-items:center;color:#fb7185;">
          <i data-lucide="alert-triangle" style="width:18px;height:18px;"></i>
        </div>
        <h3 style="margin:0;font-size:16px;font-weight:700;color:#fff;">${escapeHtml(title)}</h3>
      </div>
      <p style="margin:0 0 20px;font-size:13.5px;line-height:1.5;color:var(--txt-1);">${message}</p>
      <div style="display:flex;gap:10px;justify-content:flex-end;">
        <button type="button" class="btn ghost" id="cyberConfirmCancel">Cancel</button>
        <button type="button" class="btn primary" id="cyberConfirmOk" style="background:linear-gradient(135deg,#f43f5e,#e11d48);color:#fff;box-shadow:0 6px 20px rgba(244,63,94,0.4);">${escapeHtml(confirmLabel)}</button>
      </div>
    </div>
  `;
  document.body.appendChild(overlay);
  if (window.lucide) lucide.createIcons();

  const close = () => overlay.remove();
  overlay.querySelector('#cyberConfirmCancel').addEventListener('click', close);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
  overlay.querySelector('#cyberConfirmOk').addEventListener('click', () => {
    close();
    if (typeof onConfirm === 'function') onConfirm();
  });
}

async function deleteSocUser(userId, username) {
  showCyberConfirm(
    'Revoke SOC Access',
    `Are you sure you want to revoke access and delete SOC user <strong style="color:#22d3ee;">${escapeHtml(username)}</strong>? This action cannot be undone.`,
    'Revoke & Delete',
    async () => {
      // Optimistic UI: immediately fade/remove row before server responds
      const row = document.querySelector(`tr[data-user-row="${userId}"]`);
      if (row) row.classList.add('st-optimistic-removing');
      try {
        const res = await fetch(`/api/users/${userId}`, { method: 'DELETE' });
        const json = await res.json();
        if (res.ok && json.ok) {
          if (row) row.remove();
          window.stCache.invalidate('rbac:');
          toast('success', 'User Deleted', `Removed user ${username}.`);
          loadRbacUsers(true);
        } else {
          if (row) row.classList.remove('st-optimistic-removing');
          toast('error', 'Delete Failed', json.error?.message || 'Could not delete user.');
        }
      } catch (e) {
        if (row) row.classList.remove('st-optimistic-removing');
        toast('error', 'Error', 'Failed to communicate with server.');
      }
    }
  );
}

/* ===================== INIT ===================== */
document.addEventListener('DOMContentLoaded', () => {
  lucide.createIcons();
  initLandingIntro();
  initCyberCanvas();
  initCyberCursor();
  initNeumorphicAuth();
  checkSession();

  // Settings sub-tabs switching
  document.querySelectorAll('.settings-tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.settingsTab;
      document.querySelectorAll('.settings-tab-btn').forEach((b) => {
        b.classList.remove('active', 'primary');
        b.classList.add('ghost');
      });
      btn.classList.add('active', 'primary');
      btn.classList.remove('ghost');

      document.querySelectorAll('.settings-tab-panel').forEach((panel) => {
        panel.style.display = panel.id === `settings-tab-${target}` ? 'block' : 'none';
      });
    });
  });

  const changeUsernameForm = $('changeUsernameForm');
  if (changeUsernameForm) {
    changeUsernameForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const newUsername = $('newUsernameInput').value.trim();
      if (newUsername.length < 3) {
        toast('error', 'Validation Error', 'Username must be at least 3 characters.');
        return;
      }
      const btn = $('changeUsernameBtn');
      setBtnLoading(btn, true, 'Updating…');
      try {
        const res = await fetch('/api/auth/change-username', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: newUsername })
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          if (currentUser) currentUser.username = json.data.username;
          updateAuthUI(currentUser || { username: json.data.username, role: json.data.role });
          changeUsernameForm.reset();
          toast('success', 'Username Updated', `Active username changed to ${json.data.username}.`);
        } else {
          toast('error', 'Update Failed', json.error?.message || 'Could not update username.');
        }
      } catch (err) {
        toast('error', 'Error', 'Failed to communicate with server.');
      } finally {
        setBtnLoading(btn, false);
      }
    });
  }

  const createUserForm = $('createUserForm');
  const updateCreateUserPwdRules = window.bindPasswordPolicyTracker
    ? window.bindPasswordPolicyTracker({
        inputEl: $('newSocPassword'),
        rulesEl: $('newSocPwdRules'),
        submitBtn: $('createSocUserBtn')
      })
    : () => {};

  if (createUserForm) {
    createUserForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = $('newSocUsername').value.trim();
      const email = $('newSocEmail') ? $('newSocEmail').value.trim() : '';
      const password = $('newSocPassword').value;
      const role = $('newSocRole').value;
      if (window.evaluatePasswordPolicy && !window.evaluatePasswordPolicy(password).valid) {
        toast('error', 'Weak Password', 'Password must be at least 8 characters and include an uppercase letter, a lowercase letter, and a special character.');
        return;
      }

      // Optimistic UI: append new user row immediately before server responds
      const tbody = $('rbacUsersBody');
      const prevHtml = tbody ? tbody.innerHTML : '';
      if (tbody) {
        if (tbody.querySelector('.empty-row')) tbody.innerHTML = '';
        const optRow = document.createElement('tr');
        optRow.className = 'st-optimistic-row';
        optRow.innerHTML = `
          <td class="mono">#…</td>
          <td style="font-weight:600;color:var(--txt-0);">${escapeHtml(username)}<div style="font-size:11px;color:var(--txt-2);font-weight:400;">${escapeHtml(email || 'No email')}</div></td>
          <td><span class="status-pill status-open" style="font-size:11px;">${escapeHtml(role)}</span></td>
          <td style="text-align:right;font-size:11.5px;color:var(--txt-2);">Saving…</td>
        `;
        tbody.appendChild(optRow);
      }

      const btn = $('createSocUserBtn');
      setBtnLoading(btn, true, 'Adding…');
      try {
        const res = await fetch('/api/users', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, email, password, role })
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          window.stCache.invalidate('rbac:');
          toast('success', 'User Created', `Created ${username} (${role}).`);
          createUserForm.reset();
          updateCreateUserPwdRules();
          loadRbacUsers(true);
        } else {
          if (tbody) tbody.innerHTML = prevHtml;
          toast('error', 'Creation Failed', json.error?.message || 'Could not create user.');
        }
      } catch (err) {
        if (tbody) tbody.innerHTML = prevHtml;
        toast('error', 'Error', 'Failed to communicate with server.');
      } finally {
        setBtnLoading(btn, false);
        updateCreateUserPwdRules();
      }
    });
  }
  bindAnalyzerFilters();
  bindThreatFilters();
  bindUploader();
  bindQuickActions();
  bindTilt();
  bindInvestigations();

  // Password re-authentication prompt for sensitive MFA actions (ST-BB-008)
  function promptPasswordReauth(title, subtitle) {
    return new Promise((resolve) => {
      const existing = document.getElementById('reauthPwdOverlay');
      if (existing) existing.remove();
      const ov = document.createElement('div');
      ov.id = 'reauthPwdOverlay';
      ov.className = 'st-overlay-anim';
      ov.style.cssText = 'position:fixed;inset:0;z-index:999999;background:rgba(4,7,15,0.84);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;';
      ov.innerHTML = `
        <div class="st-modal-card" style="width:100%;max-width:380px;background:linear-gradient(160deg,rgba(18,24,42,0.98),rgba(9,13,24,0.98));border:1px solid rgba(34,211,238,0.35);border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,0.8);">
          <h3 style="margin:0 0 6px;color:#fff;font-size:16px;font-weight:700;">${escapeHtml(title)}</h3>
          <p style="margin:0 0 14px;font-size:12.5px;color:var(--txt-2);">${escapeHtml(subtitle)}</p>
          <input type="password" id="reauthPwdInput" class="st-clean-input" placeholder="Enter current password" style="margin-bottom:16px;" />
          <div style="display:flex;gap:10px;justify-content:flex-end;">
            <button type="button" class="btn ghost" id="reauthCancelBtn">Cancel</button>
            <button type="button" class="btn primary" id="reauthConfirmBtn">Confirm</button>
          </div>
        </div>`;
      document.body.appendChild(ov);
      const inp = ov.querySelector('#reauthPwdInput');
      inp.focus();
      const finish = (val) => { ov.remove(); resolve(val); };
      ov.querySelector('#reauthCancelBtn').addEventListener('click', () => finish(null));
      ov.querySelector('#reauthConfirmBtn').addEventListener('click', () => finish(inp.value));
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); finish(inp.value); } });
    });
  }

  // Toggle MFA (Enable / Disable with password re-authentication on disable)
  const toggleMfaBtn = $('toggleMfaBtn');
  if (toggleMfaBtn) {
    toggleMfaBtn.addEventListener('click', async () => {
      const currentlyEnabled = toggleMfaBtn.dataset.mfaEnabled === '1';
      const targetEnabled = !currentlyEnabled;
      let currentPassword = '';
      if (!targetEnabled) {
        const entered = await promptPasswordReauth('Confirm Password', 'Enter your password to disable Two-Factor Authentication.');
        if (!entered) return;
        currentPassword = entered;
      }
      setBtnLoading(toggleMfaBtn, true, 'Updating…');
      try {
        const res = await fetch('/api/auth/mfa/toggle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: targetEnabled, current_password: currentPassword })
        });
        const json = await res.json();
        setBtnLoading(toggleMfaBtn, false);
        if (res.ok && json.ok) {
          const isNowOn = !!json.data.mfa_enabled;
          toggleMfaBtn.dataset.mfaEnabled = isNowOn ? '1' : '0';
          if (currentUser) currentUser.mfa_enabled = isNowOn;
          const lbl = $('toggleMfaLabel');
          if (lbl) lbl.textContent = isNowOn ? 'Disable MFA' : 'Enable MFA';
          toggleMfaBtn.classList.toggle('primary', isNowOn);
          toast('success', 'MFA Updated', isNowOn ? 'MFA enabled.' : 'MFA disabled.');
        } else {
          toast('error', 'MFA Error', json.error?.message || 'Could not toggle MFA.');
        }
      } catch (e) {
        setBtnLoading(toggleMfaBtn, false);
        toast('error', 'Error', 'Failed to communicate with server.');
      }
    });
  }

  // Login MFA Verification Modal (supports Google Auth & Email OTP)
  window.openLoginMfaModal = function(methods) {
    const existing = document.getElementById('loginMfaOverlay');
    if (existing) existing.remove();
    const hasTotp = !!methods.totp;
    const hasEmail = !!methods.email;
    const maskedEmail = methods.masked_email || '';
    let selectedMethod = hasTotp ? 'totp' : 'email';

    const mfaOverlay = document.createElement('div');
    mfaOverlay.id = 'loginMfaOverlay';
    mfaOverlay.className = 'st-overlay-anim';
    mfaOverlay.style.cssText = 'position:fixed;inset:0;z-index:999999;background:rgba(4,7,15,0.84);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;';
    mfaOverlay.innerHTML = `
      <div class="st-modal-card" style="width:100%;max-width:400px;background:linear-gradient(160deg,rgba(18,24,42,0.98),rgba(9,13,24,0.98));border:1px solid rgba(34,211,238,0.35);border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,0.8);">
        <h3 style="margin:0 0 14px;color:#fff;font-size:17px;font-weight:700;">Two-Factor Verification</h3>
        ${(hasTotp && hasEmail) ? `
          <div style="display:flex;gap:8px;margin-bottom:14px;">
            <button type="button" class="btn st-method-btn selected mfa-method-btn" data-method="totp">Google Auth</button>
            <button type="button" class="btn st-method-btn mfa-method-btn" data-method="email">Email OTP</button>
          </div>
        ` : ''}
        <div id="mfaEmailSendRow" style="display:${selectedMethod === 'email' ? 'block' : 'none'};margin-bottom:12px;">
          <button type="button" class="btn secondary" id="mfaSendEmailBtn" style="width:100%;justify-content:center;font-size:12.5px;">Send OTP${maskedEmail ? ` (${escapeHtml(maskedEmail)})` : ''}</button>
        </div>
        <div id="loginMfaStatus" class="st-status-pill"></div>
        <input type="text" id="loginMfaCodeInput" autocomplete="off" class="st-clean-input" placeholder="6-digit code" maxlength="6" style="margin-bottom:16px;letter-spacing:2px;" />
        <div style="display:flex;gap:10px;justify-content:flex-end;">
          <button type="button" class="btn ghost" id="loginMfaCancelBtn">Cancel</button>
          <button type="button" class="btn primary" id="loginMfaVerifyBtn">Verify</button>
        </div>
      </div>
    `;
    document.body.appendChild(mfaOverlay);

    const statusEl = mfaOverlay.querySelector('#loginMfaStatus');
    const codeInput = mfaOverlay.querySelector('#loginMfaCodeInput');
    const setMfaStatus = (msg, ok) => {
      statusEl.className = `st-status-pill ${ok ? 'ok' : 'err'}`;
      statusEl.textContent = msg;
    };

    mfaOverlay.querySelectorAll('.mfa-method-btn').forEach((b) => {
      b.addEventListener('click', () => {
        selectedMethod = b.dataset.method;
        mfaOverlay.querySelectorAll('.mfa-method-btn').forEach((x) => x.classList.remove('selected'));
        b.classList.add('selected');
        mfaOverlay.querySelector('#mfaEmailSendRow').style.display = selectedMethod === 'email' ? 'block' : 'none';
        statusEl.className = 'st-status-pill';
        codeInput.value = '';
        codeInput.focus();
      });
    });

    const sendBtn = mfaOverlay.querySelector('#mfaSendEmailBtn');
    if (sendBtn) {
      sendBtn.addEventListener('click', async () => {
        setBtnLoading(sendBtn, true, 'Sending OTP…');
        try {
          const res = await fetch('/api/auth/login/send-otp', { method: 'POST' });
          const json = await res.json();
          setBtnLoading(sendBtn, false);
          if (res.ok && json.ok) {
            sendBtn.textContent = 'Resend OTP';
            setMfaStatus(json.data.message || 'OTP sent — check inbox/spam.', true);
            codeInput.focus();
          } else {
            setMfaStatus(json.error?.message || 'Failed to send OTP.', false);
          }
        } catch (e) {
          setBtnLoading(sendBtn, false);
          setMfaStatus('Network error while sending OTP.', false);
        }
      });
    }

    mfaOverlay.querySelector('#loginMfaCancelBtn').addEventListener('click', () => mfaOverlay.remove());

    const verifyMfaLogin = async () => {
      const code = codeInput.value.trim();
      if (!code) {
        setMfaStatus('Enter the 6-digit verification code.', false);
        return;
      }
      const verifyBtn = mfaOverlay.querySelector('#loginMfaVerifyBtn');
      setBtnLoading(verifyBtn, true, 'Verifying…');
      try {
        const res = await fetch('/api/auth/login/mfa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code, method: selectedMethod })
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          if (json.data?.csrf_token) window.setCsrfToken(json.data.csrf_token);
          mfaOverlay.remove();
          currentUser = json.data.user;
          updateAuthUI(currentUser);
          reloadAuthenticatedWorkspace();
          toast('success', 'Signed In', `Welcome back, ${currentUser.username}.`);
          animateLoginToDashboardTransition(() => {
            const loginOv = $('neuLoginOverlay');
            if (loginOv) loginOv.classList.add('hidden');
          });
        } else {
          setBtnLoading(verifyBtn, false);
          setMfaStatus(json.error?.message || 'Invalid or expired code.', false);
        }
      } catch (e) {
        setBtnLoading(verifyBtn, false);
        setMfaStatus('Network error while verifying code.', false);
      }
    };

    mfaOverlay.querySelector('#loginMfaVerifyBtn').addEventListener('click', verifyMfaLogin);
    codeInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        verifyMfaLogin();
      }
    });
  };

  // Google Authenticator MFA Setup (supports password re-auth when rotating existing secret)
  const setupMfaBtn = $('setupMfaBtn');
  const verifyMfaBtn = $('verifyMfaBtn');
  if (setupMfaBtn) {
    setupMfaBtn.addEventListener('click', async () => {
      const requestSetup = async (currentPassword = '') => {
        setBtnLoading(setupMfaBtn, true, 'Generating…');
        try {
          const res = await fetch('/api/auth/mfa/setup', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ current_password: currentPassword })
          });
          const json = await res.json();
          setBtnLoading(setupMfaBtn, false);
          if (res.status === 403 && json.error?.code === 'REAUTH_REQUIRED' && !currentPassword) {
            const pwd = await promptPasswordReauth('Reconfigure Google Auth', 'Enter your current password to generate a new secret key.');
            if (pwd) return requestSetup(pwd);
            return;
          }
          if (res.ok && json.ok) {
            const qrImg = $('mfaQrImg');
            const qrWrap = $('mfaQrWrap');
            if (qrImg && json.data.qr_code) {
              qrImg.src = json.data.qr_code;
              if (qrWrap) qrWrap.style.display = 'flex';
            } else if (qrWrap) {
              qrWrap.style.display = 'none';
            }
            $('mfaSecretText').textContent = json.data.secret;
            const codeInput = $('mfaVerifyCodeInput');
            if (codeInput) codeInput.value = '';
            $('mfaSetupBox').style.display = 'block';
            toast('info', 'QR Code Ready', 'Scan the QR code or enter the key in Google Authenticator and verify.');
          } else {
            toast('error', 'MFA Error', json.error?.message || 'Could not start MFA setup.');
          }
        } catch (e) {
          setBtnLoading(setupMfaBtn, false);
          toast('error', 'Error', 'Failed to communicate with server.');
        }
      };
      requestSetup();
    });
  }
  if (verifyMfaBtn) {
    verifyMfaBtn.addEventListener('click', async () => {
      const code = $('mfaVerifyCodeInput').value.trim();
      setBtnLoading(verifyMfaBtn, true, 'Verifying…');
      try {
        const res = await fetch('/api/auth/mfa/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code })
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          $('mfaSetupBox').style.display = 'none';
          if (currentUser) currentUser.mfa_enabled = true;
          const tBtn = $('toggleMfaBtn');
          if (tBtn) {
            tBtn.dataset.mfaEnabled = '1';
            tBtn.classList.add('primary');
            const lbl = $('toggleMfaLabel');
            if (lbl) lbl.textContent = 'Disable MFA';
          }
          toast('success', 'Google Auth Connected', 'MFA is now active.');
        } else {
          toast('error', 'Verification Failed', json.error?.message || 'Invalid 6-digit code.');
        }
      } catch (e) {
        toast('error', 'Error', 'Failed to verify MFA code.');
      } finally {
        setBtnLoading(verifyMfaBtn, false);
      }
    });
  }

  // 2FA Email OTP Setup (saves to users table & syncs User Management table)
  const mfaEmailForm = $('mfaEmailForm');
  const saveMfaEmailBtn = $('saveMfaEmailBtn');
  if (mfaEmailForm) {
    mfaEmailForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const emailInput = $('mfaEmailInput');
      const email = emailInput ? emailInput.value.trim() : '';
      if (!email) {
        toast('error', 'Invalid Email', 'Please enter a valid email address.');
        return;
      }
      const submitEmail = async (currentPassword = '') => {
        setBtnLoading(saveMfaEmailBtn, true, 'Saving…');
        try {
          const res = await fetch('/api/auth/mfa/email', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, current_password: currentPassword })
          });
          const json = await res.json();
          setBtnLoading(saveMfaEmailBtn, false);
          if (res.status === 403 && json.error?.code === 'REAUTH_REQUIRED' && !currentPassword) {
            const pwd = await promptPasswordReauth('Update 2FA Email', 'Enter your current password to change your 2FA email address.');
            if (pwd) return submitEmail(pwd);
            return;
          }
          if (res.ok && json.ok) {
            const savedEmail = json.data.email || email;
            if (currentUser) currentUser.email = savedEmail;
            if (currentActiveUser) currentActiveUser.email = savedEmail;
            const badge = $('mfaEmailStatusBadge');
            if (badge) {
              badge.textContent = 'Configured';
              badge.style.color = '#22d3ee';
            }
            window.stCache.invalidate('rbac:');
            if (currentActiveUser && (currentActiveUser.role === 'Admin' || currentActiveUser.role === 'Administrator')) {
              loadRbacUsers(true);
            }
            toast('success', '2FA Email Saved', `${savedEmail} is now saved for Email OTP 2FA.`);
          } else {
            toast('error', 'Email Error', json.error?.message || 'Could not save 2FA email.');
          }
        } catch (err) {
          setBtnLoading(saveMfaEmailBtn, false);
          toast('error', 'Error', 'Failed to communicate with server.');
        }
      };
      submitEmail();
    });
  }

  // Forgot Password Modal (Login & Settings)
  function openForgotPasswordModal() {
    const existing = document.getElementById('forgotPwdOverlay');
    if (existing) existing.remove();
    let activeMethod = 'totp';
    let verifiedCode = '';
    let resetToken = '';
    let lookupData = null;

    const overlay = document.createElement('div');
    overlay.id = 'forgotPwdOverlay';
    overlay.className = 'st-overlay-anim';
    overlay.style.cssText = 'position:fixed;inset:0;z-index:999999;background:rgba(4,7,15,0.82);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:20px;';
    overlay.innerHTML = `
      <div class="st-modal-card" style="width:100%;max-width:430px;background:linear-gradient(160deg,rgba(18,24,42,0.98),rgba(9,13,24,0.98));border:1px solid rgba(34,211,238,0.35);border-radius:16px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,0.8);">
        <h3 style="margin:0 0 16px;color:#fff;font-size:17px;font-weight:700;">Reset Password</h3>

        <div style="margin-bottom:12px;">
          <label class="modal-label">Username</label>
          <div style="display:flex;gap:8px;">
            <input type="text" id="fpUsername" autocomplete="off" class="st-clean-input" placeholder="Enter username" style="flex:1;" />
            <button type="button" class="btn secondary" id="fpSearchBtn">Search</button>
          </div>
        </div>

        <div id="fpStatusMsg" class="st-status-pill"></div>

        <div id="fpRecoveryBox" class="st-reveal" style="display:none;">
          <div id="fpMethodSection" style="margin-bottom:12px;">
            <label class="modal-label">Verification Method</label>
            <div style="display:flex;gap:8px;">
              <button type="button" class="btn st-method-btn" id="fpOptEmailBtn" style="display:none;">Email OTP</button>
              <button type="button" class="btn st-method-btn" id="fpOptTotpBtn" style="display:none;">Google Auth</button>
            </div>
          </div>

          <div id="fpEmailSendRow" style="display:none;margin-bottom:12px;">
            <button type="button" class="btn secondary" id="fpSendOtpBtn" style="width:100%;justify-content:center;font-size:12.5px;border-color:rgba(34,211,238,0.45);color:#22d3ee;">Send OTP</button>
          </div>

          <label class="modal-label" id="fpCodeLabel">Verification Code</label>
          <div style="display:flex;gap:8px;margin-bottom:14px;">
            <input type="text" id="fpCode" autocomplete="off" class="st-clean-input" placeholder="6-digit code" maxlength="6" style="flex:1;letter-spacing:2px;" />
            <button type="button" class="btn primary" id="fpVerifyCodeBtn">Verify</button>
          </div>
        </div>

        <div id="fpNewPwdBox" class="st-reveal" style="display:none;margin-bottom:16px;">
          <label class="modal-label">New Password</label>
          <div class="pwd-eye-wrap" style="margin-bottom:8px;">
            <input type="password" id="fpNewPwd" class="st-clean-input has-pwd-eye" placeholder="Min 8 chars, A-Z, a-z, special" minlength="8" />
            <button type="button" class="pwd-eye-btn" data-toggle-pwd="fpNewPwd" title="Show / hide password" aria-label="Toggle password visibility">
              <i data-lucide="eye"></i>
            </button>
          </div>
          <div class="pwd-rules-box" id="fpPwdRules" style="margin-top:0;margin-bottom:12px;grid-template-columns:1fr;">
            <div class="pwd-rule-item" data-rule="length"><span class="pwd-rule-dot"></span>Minimum 8 characters</div>
            <div class="pwd-rule-item" data-rule="upper"><span class="pwd-rule-dot"></span>At least 1 uppercase letter (A–Z)</div>
            <div class="pwd-rule-item" data-rule="lower"><span class="pwd-rule-dot"></span>At least 1 lowercase letter (a–z)</div>
            <div class="pwd-rule-item" data-rule="special"><span class="pwd-rule-dot"></span>At least 1 special character (!@#$%…)</div>
          </div>
          <label class="modal-label">Confirm Password</label>
          <div class="pwd-eye-wrap">
            <input type="password" id="fpConfirmPwd" class="st-clean-input has-pwd-eye" placeholder="Repeat new password" minlength="8" />
            <button type="button" class="pwd-eye-btn" data-toggle-pwd="fpConfirmPwd" title="Show / hide password" aria-label="Toggle password visibility">
              <i data-lucide="eye"></i>
            </button>
          </div>
        </div>

        <div id="fpDoneBox" class="st-reveal" style="display:none;text-align:center;padding:8px 0;">
          <div style="color:#34d399;font-weight:700;font-size:15px;margin-bottom:14px;">✓ Password Updated</div>
          <button type="button" class="btn primary" id="fpGoLoginBtn">Back to Sign In</button>
        </div>

        <div id="fpFooterBtns" style="display:flex;gap:10px;justify-content:flex-end;">
          <button type="button" class="btn ghost" id="fpCancelBtn">Cancel</button>
          <button type="button" class="btn primary" id="fpResetBtn" style="display:none;">Save Password</button>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);

    const loggedInUser = (typeof currentUser !== 'undefined' && currentUser && currentUser.username)
      ? currentUser.username
      : (document.getElementById('userBadge') && document.getElementById('userBadge').textContent.trim() !== 'Guest'
        ? document.getElementById('userBadge').textContent.trim()
        : '');
    if (loggedInUser) {
      const fpUserInp = overlay.querySelector('#fpUsername');
      fpUserInp.value = loggedInUser;
      fpUserInp.readOnly = true;
      fpUserInp.style.opacity = '0.7';
      fpUserInp.style.cursor = 'not-allowed';
    }

    const statusEl = overlay.querySelector('#fpStatusMsg');
    const searchBtn = overlay.querySelector('#fpSearchBtn');
    const optEmailBtn = overlay.querySelector('#fpOptEmailBtn');
    const optTotpBtn = overlay.querySelector('#fpOptTotpBtn');
    const emailSendRow = overlay.querySelector('#fpEmailSendRow');
    const sendOtpBtn = overlay.querySelector('#fpSendOtpBtn');
    const codeLabel = overlay.querySelector('#fpCodeLabel');
    const codeInp = overlay.querySelector('#fpCode');
    const verifyBtn = overlay.querySelector('#fpVerifyCodeBtn');
    const resetBtn = overlay.querySelector('#fpResetBtn');

    if (window.bindPasswordEyeToggles) window.bindPasswordEyeToggles(overlay);
    if (window.lucide && lucide.createIcons) lucide.createIcons();
    const updateFpPwdRules = window.bindPasswordPolicyTracker
      ? window.bindPasswordPolicyTracker({
          inputEl: overlay.querySelector('#fpNewPwd'),
          confirmEl: overlay.querySelector('#fpConfirmPwd'),
          rulesEl: overlay.querySelector('#fpPwdRules'),
          submitBtn: resetBtn
        })
      : () => {};

    const setStatus = (msg, ok) => {
      statusEl.className = `st-status-pill ${ok ? 'ok' : 'err'}`;
      statusEl.textContent = msg;
    };

    const selectMethod = (method, clearStatus = true) => {
      activeMethod = method;
      optEmailBtn.classList.toggle('selected', method === 'email');
      optTotpBtn.classList.toggle('selected', method === 'totp');
      codeInp.value = '';
      if (clearStatus) statusEl.className = 'st-status-pill';
      if (method === 'email') {
        emailSendRow.style.display = 'block';
        codeLabel.textContent = 'Email OTP';
        codeInp.placeholder = '6-digit OTP';
      } else {
        emailSendRow.style.display = 'none';
        codeLabel.textContent = 'Google Authenticator';
        codeInp.placeholder = '6-digit code';
        codeInp.focus();
      }
    };

    const resetVerificationState = () => {
      verifiedCode = '';
      resetToken = '';
      setBtnLoading(verifyBtn, false);
      verifyBtn.textContent = 'Verify';
      verifyBtn.style.background = '';
      codeInp.disabled = false;
      codeInp.value = '';
      optEmailBtn.disabled = false;
      optTotpBtn.disabled = false;
      sendOtpBtn.disabled = false;
      sendOtpBtn.textContent = 'Send OTP';
      overlay.querySelector('#fpNewPwdBox').style.display = 'none';
      const fpNewEl = overlay.querySelector('#fpNewPwd');
      const fpConfEl = overlay.querySelector('#fpConfirmPwd');
      if (fpNewEl) fpNewEl.value = '';
      if (fpConfEl) fpConfEl.value = '';
      updateFpPwdRules();
      resetBtn.style.display = 'none';
    };

    overlay.querySelector('#fpCancelBtn').addEventListener('click', () => overlay.remove());

    optEmailBtn.addEventListener('click', () => {
      if (!resetToken) selectMethod('email', true);
    });
    optTotpBtn.addEventListener('click', () => {
      if (!resetToken) selectMethod('totp', true);
    });

    const runLookup = async () => {
      const username = overlay.querySelector('#fpUsername').value.trim();
      if (!username) {
        setStatus('Enter a username.', false);
        return;
      }
      resetVerificationState();
      setBtnLoading(searchBtn, true, 'Searching…');
      try {
        const res = await fetch('/api/auth/forgot-password/lookup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username })
        });
        const json = await res.json();
        setBtnLoading(searchBtn, false);
        if (!res.ok || !json.ok) {
          overlay.querySelector('#fpRecoveryBox').style.display = 'none';
          setStatus(json.error?.message || 'Username not found.', false);
          return;
        }
        const d = json.data;
        lookupData = d;
        if (!d.has_totp && !d.has_email) {
          overlay.querySelector('#fpRecoveryBox').style.display = 'none';
          setStatus('No recovery method configured. Contact Admin.', false);
          return;
        }

        optEmailBtn.style.display = d.has_email ? 'inline-flex' : 'none';
        optTotpBtn.style.display = d.has_totp ? 'inline-flex' : 'none';
        optEmailBtn.textContent = 'Email OTP';
        optTotpBtn.textContent = 'Google Auth';
        sendOtpBtn.textContent = d.masked_email ? `Send OTP (${d.masked_email})` : 'Send OTP';

        overlay.querySelector('#fpMethodSection').style.display = (d.has_email && d.has_totp) ? 'block' : 'none';
        overlay.querySelector('#fpRecoveryBox').style.display = 'block';
        statusEl.className = 'st-status-pill';
        selectMethod(d.has_totp ? 'totp' : 'email', true);
      } catch (e) {
        setBtnLoading(searchBtn, false);
        setStatus('Network error while searching.', false);
      }
    };

    searchBtn.addEventListener('click', runLookup);
    overlay.querySelector('#fpUsername').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        runLookup();
      }
    });

    sendOtpBtn.addEventListener('click', async () => {
      const username = overlay.querySelector('#fpUsername').value.trim();
      setBtnLoading(sendOtpBtn, true, 'Sending…');
      try {
        const res = await fetch('/api/auth/forgot-password/request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, method: 'email' })
        });
        const json = await res.json();
        setBtnLoading(sendOtpBtn, false);
        if (res.ok && json.ok) {
          sendOtpBtn.textContent = 'Resend OTP';
          const masked = json.data?.masked_email || lookupData?.masked_email || '';
          setStatus(json.data?.message || (masked ? `Sent at ${masked} — check inbox/spam.` : 'OTP sent — check inbox/spam.'), true);
          codeInp.focus();
        } else {
          sendOtpBtn.textContent = lookupData?.masked_email ? `Send OTP (${lookupData.masked_email})` : 'Send OTP';
          setStatus(json.error?.message || 'Failed to send OTP.', false);
        }
      } catch (e) {
        setBtnLoading(sendOtpBtn, false);
        sendOtpBtn.textContent = lookupData?.masked_email ? `Send OTP (${lookupData.masked_email})` : 'Send OTP';
        setStatus('Network error while sending OTP.', false);
      }
    });

    const runVerify = async () => {
      const username = overlay.querySelector('#fpUsername').value.trim();
      const code = codeInp.value.trim();
      if (!code) {
        setStatus('Enter the 6-digit code.', false);
        return;
      }
      setBtnLoading(verifyBtn, true, 'Verifying…');
      try {
        const res = await fetch('/api/auth/forgot-password/verify-code', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, code, method: activeMethod })
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          verifiedCode = code;
          resetToken = json.data?.reset_token || '';
          verifyBtn.classList.remove('st-btn-loading');
          verifyBtn.disabled = true;
          verifyBtn.textContent = 'Verified ✓';
          verifyBtn.style.background = 'linear-gradient(135deg,#10b981,#059669)';
          codeInp.disabled = true;
          optEmailBtn.disabled = true;
          optTotpBtn.disabled = true;
          sendOtpBtn.disabled = true;
          statusEl.className = 'st-status-pill';
          overlay.querySelector('#fpNewPwdBox').style.display = 'block';
          resetBtn.style.display = 'inline-flex';
          overlay.querySelector('#fpNewPwd').focus();
        } else {
          setBtnLoading(verifyBtn, false);
          setStatus(json.error?.message || 'Invalid or expired code.', false);
        }
      } catch (e) {
        setBtnLoading(verifyBtn, false);
        setStatus('Network error while verifying.', false);
      }
    };

    verifyBtn.addEventListener('click', runVerify);
    codeInp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (!verifyBtn.disabled) runVerify();
      }
    });

    resetBtn.addEventListener('click', async () => {
      const username = overlay.querySelector('#fpUsername').value.trim();
      const new_password = overlay.querySelector('#fpNewPwd').value;
      const confirm_password = overlay.querySelector('#fpConfirmPwd').value;
      if (window.evaluatePasswordPolicy && !window.evaluatePasswordPolicy(new_password).valid) {
        setStatus('Password must be at least 8 characters and include an uppercase letter, a lowercase letter, and a special character.', false);
        return;
      }
      if (new_password !== confirm_password) {
        setStatus('Passwords do not match.', false);
        return;
      }
      setBtnLoading(resetBtn, true, 'Saving…');
      try {
        const res = await fetch('/api/auth/forgot-password/reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, reset_token: resetToken, code: verifiedCode, new_password })
        });
        const json = await res.json();
        setBtnLoading(resetBtn, false);
        if (res.ok && json.ok) {
          overlay.querySelector('#fpRecoveryBox').style.display = 'none';
          overlay.querySelector('#fpNewPwdBox').style.display = 'none';
          overlay.querySelector('#fpFooterBtns').style.display = 'none';
          statusEl.className = 'st-status-pill';
          overlay.querySelector('#fpDoneBox').style.display = 'block';

          overlay.querySelector('#fpGoLoginBtn').addEventListener('click', () => {
            overlay.remove();
            const loginOv = $('neuLoginOverlay');
            if (loginOv) loginOv.classList.remove('hidden', 'login-unlocking');
          });
        } else {
          setStatus(json.error?.message || 'Could not reset password.', false);
        }
      } catch (e) {
        setBtnLoading(resetBtn, false);
        setStatus('Network error while saving password.', false);
      }
    });
  }

  const loginForgotPwdBtn = $('loginForgotPwdBtn');
  const settingsForgotPwdBtn = $('settingsForgotPwdBtn');
  if (loginForgotPwdBtn) loginForgotPwdBtn.addEventListener('click', openForgotPasswordModal);
  if (settingsForgotPwdBtn) settingsForgotPwdBtn.addEventListener('click', openForgotPasswordModal);
});