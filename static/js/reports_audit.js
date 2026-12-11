/* ===================== REPORTS, EXPORT, AUDIT TRAIL & CYBER DIALOG ===================== */
(function () {
  function esc(str) {
    if (typeof window.escapeHtml === 'function') return window.escapeHtml(str);
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function showCyberDialog(title, contentHtml, type = 'info') {
    const overlay = document.getElementById('cyberDialogOverlay');
    const titleEl = document.getElementById('cyberDialogTitle');
    const bodyEl = document.getElementById('cyberDialogBody');
    const iconWrap = document.getElementById('cyberDialogIconWrap');
    const icon = document.getElementById('cyberDialogIcon');
    if (!overlay || !titleEl || !bodyEl) return;

    titleEl.textContent = title;
    bodyEl.innerHTML = contentHtml;

    if (type === 'success') {
      iconWrap.style.borderColor = 'rgba(16, 185, 129, 0.5)';
      iconWrap.style.background = 'rgba(16, 185, 129, 0.15)';
      iconWrap.style.color = '#10b981';
      icon.setAttribute('data-lucide', 'shield-check');
    } else if (type === 'warning') {
      iconWrap.style.borderColor = 'rgba(245, 158, 11, 0.5)';
      iconWrap.style.background = 'rgba(245, 158, 11, 0.15)';
      iconWrap.style.color = '#f59e0b';
      icon.setAttribute('data-lucide', 'alert-triangle');
    } else if (type === 'error') {
      iconWrap.style.borderColor = 'rgba(244, 63, 94, 0.5)';
      iconWrap.style.background = 'rgba(244, 63, 94, 0.15)';
      iconWrap.style.color = '#f43f5e';
      icon.setAttribute('data-lucide', 'shield-alert');
    } else {
      iconWrap.style.borderColor = 'rgba(34, 211, 238, 0.5)';
      iconWrap.style.background = 'rgba(34, 211, 238, 0.15)';
      iconWrap.style.color = '#22d3ee';
      icon.setAttribute('data-lucide', 'info');
    }

    overlay.classList.add('active');
    if (window.lucide && lucide.createIcons) lucide.createIcons();
  }

  function closeCyberDialog() {
    const overlay = document.getElementById('cyberDialogOverlay');
    if (overlay) overlay.classList.remove('active');
  }

  function getRunId() {
    const el = document.getElementById('reportRunId');
    return el ? parseInt(el.value, 10) || 1 : 1;
  }

  async function populateReportRuns() {
    const select = document.getElementById('reportRunId');
    if (!select) return;
    try {
      const res = await fetch('/api/runs');
      if (!res.ok) return;
      const json = await res.json();
      if (json.ok && json.data && json.data.length > 0) {
        select.innerHTML = json.data.map((r) => `
          <option value="${parseInt(r.id, 10) || 0}">Run #${parseInt(r.id, 10) || 0} · ${esc(r.filename)} (${esc(r.status)})</option>
        `).join('');
      } else {
        select.innerHTML = '<option value="0">No runs available (Load dataset first)</option>';
      }
    } catch (e) {
      console.warn('Could not populate runs:', e);
    }
  }

  async function previewReport(btn) {
    const id = getRunId();
    const panel = document.getElementById('reportPreviewPanel');
    const table = document.getElementById('reportPreviewTable');
    if (window.setBtnLoading && btn) window.setBtnLoading(btn, true, 'Loading…');
    try {
      const res = await fetch(`/api/investigations/${id}/report`);
      const json = await res.json();
      if (!json.ok) {
        const errMsg = typeof json.error === 'string' ? json.error : (json.error?.message || 'Unknown error');
        showCyberDialog('Preview Error', `<p style="color:#f87171;">${esc(errMsg)}</p>`, 'error');
        return;
      }
      const d = json.data;
      const rows = [
        ['Investigation ID', d.investigation_id],
        ['Filename / Title', d.title],
        ['Status', d.status],
        ['Analyzed At', d.analyzed_at],
        ['Total Records', d.total_records],
        ['Valid Records', d.valid_records],
        ['Invalid Records', d.invalid_records],
        ['Suspicious Events', d.suspicious_count],
        ['Total Log Events', d.event_count],
        ['Threat Findings', d.findings_count],
        ['Critical Alerts', d.critical_alerts],
        ['High Alerts', d.high_alerts],
      ];
      table.innerHTML = rows.map(([k, v]) => `
        <tr>
          <td style="padding:6px 10px;color:var(--text-muted);width:200px;">${esc(k)}</td>
          <td style="padding:6px 10px;color:var(--text-primary);font-weight:500;">${esc(v ?? 'N/A')}</td>
        </tr>`).join('');
      panel.style.display = 'block';
    } catch (e) {
      showCyberDialog('Preview Failed', `<p style="color:#f87171;">${esc(e.message || e)}</p>`, 'error');
    } finally {
      if (window.setBtnLoading && btn) window.setBtnLoading(btn, false);
    }
  }

  async function verifyIntegrity(btn) {
    const id = getRunId();
    if (window.setBtnLoading && btn) window.setBtnLoading(btn, true, 'Verifying…');
    try {
      const res = await fetch(`/api/investigations/${id}/verify-integrity`);
      const json = await res.json();
      if (!json.ok && !json.status) {
        const errMsg = typeof json.error === 'string' ? json.error : (json.error?.message || json.message || 'Verification could not be completed.');
        showCyberDialog('Integrity Check Error', `<p style="color:#f87171;">${esc(errMsg)}</p>`, 'error');
        return;
      }
      const isVerified = !!json.verified;
      const badgeColor = isVerified ? '#10b981' : '#f43f5e';
      const badgeBg = isVerified ? 'rgba(16,185,129,0.15)' : 'rgba(244,63,94,0.15)';
      const badgeBorder = isVerified ? 'rgba(16,185,129,0.4)' : 'rgba(244,63,94,0.4)';
      const statusText = isVerified ? 'VERIFIED · INTEGRITY INTACT' : (json.status || 'UNVERIFIED / TAMPERED');

      const html = `
        <div style="background: ${badgeBg}; border: 1px solid ${badgeBorder}; border-radius: 10px; padding: 12px 14px; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between;">
          <span style="font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--txt-2); font-weight: 600;">Cryptographic State</span>
          <span style="color: ${badgeColor}; font-weight: 700; font-size: 12px; font-family: 'JetBrains Mono', monospace; display: flex; align-items: center; gap: 6px;">
            <span style="width: 7px; height: 7px; border-radius: 50%; background: ${badgeColor}; box-shadow: 0 0 8px ${badgeColor};"></span>
            ${esc(statusText)}
          </span>
        </div>
        <div style="background: rgba(6,10,22,0.7); border: 1px solid rgba(120,145,200,0.14); border-radius: 10px; padding: 14px; margin-bottom: 14px; font-family: 'JetBrains Mono', monospace; font-size: 11.5px;">
          <div style="margin-bottom: 10px;">
            <div style="color: var(--txt-2); font-size: 10px; text-transform: uppercase; margin-bottom: 3px; font-weight: 600;">Recorded SHA-256 Hash</div>
            <div style="color: #22d3ee; word-break: break-all; background: rgba(34,211,238,0.06); padding: 6px 8px; border-radius: 6px; border: 1px solid rgba(34,211,238,0.15);">${esc(json.recorded_sha256 || 'None')}</div>
          </div>
          <div>
            <div style="color: var(--txt-2); font-size: 10px; text-transform: uppercase; margin-bottom: 3px; font-weight: 600;">Computed SHA-256 Hash</div>
            <div style="color: #c4b5fd; word-break: break-all; background: rgba(139,92,246,0.06); padding: 6px 8px; border-radius: 6px; border: 1px solid rgba(139,92,246,0.15);">${esc(json.computed_sha256 || 'None')}</div>
          </div>
        </div>
        <p style="font-size: 12.5px; color: var(--txt-1); margin: 0; line-height: 1.5;">
          ${esc(json.message || (isVerified ? 'Evidence integrity verified: file matches recorded SHA-256 hash.' : 'Warning: File checksum did not match the stored evidence hash.'))}
        </p>`;
      showCyberDialog(`Evidence Integrity — Run #${id}`, html, isVerified ? 'success' : 'warning');
    } catch (e) {
      showCyberDialog('Verification Failed', `<p style="color:#f87171;">${esc(e.message || e)}</p>`, 'error');
    } finally {
      if (window.setBtnLoading && btn) window.setBtnLoading(btn, false);
    }
  }

  async function generatePDF(btn) {
    const id = getRunId();
    if (window.setBtnLoading && btn) window.setBtnLoading(btn, true, 'Generating…');
    try {
      const res = await fetch(`/api/investigations/${id}/reports`, { method: 'POST' });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        const errMsg = typeof j.error === 'string' ? j.error : (j.error?.message || 'Server error occurred.');
        showCyberDialog('Export Failed', `<p style="color:#f87171;">${esc(errMsg)}</p>`, 'error');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `shadowtrace_report_${id}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      if (window.toast) {
        window.toast('success', 'Download Started', `PDF report for Run #${id} generated.`);
      }
    } catch (e) {
      showCyberDialog('Export Failed', `<p style="color:#f87171;">${esc(e.message || e)}</p>`, 'error');
    } finally {
      if (window.setBtnLoading && btn) window.setBtnLoading(btn, false);
    }
  }

  function exportCSV(type) {
    const allowed = new Set(['events', 'findings', 'evidence']);
    if (!allowed.has(type)) return;
    const id = getRunId();
    window.location.href = `/api/investigations/${id}/exports/${type}`;
  }

  async function loadAuditTrail() {
    const actionType = document.getElementById('auditActionFilter')?.value || '';
    const dateFrom = document.getElementById('auditDateFrom')?.value || '';
    const dateTo = document.getElementById('auditDateTo')?.value || '';
    const params = new URLSearchParams();
    if (actionType) params.append('action_type', actionType);
    if (dateFrom) params.append('date_from', dateFrom);
    if (dateTo) params.append('date_to', dateTo);

    const tbody = document.getElementById('auditTableBody');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;"><span class="st-inline-loader"><span class="st-spinner cyan"></span> Loading activity…</span></td></tr>';
    try {
      const res = await fetch('/api/activity?' + params.toString());
      const json = await res.json();
      if (!res.ok || !json.ok || !json.data || !json.data.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:30px;">No activity records found.</td></tr>';
        return;
      }
      tbody.innerHTML = json.data.map((row, i) => `
        <tr>
          <td>${i + 1}</td>
          <td>${esc(row.timestamp || '—')}</td>
          <td><span class="sev-badge sev-medium" style="font-size:11px;">${esc(row.action_type || '—')}</span></td>
          <td>${esc(row.description || '—')}</td>
          <td>${esc(row.related_record_type || '—')}</td>
          <td>${esc(row.related_record_id ?? '—')}</td>
        </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:#ef4444;padding:20px;">Error loading activity: ${esc(e.message || e)}</td></tr>`;
    }
  }

  window.showCyberDialog = showCyberDialog;
  window.closeCyberDialog = closeCyberDialog;
  window.populateReportRuns = populateReportRuns;
  window.previewReport = previewReport;
  window.verifyIntegrity = verifyIntegrity;
  window.generatePDF = generatePDF;
  window.exportCSV = exportCSV;
  window.loadAuditTrail = loadAuditTrail;

  document.addEventListener('DOMContentLoaded', () => {
    const overlay = document.getElementById('cyberDialogOverlay');
    if (overlay) {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) closeCyberDialog();
      });
    }
    document.getElementById('cyberDialogCloseBtn')?.addEventListener('click', closeCyberDialog);
    document.getElementById('cyberDialogOkBtn')?.addEventListener('click', closeCyberDialog);

    document.getElementById('previewReportBtn')?.addEventListener('click', function () { previewReport(this); });
    document.getElementById('verifyIntegrityBtn')?.addEventListener('click', function () { verifyIntegrity(this); });
    document.getElementById('generatePdfBtn')?.addEventListener('click', function () { generatePDF(this); });
    document.getElementById('exportEventsCsvBtn')?.addEventListener('click', () => exportCSV('events'));
    document.getElementById('exportFindingsCsvBtn')?.addEventListener('click', () => exportCSV('findings'));
    document.getElementById('exportEvidenceCsvBtn')?.addEventListener('click', () => exportCSV('evidence'));
    document.getElementById('auditFilterBtn')?.addEventListener('click', loadAuditTrail);
    document.getElementById('auditResetBtn')?.addEventListener('click', () => {
      const a = document.getElementById('auditActionFilter');
      const f = document.getElementById('auditDateFrom');
      const t = document.getElementById('auditDateTo');
      if (a) a.value = '';
      if (f) f.value = '';
      if (t) t.value = '';
      loadAuditTrail();
    });
  });
})();
