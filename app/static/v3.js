/* ==========================================================================
   Mitigace v3.0 Modular Frontend Controller (v3.js)
   Handles:
   - SQLite Campaign & Scan History persistence + 1-click scan resume
   - Pareto "Top Fixes" risk prioritization & KEV/EPSS offline feed import
   - Scan-to-Scan Diff & SLA breach filtering
   - Closed-loop Verify JSON upload & Jump-host Orchestrator download
   - Maintenance Window Planner, HA/Cluster anti-affinity, CAB/RFC & .ics
   - Security Guardrails audit feedback & bulk auto-rule cleanup
   ========================================================================== */

let activeParetoRule = null;
let activeDiffFilter = 'ALL'; // 'ALL' | 'new' | 'persisting' | 'reopened' | 'sla_breached' | 'kev'

function v3T(csText, enText) {
  return (typeof currentLang !== 'undefined' && currentLang === 'en') ? enText : csText;
}

/* --------------------------------------------------------------------------
   1. Recent SQLite Scans on Upload Screen & History Tab
   -------------------------------------------------------------------------- */
async function loadRecentScansBanner() {
  try {
    const res = await fetch('/api/campaigns');
    if (!res.ok) return;
    const data = await res.json();
    renderRecentScansOnUpload(data.recent_scans || []);
    populateCampaignSelect(data.campaigns || []);
    renderHistoryTab(data.campaigns || [], data.recent_scans || []);
  } catch (_) {}
}

function populateCampaignSelect(campaigns) {
  const sel = document.getElementById('mapCampaignSelect');
  if (!sel) return;
  const firstOpt = `<option value="">${v3T('— Automaticky dle zákazníka v Excelu —', '— Auto-detect from Excel Company —')}</option>`;
  sel.innerHTML = firstOpt + campaigns.map(c =>
    `<option value="${esc(c.id)}">${esc(c.customer)} — ${esc(c.name)} (${c.scan_count} ${v3T('skenů', 'scans')})</option>`
  ).join('');
}

function renderRecentScansOnUpload(scans) {
  const wrap = document.getElementById('recentScansBox');
  if (!wrap) return;
  if (!scans.length) {
    wrap.classList.add('hidden');
    return;
  }
  wrap.classList.remove('hidden');
  const rows = scans.slice(0, 5).map(s => `
    <tr>
      <td><strong>${esc(s.customer)}</strong><div class="muted" style="font-size:11px;">${esc(s.campaign_name)}</div></td>
      <td style="font-family:monospace;font-size:12px;">${esc(s.filename)}</td>
      <td style="font-family:monospace;font-size:11.5px;">${esc((s.scanned_at || '').slice(0, 16).replace('T', ' '))}</td>
      <td>${s.total_servers} srv / ${s.total_findings}</td>
      <td style="text-align:right;">
        <button type="button" class="btn btn-secondary btn-sm" onclick="resumeSavedScan('${esc(s.id)}')">${v3T('Otevřít', 'Open')}</button>
      </td>
    </tr>
  `).join('');

  wrap.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <strong style="font-size:12.5px;text-transform:uppercase;letter-spacing:0.03em;color:var(--text-muted);">
        ${v3T('Uložené kampaně a skeny v SQLite (přežijí restart)', 'Saved SQLite Campaign Scans (persistent)')}
      </strong>
      <button type="button" class="btn btn-ghost btn-sm" onclick="switchTab('history')">${v3T('Celá historie →', 'Full History →')}</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>${v3T('Zákazník', 'Customer')}</th>
          <th>${v3T('Soubor', 'File')}</th>
          <th>${v3T('Datum (UTC)', 'Scanned (UTC)')}</th>
          <th>${v3T('Rozsah', 'Scope')}</th>
          <th></th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

async function resumeSavedScan(scanId) {
  showError('');
  try {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/load`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Load failed');
    currentJobId = data.job_id;
    analysisData = data;
    openServers.clear();
    activeParetoRule = null;
    activeDiffFilter = 'ALL';

    // Restore persisted SQLite state
    progressState = data.saved_progress || {};
    excludedRules.clear();
    for (const rid of (data.saved_excluded_rules || [])) excludedRules.add(rid);

    switchTab('analyze');
    hydrateStep3WithV3(data);
    setStep(3);
    showToast(v3T(`Načten uložený sken: ${data.filename}`, `Loaded saved scan: ${data.filename}`));
  } catch (err) {
    showError(err.message);
  }
}

/* --------------------------------------------------------------------------
   2. Step 3 v3 Hydration: Pareto Top Fixes, Scan Diff, SLA & Export Links
   -------------------------------------------------------------------------- */
function hydrateStep3WithV3(data) {
  updateExportLinks();
  updateResultSubtitle();
  renderCleanupBar(data.cleanup_stats);
  renderLearnedBar(data.learned_rules);
  renderOfflinePanel(data);
  renderParetoPanel(data.risk);
  renderDiffAndSlaPanel(data.diff);
  renderVulnFilter();
  renderWaves();
  renderStats(data.stats);
  renderResults();
  renderPlannerView();
}

function renderParetoPanel(risk) {
  const el = document.getElementById('paretoPanel');
  if (!el) return;
  if (!risk || !risk.pareto_top_fixes || !risk.pareto_top_fixes.length) {
    el.classList.add('hidden');
    return;
  }
  el.classList.remove('hidden');
  const headline = currentLang === 'en' ? risk.headline_en : risk.headline_cs;
  const kevPill = risk.kev_findings_count > 0
    ? `<span class="badge-kev">CISA KEV: ${risk.kev_findings_count}</span>`
    : `<span class="badge badge-NONE">KEV: 0</span>`;

  const top5 = risk.pareto_top_fixes.slice(0, 5);
  const cards = top5.map(a => {
    const isAct = activeParetoRule === a.rule_id;
    const ridAttr = esc(a.rule_id).replace(/'/g, "\\'");
    return `
      <button type="button" class="pareto-card ${isAct ? 'active' : ''}" onclick="toggleParetoFocus('${ridAttr}')">
        <div class="pareto-rank-row">
          <span class="pareto-rank">#${a.rank} ${a.is_kev ? '<span class="badge-kev">KEV</span>' : ''}</span>
          <span class="pareto-share">-${a.risk_share_pct}% ${v3T('rizika', 'risk')}</span>
        </div>
        <div class="pareto-title" title="${esc(a.full_title)}">${esc(a.title)}</div>
        <div class="pareto-meta">
          <span>${a.servers_count} ${v3T('srv', 'srv')} (${a.findings_count})</span>
          <span>• EPSS ${Math.round(a.max_epss * 100)}%</span>
          <span>• ${a.no_os_reboot ? v3T('Bez OS rebootu', 'No OS reboot') : 'OS Reboot'}</span>
        </div>
      </button>
    `;
  }).join('');

  el.innerHTML = `
    <div class="pareto-head">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <span class="pareto-headline">🎯 ${esc(headline)}</span>
        ${kevPill}
        <span class="badge-risk">Risk Score: ${risk.total_risk_score}</span>
      </div>
      ${activeParetoRule ? `<button type="button" class="btn btn-ghost btn-sm" onclick="toggleParetoFocus(null)">${v3T('Zrušit filtr Top akce', 'Clear Top Fix filter')}</button>` : ''}
    </div>
    <div class="pareto-grid">${cards}</div>
  `;
}

function toggleParetoFocus(ruleId) {
  activeParetoRule = (activeParetoRule === ruleId) ? null : ruleId;
  if (analysisData) {
    renderParetoPanel(analysisData.risk);
    renderResults();
  }
}

function renderDiffAndSlaPanel(diff) {
  const el = document.getElementById('diffSlaPanel');
  if (!el) return;
  if (!diff) { el.classList.add('hidden'); return; }
  el.classList.remove('hidden');

  const sla = diff.sla || {};
  const campInfo = diff.customer
    ? `<span><strong>${v3T('Zákazník', 'Customer')}:</strong> ${esc(diff.customer)}</span>`
    : '';
  const slaHtml = sla.breached_count > 0
    ? `<span class="badge-sla-breach">SLA Breaches: ${sla.breached_count} (${sla.compliance_pct}%)</span>`
    : `<span class="badge badge-NONE">SLA OK (${sla.compliance_pct || 100}%)</span>`;

  let diffHtml = `<span class="muted">${v3T('První (baseline) sken v této kampani', 'Baseline scan in this campaign')}</span>`;
  if (diff.has_baseline && diff.counts) {
    const c = diff.counts;
    diffHtml = `
      <span class="muted">vs. <code>${esc(diff.baseline_filename)}</code>:</span>
      <span class="diff-pill fixed">✓ ${v3T('Opraveno', 'Fixed')}: ${c.fixed}</span>
      <span class="diff-pill new">+ ${v3T('Nové', 'New')}: ${c.new}</span>
      <span class="diff-pill">${v3T('Přetrvává', 'Persisting')}: ${c.persisting}</span>
      ${c.reopened > 0 ? `<span class="diff-pill new">↺ ${v3T('Znovu', 'Reopened')}: ${c.reopened}</span>` : ''}
    `;
  }

  const filterOpts = [
    { k: 'ALL', lbl: v3T('Všechny nálezy', 'All findings') },
    { k: 'kev', lbl: 'CISA KEV' },
    { k: 'sla_breached', lbl: v3T('Porušení SLA', 'SLA Breached') },
    { k: 'new', lbl: v3T('Jen Nové', 'New Only') },
    { k: 'persisting', lbl: v3T('Přetrvávající', 'Persisting') },
  ];

  el.innerHTML = `
    <div class="diff-metrics">
      ${campInfo}
      ${slaHtml}
      ${diffHtml}
    </div>
    <div class="btn-row">
      <select style="width:170px;padding:4px 8px;font-size:11.5px;" onchange="setDiffFilter(this.value)">
        ${filterOpts.map(o => `<option value="${o.k}" ${activeDiffFilter === o.k ? 'selected' : ''}>${esc(o.lbl)}</option>`).join('')}
      </select>
    </div>
  `;
}

function setDiffFilter(val) {
  activeDiffFilter = val || 'ALL';
  renderResults();
}

function v3FindingPassesExtraFilters(f) {
  if (activeParetoRule && f.rule_id !== activeParetoRule) return false;
  if (activeDiffFilter === 'kev' && !f.is_kev) return false;
  if (activeDiffFilter === 'sla_breached' && !f.sla_breached) return false;
  if (activeDiffFilter === 'new' && f.diff_state !== 'new') return false;
  if (activeDiffFilter === 'persisting' && f.diff_state !== 'persisting') return false;
  return true;
}

/* --------------------------------------------------------------------------
   3. Closed-Loop Verification JSON Import
   -------------------------------------------------------------------------- */
async function uploadVerifyJson(inputEl) {
  if (!inputEl.files || !inputEl.files.length || !currentJobId) return;
  const file = inputEl.files[0];
  const fd = new FormData();
  fd.append('file', file);
  try {
    const res = await fetch(`/api/verify/${encodeURIComponent(currentJobId)}`, {
      method: 'POST',
      body: fd,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Verify import failed');
    progressState = data.progress || progressState;
    try { localStorage.setItem(progressStorageKey(), JSON.stringify(progressState)); } catch (_) {}
    renderResults();
    showToast(v3T(`Ověřeno! Aplikováno ${data.applied} záznamů z ${file.name}.`, `Verified! Applied ${data.applied} records from ${file.name}.`));
  } catch (err) {
    showError(err.message);
  } finally {
    inputEl.value = '';
  }
}

/* --------------------------------------------------------------------------
   4. Maintenance Window Planner, HA/Cluster Groups, CAB & .ics
   -------------------------------------------------------------------------- */
async function saveServerClusterMeta(hostname) {
  if (!analysisData || !analysisData.campaign) return;
  const cluEl = document.getElementById(`clu_${hostname}`);
  const envEl = document.getElementById(`env_${hostname}`);
  const ownEl = document.getElementById(`own_${hostname}`);
  if (!cluEl || !envEl || !ownEl) return;

  try {
    const res = await fetch('/api/server-groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        campaign_id: analysisData.campaign.id,
        hostname,
        cluster_group: cluEl.value.trim(),
        environment: envEl.value,
        owner: ownEl.value.trim(),
      }),
    });
    if (res.ok) {
      const srv = analysisData.servers.find(s => s.hostname === hostname);
      if (srv) {
        srv.cluster_group = cluEl.value.trim();
        srv.environment = envEl.value;
        srv.owner = ownEl.value.trim();
      }
      showToast(v3T(`Uložena skupina/cluster pro ${hostname}`, `Saved cluster/group for ${hostname}`));
      renderResults();
      renderPlannerView();
    }
  } catch (_) {}
}

async function renderPlannerView() {
  const wrap = document.getElementById('plannerContentWrap');
  if (!wrap) return;
  if (!analysisData || !analysisData.campaign) {
    wrap.innerHTML = `<div class="muted">${v3T('Nejprve nahraj nebo otevři sken v záložce Analýza.', 'Upload or open a scan in Analysis tab first.')}</div>`;
    return;
  }

  const camp = analysisData.campaign;
  let windows = analysisData.maintenance_windows || [];
  try {
    const wRes = await fetch(`/api/windows/${encodeURIComponent(camp.id)}`);
    if (wRes.ok) {
      const wData = await wRes.json();
      windows = wData.windows || [];
      analysisData.maintenance_windows = windows;
    }
  } catch (_) {}

  const now = new Date();
  const sat = new Date(now.getTime() + 2 * 86400000);
  const defStart = sat.toISOString().slice(0, 10) + 'T22:00';
  const defEnd = sat.toISOString().slice(0, 10) + 'T23:59';

  const srvCheckboxes = (analysisData.servers || []).map(s => {
    const clu = s.cluster_group ? ` [HA: ${s.cluster_group}]` : '';
    return `
      <label class="planner-srv-item">
        <input type="checkbox" class="mw-srv-cb" value="${esc(s.hostname)}" data-restart="${esc(s.restart_type)}" data-cluster="${esc(s.cluster_group || '')}" onchange="checkLivePlannerConflicts()" />
        <span style="font-family:monospace;font-weight:700;">${esc(s.hostname)}</span>
        <span class="muted" style="font-size:10.5px;">${esc(s.restart_type)}${esc(clu)}</span>
      </label>
    `;
  }).join('');

  const winCards = windows.map(w => {
    const hasConf = w.conflicts && w.conflicts.length > 0;
    const cabUrl = `/api/windows/${encodeURIComponent(w.id)}/cab?campaign_id=${encodeURIComponent(camp.id)}&job_id=${encodeURIComponent(currentJobId || '')}&lang=${currentLang}`;
    const icsUrl = `/api/windows/${encodeURIComponent(w.id)}/ics?campaign_id=${encodeURIComponent(camp.id)}`;
    return `
      <div class="window-card ${hasConf ? 'has-conflict' : ''}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
          <div>
            <strong>[${esc(w.environment)}] ${esc(w.title)}</strong>
            <div class="muted" style="font-family:monospace;font-size:11.5px;margin-top:2px;">
              ${esc(w.start_at)} → ${esc(w.end_at)} • ${w.servers.length} ${v3T('serverů', 'servers')}: ${esc(w.servers.join(', '))}
            </div>
            ${hasConf ? `<div style="color:var(--sem-red);font-size:12px;font-weight:700;margin-top:4px;">⚠ ${esc(w.conflicts.join(' | '))}</div>` : ''}
          </div>
          <div class="btn-row">
            <a class="btn btn-primary btn-sm" href="${cabUrl}" target="_blank" rel="noopener">CAB / RFC (PDF)</a>
            <a class="btn btn-secondary btn-sm" href="${icsUrl}">Kalendář (.ics)</a>
            <button type="button" class="btn btn-ghost btn-sm" style="color:var(--sem-red);" onclick="deleteMaintWindow('${esc(w.id)}')">✕</button>
          </div>
        </div>
      </div>
    `;
  }).join('');

  wrap.innerHTML = `
    <div style="margin-bottom:16px;">
      <div class="muted" style="margin-bottom:10px;">
        ${v3T('Kampaň', 'Campaign')}: <strong>${esc(camp.customer)} — ${esc(camp.name)}</strong>
      </div>
      <div class="grid-3">
        <div class="field">
          <label>${v3T('Název servisního okna', 'Window Title')}</label>
          <input type="text" id="mwTitle" value="${v3T('Vlna 2 – Servisní okno (OS Reboot)', 'Wave 2 – OS Reboot Maintenance Window')}" />
        </div>
        <div class="field">
          <label>${v3T('Prostředí', 'Environment')}</label>
          <select id="mwEnv"><option value="PROD">PROD</option><option value="TEST">TEST</option><option value="DEV">DEV</option></select>
        </div>
        <div class="field">
          <label>${v3T('Vlastník / Schvalovatel', 'Owner / Approver')}</label>
          <input type="text" id="mwOwner" placeholder="IT Ops / CAB" />
        </div>
      </div>
      <div class="grid-3">
        <div class="field">
          <label>${v3T('Začátek okna', 'Start Time')}</label>
          <input type="datetime-local" id="mwStart" value="${defStart}" style="width:100%;background:var(--input-bg);color:var(--text);border:1px solid var(--border-strong);padding:7px 10px;border-radius:var(--r-sm);" />
        </div>
        <div class="field">
          <label>${v3T('Konec okna', 'End Time')}</label>
          <input type="datetime-local" id="mwEnd" value="${defEnd}" style="width:100%;background:var(--input-bg);color:var(--text);border:1px solid var(--border-strong);padding:7px 10px;border-radius:var(--r-sm);" />
        </div>
        <div class="field">
          <label>${v3T('Rychlý výběr serverů', 'Quick Select Servers')}</label>
          <div class="btn-row">
            <button type="button" class="btn btn-secondary btn-sm" onclick="prefillWindowServers('NO_REBOOT')">${v3T('Vlna 1 (Bez rebootu)', 'Wave 1 (No Reboot)')}</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="prefillWindowServers('OS_REBOOT')">${v3T('Vlna 2 (OS Reboot)', 'Wave 2 (OS Reboot)')}</button>
          </div>
        </div>
      </div>
      <div id="mwConflictAlert" class="guardrail-box err hidden"></div>
      <div class="field" style="margin-bottom:12px;">
        <label>${v3T('Cílové servery v tomto okně', 'Target Servers in Window')}</label>
        <div class="planner-server-grid">${srvCheckboxes}</div>
      </div>
      <button type="button" class="btn btn-primary" onclick="createMaintWindow()">${v3T('Vytvořit okno & vygenerovat CAB / .ics', 'Create Window & Generate CAB / .ics')}</button>
    </div>
    <hr style="border:none;border-top:1px solid var(--border);margin:18px 0;" />
    <h3 style="margin:0 0 10px;font-size:14px;">${v3T('Naplánovaná servisní okna', 'Scheduled Maintenance Windows')} (${windows.length})</h3>
    <div>${winCards || `<div class="muted">${v3T('Zatím žádná naplánovaná okna.', 'No maintenance windows scheduled yet.')}</div>`}</div>
  `;
}

function prefillWindowServers(mode) {
  document.querySelectorAll('.mw-srv-cb').forEach(cb => {
    const rt = cb.getAttribute('data-restart');
    if (mode === 'NO_REBOOT') cb.checked = (rt === 'NONE' || rt === 'APP_RESTART');
    else cb.checked = (rt === 'OS_REBOOT' || rt === 'OS_REBOOT_POSSIBLE');
  });
  checkLivePlannerConflicts();
}

function checkLivePlannerConflicts() {
  const alertEl = document.getElementById('mwConflictAlert');
  if (!alertEl) return;
  const byCluster = {};
  document.querySelectorAll('.mw-srv-cb:checked').forEach(cb => {
    const clu = (cb.getAttribute('data-cluster') || '').trim();
    if (clu) {
      byCluster[clu] = byCluster[clu] || [];
      byCluster[clu].push(cb.value);
    }
  });
  const conflicts = Object.entries(byCluster)
    .filter(([, hosts]) => hosts.length > 1)
    .map(([clu, hosts]) => `HA/Cluster '${clu}': ${hosts.join(', ')}`);
  if (conflicts.length) {
    alertEl.textContent = `⚠ ${v3T('Varování kolize HA/Cluster nodů ve stejném okně', 'HA/Cluster anti-affinity conflict')}: ${conflicts.join(' | ')}`;
    alertEl.classList.remove('hidden');
  } else {
    alertEl.classList.add('hidden');
  }
}

async function createMaintWindow() {
  if (!analysisData || !analysisData.campaign) return;
  const servers = Array.from(document.querySelectorAll('.mw-srv-cb:checked')).map(cb => cb.value);
  if (!servers.length) {
    showError(v3T('Vyber alespoň jeden server do servisního okna.', 'Select at least one server for the maintenance window.'));
    return;
  }
  const payload = {
    campaign_id: analysisData.campaign.id,
    title: document.getElementById('mwTitle').value.trim() || 'Maintenance Window',
    environment: document.getElementById('mwEnv').value,
    start_at: document.getElementById('mwStart').value,
    end_at: document.getElementById('mwEnd').value,
    servers,
    owner: document.getElementById('mwOwner').value.trim(),
  };
  try {
    const res = await fetch('/api/windows', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Failed');
    showToast(v3T('Servisní okno uloženo!', 'Maintenance window created!'));
    renderPlannerView();
  } catch (err) {
    showError(err.message);
  }
}

async function deleteMaintWindow(winId) {
  await fetch(`/api/windows/${encodeURIComponent(winId)}`, { method: 'DELETE' });
  renderPlannerView();
}

/* --------------------------------------------------------------------------
   5. History & Offline KEV/EPSS Threat Intel Tab
   -------------------------------------------------------------------------- */
async function renderHistoryTab(campaigns, scans) {
  const intelBox = document.getElementById('intelStatusBox');
  if (intelBox) {
    try {
      const iRes = await fetch('/api/intel/status');
      const st = await iRes.json();
      intelBox.innerHTML = `
        <strong>Offline KEV &amp; EPSS Katalog:</strong>
        ${st.total_cves} CVEs (${st.kev_count} CISA KEV) • ${v3T('Aktualizováno', 'Updated')}: <code>${esc(st.updated || 'built-in')}</code>
      `;
    } catch (_) {}
  }

  const tbl = document.getElementById('historyScansTable');
  if (!tbl) return;
  if (!scans || !scans.length) {
    tbl.innerHTML = `<div class="muted">${v3T('Zatím žádné uložené skeny v SQLite.', 'No saved scans in SQLite yet.')}</div>`;
    return;
  }
  tbl.innerHTML = `
    <table>
      <thead><tr>
        <th>${v3T('Zákazník / Kampaň', 'Customer / Campaign')}</th>
        <th>${v3T('Soubor', 'Filename')}</th>
        <th>${v3T('Datum (UTC)', 'Date (UTC)')}</th>
        <th>${v3T('Servery / Nálezy', 'Servers / Findings')}</th>
        <th>Risk Score</th>
        <th></th>
      </tr></thead>
      <tbody>
        ${scans.map(s => `
          <tr>
            <td><strong>${esc(s.customer)}</strong><div class="muted" style="font-size:11px;">${esc(s.campaign_name)}</div></td>
            <td style="font-family:monospace;">${esc(s.filename)}</td>
            <td style="font-family:monospace;font-size:11.5px;">${esc((s.scanned_at || '').slice(0, 19).replace('T', ' '))}</td>
            <td>${s.total_servers} / ${s.total_findings}</td>
            <td style="font-family:monospace;font-weight:700;">${s.risk_score}</td>
            <td style="text-align:right;">
              <button type="button" class="btn btn-primary btn-sm" onclick="resumeSavedScan('${esc(s.id)}')">${v3T('Načíst kampaň', 'Load Scan')}</button>
            </td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

async function uploadThreatIntelFile(inputEl) {
  if (!inputEl.files || !inputEl.files.length) return;
  const fd = new FormData();
  fd.append('file', inputEl.files[0]);
  try {
    const res = await fetch('/api/intel/import', { method: 'POST', body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Import failed');
    showToast(v3T(`Importováno ${data.imported} CVE záznamů do offline KEV/EPSS katalogu!`, `Imported ${data.imported} CVEs into offline KEV/EPSS catalog!`));
    loadRecentScansBanner();
    if (currentJobId) runAnalysis(true);
  } catch (err) {
    showError(err.message);
  } finally {
    inputEl.value = '';
  }
}

async function clearAutoLearnedRules() {
  const res = await fetch('/api/rules/auto/clear', { method: 'DELETE' });
  if (res.ok) {
    const data = await res.json();
    showToast(v3T(`Smazáno ${data.removed} auto-naučených pravidel.`, `Removed ${data.removed} auto-learned rules.`));
    loadRules();
  }
}

async function liveAuditRuleScript(scriptText, targetBoxId) {
  const box = document.getElementById(targetBoxId);
  if (!box) return;
  if (!scriptText || !scriptText.trim()) { box.classList.add('hidden'); return; }
  try {
    const res = await fetch('/api/rules/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ script: scriptText }),
    });
    const audit = await res.json();
    box.classList.remove('hidden', 'ok', 'warn', 'err');
    if (!audit.safe) {
      box.classList.add('err');
      box.textContent = '⛔ Guardrail BLOCK: ' + audit.errors.join(' | ');
    } else if (audit.warnings && audit.warnings.length) {
      box.classList.add('warn');
      box.textContent = '⚠ Guardrail Warning: ' + audit.warnings.join(' | ');
    } else {
      box.classList.add('ok');
      box.textContent = v3T('✓ Bezpečnostní guardrail: Skript je čistý.', '✓ Security Guardrail: Script passed checks.');
    }
  } catch (_) {}
}

document.addEventListener('DOMContentLoaded', () => {
  loadRecentScansBanner();
});
