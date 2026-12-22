const TRASH_ICON = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';
const COLORS = {critical:'#ff5d6c', high:'#ff9f43', medium:'#f7d046', low:'#58d68d', accent:'#4cc2ff'};
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const charts = {};
let lastUbaData = null;

function renderUbaTables() {
  if (!lastUbaData) return;
  const q = ($('#ubaSearch')?.value || '').trim().toLowerCase();
  const tf = $('#ubaTypeFilter')?.value || 'all';
  const sf = $('#ubaStatusFilter')?.value || '';
  const stBadge = st => st === 'NORMAL' ? 'low' : (st === 'UNUSUAL' ? 'high' : 'medium');
  const stLabel = st => st === 'NORMAL' ? 'Normal' : (st === 'UNUSUAL' ? 'Unusual' : 'Learning Behaviour');

  let emps = lastUbaData.employees || [];
  if (q) emps = emps.filter(p => p.employee_name.toLowerCase().includes(q) || p.employee_id.toLowerCase().includes(q));
  const effStatus = p => {
    if (tf === 'login') return p.status;
    if (tf === 'file') return p.fileStatus || 'NORMAL';
    if (p.status === 'UNUSUAL' || p.fileStatus === 'UNUSUAL') return 'UNUSUAL';
    if (p.status === 'LEARNING' && (p.fileStatus || 'LEARNING') === 'LEARNING') return 'LEARNING';
    return 'NORMAL';
  };
  if (sf) {
    emps = emps.filter(p => effStatus(p) === sf);
  }

  const totalMon = emps.length;
  const normCnt = emps.filter(p => effStatus(p) === 'NORMAL').length;
  const unusCnt = emps.filter(p => effStatus(p) === 'UNUSUAL').length;
  const learnCnt = emps.filter(p => effStatus(p) === 'LEARNING').length;
  $('#ubaSummary').innerHTML = [
    ['Total Monitored Employees', totalMon, 'var(--text)'],
    ['Normal Employees', normCnt, 'var(--low)'],
    ['Unusual Behaviour', unusCnt, 'var(--high)'],
    ['Learning Behaviour', learnCnt, 'var(--accent)'],
  ].map(([l, v, c]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${c}">${v}</div></div>`).join('');

  let html = '';
  if (tf === 'all' || tf === 'login') {
    html += `<h4 style="margin:6px 0 8px">Login Behaviour (09:00 AM – 05:00 PM)</h4>
      <table style="margin-bottom:16px">
        <tr><th>Employee</th><th>Status</th><th>Login Time</th><th>Avg Login Time</th><th>View</th></tr>
        ${emps.map(p => {
          const normWin = `${p.normalStartTime || '09:00 AM'} – ${p.normalEndTime || '05:00 PM'}`;
          return `<tr>
            <td><b>${esc(p.employee_name)}</b> <span class="muted small">(${esc(p.employee_id)})</span></td>
            <td><span class="sev ${stBadge(p.status)}">${esc(stLabel(p.status))}</span></td>
            <td>${esc(p.loginTime || '—')}</td>
            <td>${esc(normWin)}</td>
            <td><button class="btn small" onclick="viewUserBehaviour('${esc(p.employee_id)}')">View</button></td>
          </tr>`;
        }).join('') || '<tr><td colspan="5" class="empty">No matching employees.</td></tr>'}
      </table>`;
  }
  if (tf === 'all' || tf === 'file') {
    html += `<h4 style="margin:6px 0 8px">File Access Behaviour (Max 5 Files / Day)</h4>
      <table>
        <tr><th>Employee</th><th>File Status</th><th>Files Accessed</th><th>Daily Limit</th><th>Downloads</th><th>View</th></tr>
        ${emps.map(p => {
          const fst = p.fileStatus || 'NORMAL';
          return `<tr>
            <td><b>${esc(p.employee_name)}</b> <span class="muted small">(${esc(p.employee_id)})</span></td>
            <td><span class="sev ${stBadge(fst)}">${esc(stLabel(fst))}</span></td>
            <td>${p.filesToday ?? 0}</td>
            <td>Max ${p.maxDailyFiles ?? 5} / day</td>
            <td>${p.downloadsToday ?? 0}</td>
            <td><button class="btn small" onclick="viewUserBehaviour('${esc(p.employee_id)}')">View</button></td>
          </tr>`;
        }).join('') || '<tr><td colspan="6" class="empty">No matching employees.</td></tr>'}
      </table>`;
  }
  $('#userGrid').innerHTML = html;
}
function fmt12(v) {
  if (!v || v === '—') return v || '—';
  const s = String(v).trim().replace('T', ' ');
  const m = s.match(/^(\d{4}-\d{2}-\d{2}\s+)?(\d{2}):(\d{2})(?::(\d{2}))?/);
  if (!m) return s;
  let h = parseInt(m[2], 10);
  const ap = h >= 12 ? 'PM' : 'AM';
  h = h % 12 || 12;
  const hh = String(h).padStart(2, '0');
  const sec = m[4] ? `:${m[4]}` : '';
  return `${m[1] || ''}${hh}:${m[3]}${sec} ${ap}`;
}
function fmtHr12(h) {
  const n = Number(h);
  if (Number.isNaN(n)) return '—';
  return `${String(n % 12 || 12).padStart(2, '0')}:00 ${n >= 12 ? 'PM' : 'AM'}`;
}

async function api(url, opts) {
  const o = Object.assign({}, opts || {});
  o.headers = Object.assign({'X-Portal': 'admin'}, o.headers || {});
  const r = await fetch(url, o);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) location.href = '/admin/login';
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.style.display = 'block'; setTimeout(() => t.style.display = 'none', 3500); }
function post(url, body) { return api(url, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body || {})}); }
function chart(id, cfg) {
  if (charts[id]) charts[id].destroy();
  const realData = (cfg.data?.datasets || []).map(ds => [...(ds.data || [])]);
  const hasReal = realData.some(arr => arr.some(v => Number(v) > 0));
  if (hasReal && cfg.options?.animation !== false) {
    (cfg.data.datasets || []).forEach(ds => { ds.data = (ds.data || []).map(() => 0); });
  }
  const ch = new Chart($('#' + id), cfg);
  charts[id] = ch;
  if (hasReal && cfg.options?.animation !== false) {
    requestAnimationFrame(() => {
      if (charts[id] !== ch) return;
      realData.forEach((arr, i) => { if (ch.data.datasets[i]) ch.data.datasets[i].data = arr; });
      ch.update();
    });
  }
}
Chart.defaults.color = '#8a99b3'; Chart.defaults.borderColor = '#2a3750';

// ---------------------------------------------------------------- tabs
function staggerTab(sec) {
  if (!sec || sec.id === 'tab-overview') return;
  sec.querySelectorAll('.cards .card').forEach((el, i) => el.style.setProperty('--i', i));
  sec.querySelectorAll('table tr:not(:first-child), .item').forEach((el, i) => el.style.setProperty('--i', Math.min(i, 15)));
}

document.querySelectorAll('#tabs button').forEach(b => b.onclick = async () => {
  const tab = b.dataset.tab;
  if (b.classList.contains('active')) return;
  document.querySelectorAll('#tabs button, .tab').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  const sec = $('#tab-' + tab);
  sec.classList.add('active');

  if (tab === 'overview') {
    await loaders.overview();
    return;
  }

  sec.classList.add('is-loading');
  let sp = sec.querySelector('.tab-spinner');
  if (!sp) {
    sp = document.createElement('div');
    sp.className = 'tab-spinner';
    sp.innerHTML = '<span class="spin"></span>';
    sec.prepend(sp);
  }
  try {
    await loaders[tab]();
  } finally {
    sp.remove();
    sec.classList.remove('is-loading');
    staggerTab(sec);
  }
});

// ------------------------------------------------------------ rendering
function alertCard(a) {
  const maxImp = Math.max(...a.reasons.map(r => r.impact), 0.001);
  const reasons = a.reasons.map(r => `<li><div class="bar" style="width:${Math.max(6, r.impact / maxImp * 90)}px"></div>${esc(r.text)}</li>`).join('');
  return `<div class="item ${esc(a.risk_level)}">
    <div class="head"><div><span class="sev ${esc(a.risk_level)}">${esc(a.risk_level)}</span>
      <b>&nbsp;${esc(a.predicted_type.replace(/_/g, ' '))}</b> &middot; ${esc(a.user)}</div>
      <div class="risk" style="color:${COLORS[a.risk_level]}">${a.risk_score}</div></div>
    <div class="meta">${esc(fmt12(a.timestamp))} &middot; ${esc(a.service)}:${esc(a.action)} &middot; ${esc(a.source_ip)} (${esc(a.country)})
      &middot; confidence ${(a.threat_probability * 100).toFixed(0)}% &middot; anomaly ${a.anomaly_score}</div>
    <div class="muted small">Why was this flagged? (SHAP contribution)</div>
    <ul class="reasons">${reasons}</ul>
    <div class="rec"><b>Recommended:</b> ${esc(a.recommendation)}</div></div>`;
}

let clPage = 1;

const loaders = {
  async cloud_logs(page = clPage) {
    clPage = page;
    const q = new URLSearchParams({page: clPage, per_page: 15});
    if ($('#clSearch').value.trim()) q.set('q', $('#clSearch').value.trim());
    if ($('#clEmployee').value) q.set('employee_id', $('#clEmployee').value);
    if ($('#clType').value) q.set('activity_type', $('#clType').value);
    if ($('#clDate').value) q.set('date', $('#clDate').value);
    if ($('#clStatus').value) q.set('status', $('#clStatus').value);
    const d = await api('/api/cloud-logs?' + q);
    if ($('#clEmployee').options.length === 1 && d.employees) {
      d.employees.forEach(e => $('#clEmployee').add(new Option(`${e.name} (${e.employee_id})`, e.employee_id)));
    }
    const s = d.summary;
    $('#clSummary').innerHTML = [
      ['Total Activity Logs', s.total_logs ?? d.pagination?.total ?? d.logs.length, 'var(--text)'],
      ['Successful Logins', s.login_success, 'var(--low)'],
      ['Failed Login Attempts', s.failed_login_total, 'var(--high)'],
      ['File Access Activities', s.file_access_total, 'var(--accent)'],
      ['Unauthorized Access', s.unauthorized_total, 'var(--critical)'],
    ].map(([l, v, col]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${col}">${v}</div></div>`).join('');

    const badge = st => st === 'SUCCESS' ? 'low' : (st === 'FAILED' ? 'high' : 'critical');
    $('#clTable').innerHTML = `<table>
      <tr><th>Employee Name</th><th>Employee ID</th><th>Activity Type</th><th>Date &amp; Time</th><th>IP Address</th><th>Status</th><th>View</th></tr>
      ${d.logs.map(x => `<tr>
        <td><b>${esc(x.employee_name)}</b></td>
        <td>${esc(x.employee_id)}</td>
        <td><span class="pill">${esc(x.activity_type)}</span></td>
        <td>${esc(x.date)} ${esc(fmt12(x.time))}</td>
        <td>${esc(x.ip_address)}</td>
        <td><span class="sev ${badge(x.status)}">${esc(x.status)}</span></td>
        <td>
          <button class="btn small" onclick='viewLogDetails(${JSON.stringify(x)})'>Details</button>
          <button class="btn small bad" title="Delete" aria-label="Delete" onclick="deleteCloudLog('${esc(x.log_id)}')">${TRASH_ICON}</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty">No matching cloud activity logs.</td></tr>'}
    </table>`;
    const p = d.pagination;
    $('#clPager').innerHTML = `<span class="muted small">Showing page ${p.page} of ${p.total_pages} (${p.total} logs)</span>
      <div style="display:flex;gap:8px">
        <button class="btn small" ${p.page <= 1 ? 'disabled' : ''} onclick="loaders.cloud_logs(${p.page - 1})">Prev</button>
        <button class="btn small" ${p.page >= p.total_pages ? 'disabled' : ''} onclick="loaders.cloud_logs(${p.page + 1})">Next</button>
      </div>`;
  },
  async employees() {
    const q = new URLSearchParams({q: $('#empSearch').value, status: $('#empFilter').value});
    const list = await api('/api/employees?' + q);
    $('#empTable').innerHTML = `<table>
      <tr><th>ID</th><th>Name</th><th>Email</th><th>Username</th><th>Status</th><th>Account</th><th>Actions</th></tr>
      ${list.map(e => `<tr>
        <td>${esc(e.employee_id)}</td><td><b>${esc(e.name)}</b></td><td>${esc(e.email)}</td><td>${esc(e.username)}</td>
        <td>${e.online_status === 'ONLINE' ? '<span class="badge-on">ONLINE</span>' : '<span class="badge-off">OFFLINE</span>'}</td>
        <td>${e.is_active ? '<span class="sev low">active</span>' : '<span class="sev critical">inactive</span>'}</td>
        <td style="display:flex;gap:6px;flex-wrap:wrap">
          <button class="btn small" onclick='openEdit(${JSON.stringify(e)})'>Edit</button>
          <button class="btn small ${e.is_active ? 'bad' : 'ok'}" onclick="toggleEmp('${esc(e.employee_id)}', ${!e.is_active})">${e.is_active ? 'Deactivate' : 'Activate'}</button>
          <button class="btn small bad" title="Delete" aria-label="Delete" onclick="deleteEmp('${esc(e.employee_id)}')">${TRASH_ICON}</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty">No matching employees.</td></tr>'}
    </table>`;
  },
  async overview() {
    const seq = (window._ovSeq = (window._ovSeq || 0) + 1);
    const s = await api('/api/summary');
    if (seq !== window._ovSeq) return;
    ['chDaily', 'chLevels', 'chTypes', 'chUbaPosture'].forEach(id => {
      if (charts[id]) { charts[id].destroy(); delete charts[id]; }
    });
    const kp = [
      ['Cloud Activity Logs', s.total_logs, `${s.unauthorized_attempts} unauthorized`, 'var(--accent)'],
      ['Active Threat Alerts', s.active_threats, `${s.resolved_threats} resolved`, s.active_threats > 0 ? 'var(--critical)' : 'var(--low)'],
      ['User Behaviour', `${s.unusual_users} Unusual`, `of ${s.monitored_users} monitored`, s.unusual_users > 0 ? 'var(--high)' : 'var(--low)'],
      ['Cloud Posture Score', `${s.posture_score}/100`, `${s.open_findings} open findings`, s.posture_score >= 70 ? 'var(--low)' : 'var(--high)'],
      ['Average Risk Score', `${s.avg_risk}/100`, `${s.critical_high_risks} high/critical`, s.avg_risk >= 50 ? 'var(--critical)' : 'var(--medium)'],
      ['Employees Online', `${s.online_employees}/${s.total_employees}`, 'active sessions', 'var(--low)'],
    ];
    $('#kpis').innerHTML = kp.map(([l, v, sub, col]) => `
      <div class="card kpi-card" style="border-top:3px solid ${col}">
        <div class="l">${l}</div>
        <div class="v" style="color:${col}">${v}</div>
        <div class="muted small" style="margin-top:4px">${sub}</div>
      </div>`).join('');

    chart('chDaily', {
      type: 'bar',
      data: {
        labels: s.daily.map(d => d.date.slice(5)),
        datasets: [
          { label: 'Total Logs', data: s.daily.map(d => d.events), backgroundColor: 'rgba(76, 194, 255, 0.78)', borderColor: COLORS.accent, borderWidth: 1, borderRadius: 6 },
          { label: 'Failed / Denied', data: s.daily.map(d => d.failures), backgroundColor: 'rgba(255, 93, 108, 0.85)', borderColor: COLORS.critical, borderWidth: 1, borderRadius: 6 },
        ],
      },
      options: {
        animation: { duration: 1500, easing: 'easeInOutQuart' },
        scales: { x: { grid: { display: false } }, y: { beginAtZero: true } },
      },
    });

    const lv = ['Critical', 'High', 'Medium', 'Low'];
    const lvCol = [COLORS.critical, COLORS.high, COLORS.medium, COLORS.low];
    chart('chLevels', {
      type: 'doughnut',
      data: { labels: lv, datasets: [{ data: lv.map(l => s.risk_dist[l] || 0), backgroundColor: lvCol, hoverOffset: 8 }] },
      options: { animation: { duration: 1500, easing: 'easeInOutQuart', animateRotate: true, animateScale: true } },
    });

    const t = Object.entries(s.types || {});
    chart('chTypes', {
      type: 'bar',
      data: { labels: t.length ? t.map(x => x[0]) : ['None'], datasets: [{ data: t.length ? t.map(x => x[1]) : [0], backgroundColor: COLORS.high, borderRadius: 6 }] },
      options: {
        animation: { duration: 1500, easing: 'easeInOutQuart' },
        indexAxis: 'y',
        plugins: { legend: { display: false } },
      },
    });

    chart('chUbaPosture', {
      type: 'bar',
      data: {
        labels: ['Normal Users', 'Unusual Users', 'Learning Users', 'Fixed Configs', 'Open Configs'],
        datasets: [{ data: [s.normal_users, s.unusual_users, s.learning_users, s.fixed_findings, s.open_findings], backgroundColor: [COLORS.low, COLORS.high, COLORS.accent, COLORS.low, COLORS.critical], borderRadius: 6 }],
      },
      options: {
        animation: { duration: 1500, easing: 'easeInOutQuart' },
        plugins: { legend: { display: false } },
      },
    });
  },
  async risk() {
    const q = new URLSearchParams();
    if ($('#rxLevel').value) q.set('level', $('#rxLevel').value);
    if ($('#rxCategory').value) q.set('category', $('#rxCategory').value);
    if ($('#rxEmployee').value.trim()) q.set('employee', $('#rxEmployee').value.trim());
    if ($('#rxResource').value.trim()) q.set('resource', $('#rxResource').value.trim());
    if ($('#rxFrom').value) q.set('from_date', $('#rxFrom').value);
    if ($('#rxTo').value) q.set('to_date', $('#rxTo').value);
    const d = await api('/api/risk-assessments?' + q);
    if ($('#rxCategory').options.length === 1 && d.categories) {
      d.categories.forEach(c => $('#rxCategory').add(new Option(c, c)));
    }
    const s = d.summary;
    $('#rxSummary').innerHTML = [
      ['Total Assessed', s.total, 'var(--text)'],
      ['Critical Risk', s.critical, 'var(--critical)'],
      ['High Risk', s.high, 'var(--high)'],
      ['Medium Risk', s.medium, 'var(--medium)'],
      ['Low Risk', s.low, 'var(--low)'],
      ['Average Risk Score', s.avg_score + '/100', 'var(--accent)'],
    ].map(([l, v, c]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${c}">${v}</div></div>`).join('');

    const lvCls = v => (v || 'low').toLowerCase();
    $('#rxTable').innerHTML = `<table>
      <tr><th>Employee</th><th>Threat Category</th><th>Resource</th><th>Risk Score</th><th>Risk Level</th><th>Assessed At</th><th>Explain</th></tr>
      ${d.assessments.map(r => `<tr>
        <td><b>${esc(r.employee_name)}</b> <span class="muted small">(${esc(r.employee_id)})</span></td>
        <td>${esc(r.threat_category)}</td>
        <td class="small">${esc(r.resource)}</td>
        <td><b>${r.risk_score}</b>/100</td>
        <td><span class="sev ${lvCls(r.risk_level)}">${esc(r.risk_level)}</span></td>
        <td class="small">${esc(fmt12(r.assessed_at))}</td>
        <td>
          <button class="btn small primary" onclick="viewRiskDetail('${esc(r.assessment_id)}')">Explain</button>
          <button class="btn small bad" title="Delete" aria-label="Delete" onclick="deleteRiskAssessment('${esc(r.assessment_id)}')">${TRASH_ICON}</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty">No risk assessments match the filter.</td></tr>'}
    </table>`;
  },
  async alerts() {
    const q = new URLSearchParams();
    if ($('#taSearch').value.trim()) q.set('q', $('#taSearch').value.trim());
    if ($('#taSeverity').value) q.set('severity', $('#taSeverity').value);
    if ($('#taStatus').value) q.set('status', $('#taStatus').value);
    const d = await api('/api/threat-alerts?' + q);
    const s = d.summary;
    $('#taSummary').innerHTML = [
      ['Total Threats', s.total, 'var(--text)'],
      ['Critical Threats', s.critical, 'var(--critical)'],
      ['High Risk Threats', s.high, 'var(--high)'],
      ['Medium Risk Threats', s.medium, 'var(--medium)'],
      ['Active Threats', s.active, 'var(--critical)'],
      ['Resolved Threats', s.resolved, 'var(--low)'],
    ].map(([l, v, c]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${c}">${v}</div></div>`).join('');

    const statusFilter = $('#taStatus').value;
    const rows = statusFilter ? d.alerts : d.alerts.filter(a => a.status !== 'RESOLVED');
    window._taAlertsById = Object.fromEntries(rows.map(a => [a.alert_id, a]));
    const sevCls = v => (v || 'medium').toLowerCase();
    $('#alertList').innerHTML = `<table>
      <tr><th>Threat Type</th><th>Employee</th><th>IP Address</th><th>Detected At</th><th>Risk Level</th><th>Actions</th></tr>
      ${rows.map(a => `<tr style="cursor:pointer" onclick="viewAlertDetails(window._taAlertsById['${esc(a.alert_id)}'])">
        <td><b>${esc(a.threatType)}</b></td>
        <td>${esc(a.employeeName)} <span class="muted small">(${esc(a.userId)})</span></td>
        <td>${esc(a.ipAddress)}</td>
        <td class="small">${esc(fmt12(a.detectedAt))}</td>
        <td><span class="sev ${sevCls(a.severity)}">${esc(a.severity)}</span></td>
        <td>
          <div style="display:flex;gap:6px;align-items:center">
            ${a.status !== 'RESOLVED'
              ? `<button class="btn small ok" onclick="event.stopPropagation();alertAction('${esc(a.alert_id)}','resolve')">Resolve</button>`
              : '<span class="pill">Resolved</span>'}
            <button class="btn small bad" title="Delete" aria-label="Delete" onclick="event.stopPropagation();deleteThreatAlert('${esc(a.alert_id)}')">${TRASH_ICON}</button>
          </div>
        </td>
      </tr>`).join('') || '<tr><td colspan="6" class="empty">No threat alerts found.</td></tr>'}
    </table>`;
  },
  async live_alerts() {
    const q = new URLSearchParams();
    if ($('#laSearch').value.trim()) q.set('q', $('#laSearch').value.trim());
    if ($('#laStatus').value) q.set('status', $('#laStatus').value);
    const d = await api('/api/threat-alerts?' + q);
    let rows = (d.alerts || []).filter(a => a.source !== 'ml_dataset');
    const cat = $('#laCategory').value;
    if (cat) rows = rows.filter(a => a.threatType === cat);
    const activeCnt = rows.filter(a => a.status === 'ACTIVE').length;
    const resolvedCnt = rows.filter(a => a.status === 'RESOLVED').length;
    const failCnt = rows.filter(a => (a.threatType || '').includes('Failed') || a.threatType === 'Unauthorized Access').length;
    const ubaCnt = rows.filter(a => (a.threatType || '').includes('Outside') || (a.threatType || '').includes('Anomaly') || (a.threatType || '').includes('Limit')).length;
    $('#laSummary').innerHTML = [
      ['Total Alerts', rows.length, 'var(--text)'],
      ['Active Alerts', activeCnt, 'var(--critical)'],
      ['Failed / Unauthorized', failCnt, 'var(--high)'],
      ['Hours / File Anomalies', ubaCnt, 'var(--medium)'],
      ['Resolved', resolvedCnt, 'var(--low)'],
    ].map(([l, v, c]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${c}">${v}</div></div>`).join('');

    window._laAlertsById = Object.fromEntries(rows.map(a => [a.alert_id, a]));
    const sevCls = v => (v || 'medium').toLowerCase();
    $('#liveAlertList').innerHTML = rows.length ? `<table>
      <tr><th>Alert Type</th><th>Employee</th><th>Details</th><th>IP</th><th>Detected At</th><th>Risk</th><th>Status</th><th>Actions</th></tr>
      ${rows.map(a => `<tr style="cursor:pointer" onclick="viewAlertDetails(window._laAlertsById['${esc(a.alert_id)}'])">
        <td><b>${esc(a.threatType)}</b></td>
        <td>${esc(a.employeeName)} <span class="muted small">(${esc(a.userId)})</span></td>
        <td class="small">${esc(a.description)}</td>
        <td>${esc(a.ipAddress || '—')}</td>
        <td class="small">${esc(fmt12(a.detectedAt))}</td>
        <td><span class="sev ${sevCls(a.severity)}">${esc(a.severity)}</span></td>
        <td><span class="sev ${a.status === 'RESOLVED' ? 'low' : 'high'}">${esc(a.status)}</span></td>
        <td style="white-space:nowrap">
          ${a.status !== 'RESOLVED' ? `<button class="btn small ok" onclick="event.stopPropagation();alertAction('${esc(a.alert_id)}','resolve')">Resolve</button>` : ''}
          <button class="btn small bad" title="Delete alert" onclick="event.stopPropagation();deleteLiveAlert('${esc(a.alert_id)}')">&#128465;</button>
        </td>
      </tr>`).join('')}
    </table>` : '<div class="muted" style="padding:14px">No security alerts recorded yet.</div>';
  },
  async users() {
    try {
      const d = await api('/api/users');
      lastUbaData = d;
      renderUbaTables();
    } catch (e) {
      $('#userGrid').innerHTML = `<div class="err">Failed to load behaviour analytics: ${esc(e.message)}</div>`;
    }
  },
  async config() {
    const r = await api('/api/misconfig');
    const open = r.findings.filter(f => f.status === 'open');
    $('#postureCards').innerHTML = `<div class="card"><div class="l">Posture score</div><div class="v">${r.posture_score}/100</div></div>
      <div class="card"><div class="l">Open findings</div><div class="v">${open.length}</div></div>
      <div class="card"><div class="l">Fixed</div><div class="v">${r.findings.length - open.length}</div></div>`;
    $('#findingList').innerHTML = `<table style="table-layout:fixed;width:100%">
      <colgroup>
        <col style="width:24%">
        <col style="width:16%">
        <col style="width:8%">
        <col style="width:28%">
        <col style="width:11%">
        <col style="width:13%">
      </colgroup>
      <tr><th>Finding</th><th>Resource</th><th>Events</th><th>Recommendation</th><th>Risk</th><th>Actions</th></tr>
      ${r.findings.map(f => {
        let act = '';
        if (f.status !== 'open') act = '<span class="pill">fixed</span>';
        else if (f.auto_fixable) act = `<button class="btn small ok" onclick="fixFinding('${esc(f.finding_id)}')">Apply Fix</button>`;
        else act = '<span class="muted small">Manual fix</span>';
        return `<tr style="${f.status !== 'open' ? 'opacity:.55' : ''}">
          <td><b>${esc(f.title)}</b><div class="muted small">${esc(f.detail)}</div></td>
          <td class="small" style="word-break:break-word">${esc(f.resource)}</td>
          <td><span class="pill">${f.related_events ?? 0}</span></td>
          <td class="small">${esc(f.recommendation)}</td>
          <td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td>${act}</td>
        </tr>`;
      }).join('') || '<tr><td colspan="6" class="empty">No misconfiguration findings.</td></tr>'}
    </table>`;
  },
  async reports() {
    const d = await api('/api/reports');
    const s = d.summary;
    $('#repSummary').innerHTML = [
      ['Total Reports', s.total, 'var(--text)'],
      ['Threat Alert Reports', s.alerts_count, 'var(--high)'],
      ['User Behaviour Reports', s.behaviour_count, 'var(--accent)'],
      ['Cloud Log Reports', s.logs_count, 'var(--low)'],
      ['Cloud Config Reports', s.config_count ?? 0, 'var(--medium)'],
    ].map(([l, v, c]) => `<div class="card"><div class="l">${l}</div><div class="v" style="color:${c}">${v}</div></div>`).join('');
    $('#repTable').innerHTML = `<table>
      <tr><th>Report Name</th><th>Module</th><th>File Name</th><th>Format</th><th>Rows</th><th>Generated By</th><th>Date &amp; Time</th><th>Actions</th></tr>
      ${(d.reports || []).map(r => `<tr>
        <td><b>${esc(r.report_name)}</b></td>
        <td><span class="pill">${esc(r.module)}</span></td>
        <td class="small">${esc(r.file_name)}</td>
        <td><span class="sev low">${esc(r.format || 'XLSX')}</span></td>
        <td>${r.rows_count ?? 0}</td>
        <td class="small">${esc(r.generated_by)}</td>
        <td class="small">${esc(r.date)} ${esc(fmt12(r.time))}</td>
        <td>
          <div style="display:flex;gap:6px;align-items:center">
            <a class="btn small ok" href="${esc(r.download_url)}?redownload=1" download>Download</a>
            <button class="btn small bad" title="Delete" aria-label="Delete" onclick="deleteReport('${esc(r.report_id)}')">${TRASH_ICON}</button>
          </div>
        </td>
      </tr>`).join('') || '<tr><td colspan="8" class="empty">No reports generated yet.</td></tr>'}
    </table>`;
  },
};

// ---------------------------------------------------------------- Employee CRUD actions
function confirmDelete(msg) {
  return new Promise(resolve => {
    const m = $('#confirmDeleteModal');
    $('#confirmDeleteMsg').textContent = msg;
    m.style.display = 'grid';
    const done = val => { m.style.display = 'none'; resolve(val); };
    $('#confirmDeleteCancel').onclick = () => done(false);
    $('#confirmDeleteOk').onclick = () => done(true);
  });
}

async function deleteCloudLog(id) {
  if (!(await confirmDelete('Delete this activity log from database?'))) return;
  try { await api(`/api/cloud-logs/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Log deleted'); loaders.cloud_logs(); } catch (e) { toast(e.message); }
}
async function clearAllCloudLogs() {
  if (!(await confirmDelete('Delete ALL cloud activity logs from database?'))) return;
  try { await api('/api/cloud-logs', { method: 'DELETE' }); toast('All logs cleared'); loaders.cloud_logs(1); } catch (e) { toast(e.message); }
}
async function deleteThreatAlert(id) {
  if (!(await confirmDelete('Delete this threat alert from database?'))) return;
  try { await api(`/api/threat-alerts/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Alert deleted'); loaders.alerts(); } catch (e) { toast(e.message); }
}
async function deleteRiskAssessment(id) {
  if (!(await confirmDelete('Delete this risk assessment from database?'))) return;
  try { await api(`/api/risk-assessments/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Risk assessment deleted'); loaders.risk(); } catch (e) { toast(e.message); }
}
async function generateReport(url) {
  try {
    const r = await fetch(url);
    if (!r.ok) throw new Error('Download failed');
    const blob = await r.blob();
    const cd = r.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename=([^;]+)/i);
    const fname = m ? m[1].replace(/['"]/g, '').trim() : 'cloud_guardian_report.xlsx';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
    toast(`Downloaded ${fname}`);
    if ($('#tab-reports')?.classList.contains('active')) await loaders.reports();
  } catch (e) { toast(e.message); }
}
async function deleteReport(id) {
  if (!(await confirmDelete('Delete this report record from database?'))) return;
  try { await api(`/api/reports/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Report deleted'); loaders.reports(); } catch (e) { toast(e.message); }
}
async function clearAllReports() {
  if (!(await confirmDelete('Delete ALL report records from database?'))) return;
  try { await api('/api/reports', { method: 'DELETE' }); toast('All reports cleared'); loaders.reports(); } catch (e) { toast(e.message); }
}

function openEdit(emp) {
  const f = $('#editEmpForm');
  f.employee_id.value = emp.employee_id;
  $('#editEmpIdLabel').textContent = `(${emp.employee_id})`;
  f.name.value = emp.name; f.email.value = emp.email; f.username.value = emp.username; f.password.value = '';
  $('#editModal').style.display = 'grid';
}

$('#editEmpForm').onsubmit = async e => {
  e.preventDefault();
  const f = e.target;
  try {
    await api(`/api/employees/${encodeURIComponent(f.employee_id.value)}`, {
      method: 'PUT', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({name: f.name.value, email: f.email.value, username: f.username.value, password: f.password.value}),
    });
    $('#editModal').style.display = 'none';
    toast('Employee updated');
    loaders.employees();
  } catch (err) { toast(err.message); }
};

async function toggleEmp(id, active) {
  try {
    await api(`/api/employees/${encodeURIComponent(id)}/status`, {
      method: 'PATCH', headers: {'Content-Type':'application/json'}, body: JSON.stringify({is_active: active}),
    });
    toast(active ? 'Employee activated' : 'Employee deactivated');
    loaders.employees();
  } catch (err) { toast(err.message); }
}

async function deleteEmp(id) {
  if (!(await confirmDelete(`Delete employee ${id}?`))) return;
  try {
    await api(`/api/employees/${encodeURIComponent(id)}`, {method: 'DELETE'});
    toast('Employee deleted');
    loaders.employees();
  } catch (err) { toast(err.message); }
}

$('#empSearch').oninput = $('#empFilter').onchange = () => loaders.employees();
$('#ubaSearch').oninput = $('#ubaTypeFilter').onchange = $('#ubaStatusFilter').onchange = () => renderUbaTables();
$('#clSearch').oninput = $('#clEmployee').onchange = $('#clType').onchange = $('#clDate').onchange = $('#clStatus').onchange = () => loaders.cloud_logs(1);
$('#laSearch').oninput = $('#laCategory').onchange = $('#laStatus').onchange = () => loaders.live_alerts();

async function deleteLiveAlert(id) {
  const ok = await confirmDelete('Delete this alert from the Alerts Center?');
  if (!ok) return;
  await api(`/api/threat-alerts/${encodeURIComponent(id)}`, { method: 'DELETE' });
  toast('Alert deleted');
  loaders.live_alerts();
}

async function clearResolvedLiveAlerts() {
  const ok = await confirmDelete('Delete all resolved alerts from the Alerts Center?');
  if (!ok) return;
  const d = await api('/api/threat-alerts?status=RESOLVED');
  const resolved = (d.alerts || []).filter(a => a.source !== 'ml_dataset');
  await Promise.all(resolved.map(a => api(`/api/threat-alerts/${encodeURIComponent(a.alert_id)}`, { method: 'DELETE' })));
  toast(`Cleared ${resolved.length} resolved alerts`);
  loaders.live_alerts();
}

// ---------------------------------------------------------------- Live Activity & Centered Alert Polling (cross-device / Vercel)
const _seenAlertIds = new Set();
let _alertsPrimed = false;
let _lastLatestLogId = null;
const _POPUP_ALERT_TYPES = new Set([
  'Multiple Failed Logins',
  'Multiple Failed File Access',
  'Unauthorized Access',
  'Login Outside 9:00 AM – 5:00 PM',
  'Activity Time Anomaly',
  'Daily File Limit Exceeded',
  'File Access Anomaly',
  'Download Anomaly',
  'Login Anomaly',
]);

function showCenterAlertModal(a) {
  if (!a || !$('#liveAlertModal')) return;
  $('#liveAlertTitle').textContent = `${a.threatType || 'Security Alert'} [${(a.severity || 'HIGH').toUpperCase()}]`;
  $('#liveAlertMsg').textContent = a.description || 'Suspicious activity detected.';
  $('#liveAlertMeta').textContent = `User: ${a.employeeName || a.userId || 'Unknown'} · IP: ${a.ipAddress || '—'} · Time: ${a.detectedAt || 'Just now'}`;
  $('#liveAlertModal').style.display = 'grid';
  const viewBtn = $('#liveAlertViewBtn');
  if (viewBtn) {
    viewBtn.onclick = () => {
      $('#liveAlertModal').style.display = 'none';
      const btn = document.querySelector('#tabs button[data-tab="live_alerts"]') || document.querySelector('#tabs button[data-tab="alerts"]');
      if (btn) btn.click();
    };
  }
}

function _refreshCurrentActiveTab() {
  const activePanel = document.querySelector('.tab.active');
  if (!activePanel) return;
  const tabName = activePanel.id.replace('tab-', '');
  if (loaders[tabName]) loaders[tabName]();
}

async function refreshAdminData() {
  const btn = $('#adminRefreshBtn');
  if (btn) btn.disabled = true;
  try {
    await _refreshCurrentActiveTab();
    await pollLiveActivityAndAlerts();
    toast('Data refreshed');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function _alertSig(a) {
  return `${a.alert_id || ''}:${a.detectedAt || a.created_at || ''}`;
}

async function pollLiveActivityAndAlerts() {
  try {
    const [alertsRes, logsRes] = await Promise.all([
      api('/api/threat-alerts?status=ACTIVE'),
      api('/api/cloud-logs?page=1&per_page=1'),
    ]);
    const items = alertsRes.alerts || alertsRes.items || [];
    const latestLog = (logsRes.items || [])[0];
    const latestLogId = latestLog ? latestLog.log_id : null;

    let changed = false;
    if (_lastLatestLogId !== null && latestLogId && latestLogId !== _lastLatestLogId) {
      changed = true;
    }
    if (latestLogId) _lastLatestLogId = latestLogId;

    if (!_alertsPrimed) {
      items.forEach(a => { if (a.alert_id) _seenAlertIds.add(_alertSig(a)); });
      _alertsPrimed = true;
    } else {
      const fresh = items.find(a =>
        a.alert_id && !_seenAlertIds.has(_alertSig(a)) && _POPUP_ALERT_TYPES.has(a.threatType)
      );
      items.forEach(a => {
        const sig = _alertSig(a);
        if (a.alert_id && !_seenAlertIds.has(sig)) {
          changed = true;
          _seenAlertIds.add(sig);
        }
      });
      if (fresh) showCenterAlertModal(fresh);
    }

    if (changed) _refreshCurrentActiveTab();
  } catch (_) {}
}
pollLiveActivityAndAlerts();
setInterval(pollLiveActivityAndAlerts, 5000);

// ---------------------------------------------------------------- Socket.IO real-time monitoring (local server only; Vercel uses 5s polling)
const _isLocalHost = location.hostname === 'localhost' || location.hostname === '127.0.0.1';
const socket = _isLocalHost && typeof io === 'function' ? io() : { on: () => {} };
socket.on('employee_status', data => {
  toast(`${data.name} (${data.employee_id}) is now ${data.online_status}`);
  if ($('#tab-employees').classList.contains('active')) loaders.employees();
  if ($('#tab-overview').classList.contains('active')) loaders.overview();
});
socket.on('cloud_log', data => {
  toast(`${data.activity_type}: ${data.employee_name} (${data.status})`);
  if ($('#tab-cloud_logs').classList.contains('active')) loaders.cloud_logs();
  if ($('#tab-users').classList.contains('active')) loaders.users();
  if ($('#tab-overview').classList.contains('active')) loaders.overview();
});
socket.on('behaviour_anomaly', data => {
  toast(`BEHAVIOUR ANOMALY [${data.risk_level}]: ${data.anomaly_type} — ${data.employee_name}`);
  if ($('#tab-users').classList.contains('active')) loaders.users();
  if ($('#tab-overview').classList.contains('active')) loaders.overview();
});
socket.on('threat_alert', data => {
  toast(`THREAT ALERT [${data.severity}]: ${data.threatType} — ${data.employeeName}`);
  const sig = _alertSig(data);
  if (data.alert_id && !_seenAlertIds.has(sig) &&
      _POPUP_ALERT_TYPES.has(data.threatType) && data.status === 'ACTIVE') {
    _seenAlertIds.add(sig);
    showCenterAlertModal(data);
  }
  if ($('#tab-alerts').classList.contains('active')) loaders.alerts();
  if ($('#tab-live_alerts')?.classList.contains('active')) loaders.live_alerts();
  if ($('#tab-overview').classList.contains('active')) loaders.overview();
});
socket.on('risk_assessment', data => {
  if ($('#tab-risk')?.classList.contains('active')) loaders.risk();
  if ($('#tab-overview').classList.contains('active')) loaders.overview();
});
socket.on('report_generated', () => {
  if ($('#tab-reports')?.classList.contains('active')) loaders.reports();
});

function viewRiskDetail(id) {
  window.location.href = `/risk-explain/${encodeURIComponent(id)}`;
}

$('#rxLevel').onchange = $('#rxCategory').onchange = $('#rxEmployee').oninput = $('#rxResource').oninput = $('#rxFrom').onchange = $('#rxTo').onchange = () => loaders.risk();

async function viewUserBehaviour(empId) {
  $('#ubaModalTitle').textContent = `Loading ${empId}...`;
  $('#ubaModalBody').innerHTML = '<div class="muted">Loading employee behaviour analytics...</div>';
  $('#ubaModal').style.display = 'grid';
  try {
    const d = await api(`/api/users/${encodeURIComponent(empId)}`);
    const b = d.baseline;
    const act = d.actual_today || {logins: 0, file_access: 0, downloads: 0, total_events: 0, current_login_time: '—', current_activity_hours: []};
    const lr = b.normal_login_range || [8, 20];
    const normHrs = (b.normal_active_hours || []).map(h => fmtHr12(h)).join(', ') || `${fmtHr12(lr[0])}–${fmtHr12(lr[1])}`;
    const curHrs = (act.current_activity_hours || []).map(h => fmtHr12(h)).join(', ') || 'No activity today';
    const stText = b.status === 'NORMAL' ? 'Normal' : (b.status === 'UNUSUAL' ? 'Unusual' : 'Learning Behaviour');
    $('#ubaModalTitle').textContent = `${b.employee_name} (${b.employee_id}) — ${stText}`;
    $('#ubaModalBody').innerHTML = `
      <div class="cards" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));margin-bottom:12px">
        <div class="card"><div class="l">Normal vs Current Login</div><div class="v" style="font-size:15px">${esc(fmtHr12(b.typical_login_hour))} vs ${esc(fmt12(act.current_login_time))}</div></div>
        <div class="card"><div class="l">Avg vs Actual File Access</div><div class="v" style="font-size:15px">${b.avg_daily_file_access}/day vs ${act.file_access}</div></div>
        <div class="card"><div class="l">Avg vs Actual Downloads</div><div class="v" style="font-size:15px">${b.avg_daily_downloads ?? 0}/day vs ${act.downloads}</div></div>
        <div class="card"><div class="l">Status</div><div class="v" style="font-size:16px">${esc(stText)}</div></div>
      </div>
      <p class="muted small"><b>Normal Working Hours:</b> ${esc(normHrs)}</p>
      <p class="muted small"><b>Current Activity Hours (Today):</b> ${esc(curHrs)}</p>
      <div class="grid2" style="margin-bottom:12px">
        <div class="panel"><h3>Baseline vs Actual (Today)</h3><canvas id="chUbaBaselineVsActual" style="max-height:180px"></canvas></div>
        <div class="panel"><h3>Historical Behaviour Trends</h3><canvas id="chUbaEmpTrend" style="max-height:180px"></canvas></div>
      </div>
      <h4 style="margin:8px 0">Detected Unusual Activities (${d.anomalies.length})</h4>
      <table><tr><th>Type</th><th>Risk</th><th>Reason &amp; Deviation</th><th>Time</th><th>Status</th></tr>
        ${d.anomalies.map(a => `<tr><td>${esc(a.anomaly_type)}</td><td><b>${a.risk_score}</b> (${esc(a.severity)})</td><td class="small"><b>Expected:</b> ${esc(a.expected_behaviour)}<br><b>Actual:</b> ${esc(a.actual_behaviour)}<br><span class="muted">${esc(a.deviation_details)}</span></td><td>${esc(fmt12(a.detected_at))}</td><td>${esc(a.review_status)}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No unusual activities detected.</td></tr>'}
      </table>
      <div class="grid2" style="margin-top:12px">
        <div><h4>Login &amp; Logout History</h4>
          <table><tr><th>Type</th><th>Date &amp; Time</th><th>IP</th><th>Status</th></tr>
            ${d.login_logout_patterns.slice(0, 8).map(l => `<tr><td>${esc(l.activity_type)}</td><td>${esc(l.date)} ${esc(fmt12(l.time))}</td><td>${esc(l.ip_address)}</td><td>${esc(l.status)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No login history</td></tr>'}
          </table></div>
        <div><h4>File Access &amp; Download History</h4>
          <table><tr><th>Type</th><th>Resource</th><th>Time</th><th>Status</th></tr>
            ${[...d.file_access_history, ...(d.download_history || [])].slice(0, 8).map(f => `<tr><td>${esc(f.activity_type)}</td><td>${esc(f.resource || 'File Manager')}</td><td>${esc(f.date)} ${esc(fmt12(f.time))}</td><td>${esc(f.status)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No file access history</td></tr>'}
          </table></div>
      </div>`;
    chart('chUbaBaselineVsActual', {type:'bar', data:{
      labels: ['Logins', 'File Access', 'Downloads', 'Total Events'],
      datasets: [
        {label:'Normal Avg/Day', data: [b.avg_daily_logins, b.avg_daily_file_access, b.avg_daily_downloads ?? 0, b.avg_daily_events], backgroundColor:COLORS.accent},
        {label:'Actual Today', data: [act.logins, act.file_access, act.downloads, act.total_events], backgroundColor:COLORS.high},
      ],
    }});
    chart('chUbaEmpTrend', {type:'line', data:{
      labels: d.daily_stats.map(x => x.date.slice(5)),
      datasets: [
        {label:'File Access', data: d.daily_stats.map(x => x.file_access), borderColor:COLORS.accent, tension:.3},
        {label:'Downloads', data: d.daily_stats.map(x => x.downloads || 0), borderColor:COLORS.medium, tension:.3},
        {label:'Total', data: d.daily_stats.map(x => x.total), borderColor:COLORS.low, tension:.3},
      ],
    }});
  } catch (e) {
    $('#ubaModalBody').innerHTML = `<div class="err">${esc(e.message)}</div>`;
  }
}

async function reviewAnomaly(id) {
  try {
    await post(`/api/users/anomalies/${encodeURIComponent(id)}/review`);
    toast('Behaviour anomaly marked as reviewed');
    loaders.users();
  } catch (e) { toast(e.message); }
}

// ---------------------------------------------------------------- Threat Alert & Log actions
function viewLogDetails(x) {
  $('#alertModalTitle').textContent = `Activity Log (${x.log_id})`;
  $('#alertModalBody').innerHTML = `<table>
    <tr><th>Log ID</th><td>${esc(x.log_id)}</td></tr>
    <tr><th>Employee</th><td>${esc(x.employee_name)} (${esc(x.employee_id)})</td></tr>
    <tr><th>Activity Type</th><td>${esc(x.activity_type)}</td></tr>
    <tr><th>Date &amp; Time</th><td>${esc(x.date)} ${esc(fmt12(x.time))}</td></tr>
    <tr><th>IP Address</th><td>${esc(x.ip_address)}</td></tr>
    <tr><th>Session ID</th><td>${esc(x.session_id || '—')}</td></tr>
    <tr><th>Resource</th><td>${esc(x.resource || '—')}</td></tr>
    <tr><th>Status</th><td>${esc(x.status)}</td></tr>
    <tr><th>Failure Reason</th><td>${esc(x.failure_reason || '—')}</td></tr>
    <tr><th>Details</th><td>${esc(x.details)}</td></tr>
  </table>`;
  $('#alertModal').style.display = 'grid';
}

async function alertAction(id, act) {
  try {
    await post(`/api/threat-alerts/${encodeURIComponent(id)}/${act}`);
    toast(`Alert updated (${act})`);
    if ($('#tab-alerts').classList.contains('active')) loaders.alerts();
  } catch (e) { toast(e.message); }
}

async function blockFromAlert(id, name) {
  if (!confirm(`Block employee account for ${name}? This will immediately deactivate their account and sign them out.`)) return;
  try {
    await post(`/api/threat-alerts/${encodeURIComponent(id)}/block`);
    toast(`Employee ${name} blocked`);
    loaders.alerts();
  } catch (e) { toast(e.message); }
}

async function fixFinding(id) {
  try {
    const r = await post(`/api/misconfig/${encodeURIComponent(id)}/fix`);
    toast(`Fixed ${id} — Posture score: ${r.posture_score}/100`);
    loaders.config();
    loaders.overview();
    loaders.alerts();
  } catch (e) { toast(e.message); }
}

function viewAlertDetails(a) {
  $('#alertModalTitle').textContent = `${a.threatType} (${a.alert_id})`;
  $('#alertModalBody').innerHTML = `<table>
    <tr><th>Employee</th><td>${esc(a.employeeName)} (${esc(a.userId)})</td></tr>
    <tr><th>Severity</th><td>${esc(a.severity)}</td></tr>
    <tr><th>Status</th><td>${esc(a.status)}</td></tr>
    <tr><th>IP Address</th><td>${esc(a.ipAddress)}</td></tr>
    <tr><th>Detected At</th><td>${esc(fmt12(a.detectedAt))}</td></tr>
    <tr><th>Description</th><td>${esc(a.description)}</td></tr>
    <tr><th>Action Taken</th><td>${esc(a.actionTaken || 'None yet')}</td></tr>
  </table>`;
  $('#alertModal').style.display = 'grid';
}

async function viewAlertLogs(id) {
  try {
    const r = await api(`/api/threat-alerts/${encodeURIComponent(id)}/logs`);
    $('#alertModalTitle').textContent = `Related Activity Logs — ${r.alert.employeeName}`;
    $('#alertModalBody').innerHTML = `<table>
      <tr><th>Activity</th><th>Date &amp; Time</th><th>IP</th><th>Status</th><th>Details</th></tr>
      ${r.logs.map(l => `<tr><td>${esc(l.activity_type)}</td><td>${esc(l.date)} ${esc(fmt12(l.time))}</td><td>${esc(l.ip_address)}</td><td>${esc(l.status)}</td><td>${esc(l.details)}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No related activity logs found for this user.</td></tr>'}
    </table>`;
    $('#alertModal').style.display = 'grid';
  } catch (e) { toast(e.message); }
}

// ---------------------------------------------------------------- Cloud Security actions
$('#taSearch').oninput = $('#taSeverity').onchange = $('#taStatus').onchange = () => loaders.alerts();
loaders.overview();
