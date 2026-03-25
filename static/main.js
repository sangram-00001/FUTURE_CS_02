/* main.js — PhishGuard frontend logic */

'use strict';

// ── Tab switching ─────────────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    const target = tab.dataset.tab;
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById(`tab-${target}`).classList.add('active');
  });
});

// ── Drag-and-drop upload ──────────────────────────────────────────────────────
const dropZone  = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const fileChosen = document.getElementById('fileChosen');

dropZone.addEventListener('dragover', e => {
  e.preventDefault();
  dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) { fileInput.files = e.dataTransfer.files; showFileChosen(file.name); }
});
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) showFileChosen(fileInput.files[0].name);
});
function showFileChosen(name) {
  fileChosen.textContent = `📎 ${name}`;
}

// ── Sample emails ─────────────────────────────────────────────────────────────
const SAMPLES = {
  phishing: `From: support@amaz0n-security.com
Subject: URGENT: Your account has been suspended
Date: Mon, 01 Jan 2024 09:00:00 +0000

Dear Valued Customer,

We have detected unusual activity on your Amazon account and have temporarily suspended access. To restore your account, you must verify your identity IMMEDIATELY.

Click here to verify your account now:
http://amaz0n-security-login.tk/verify?user=reset

Failure to verify within 24 hours will result in PERMANENT account suspension and loss of all your data.

Additionally, please update your payment information at:
http://paypal-secure-update.ml/billing

This is an automated security alert. Act now to protect your account.

Security Team
Amazon Customer Service`,

  safe: `From: noreply@github.com
Subject: [GitHub] Your pull request has been merged
Date: Tue, 02 Jan 2024 14:30:00 +0000

Hi there,

Your pull request "Fix navigation bug on mobile" has been reviewed and merged into the main branch by maintainer johndoe.

Pull Request: https://github.com/yourorg/project/pull/142
Repository: yourorg/project
Branch: feature/fix-nav → main
Commits: 3

You can view the changes and the full diff at the link above.

Thanks for contributing!

The GitHub Team
https://github.com`,

  suspicious: `From: billing@micros0ft-support.com
Subject: Your subscription invoice is ready
Date: Wed, 03 Jan 2024 11:00:00 +0000

Dear Customer,

Your Microsoft 365 subscription invoice for January 2024 is now available.

Amount Due: $99.99
Due Date: January 15, 2024

Please review your invoice and update your billing information at:
http://microsoft-billing-update.xyz/invoice

If you have questions, contact our support team.

Microsoft Billing Team`,
};

function loadSample(type) {
  const el = document.getElementById('emailText');
  el.value = SAMPLES[type] || '';
  el.focus();
  // Switch to paste tab
  document.querySelectorAll('.tab')[0].click();
}

// ── Analyze ───────────────────────────────────────────────────────────────────
async function analyzeEmail() {
  const btn     = document.getElementById('analyzeBtn');
  const spinner = document.getElementById('spinner');

  // Determine if file or text
  const activeTab = document.querySelector('.tab.active').dataset.tab;
  let fetchOptions;

  if (activeTab === 'upload' && fileInput.files[0]) {
    const fd = new FormData();
    fd.append('file', fileInput.files[0]);
    fetchOptions = { method: 'POST', body: fd };
  } else {
    const text = document.getElementById('emailText').value.trim();
    if (!text) { showError('Please paste email text or upload a file.'); return; }
    fetchOptions = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    };
  }

  // Show loading
  btn.disabled = true;
  btn.style.opacity = '0.6';
  spinner.style.display = 'flex';
  document.getElementById('emptyState').style.display = 'none';
  document.getElementById('reportContent').style.display = 'none';

  try {
    const res  = await fetch('/api/analyze', fetchOptions);
    const data = await res.json();

    if (data.error) { showError(data.error); return; }
    renderReport(data);
    loadHistory(); // refresh history table
  } catch (err) {
    showError('Connection error: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.style.opacity = '1';
    spinner.style.display = 'none';
  }
}

// ── Render report ─────────────────────────────────────────────────────────────
let currentReport = null;

function renderReport(data) {
  currentReport = data;

  const verdict = data.verdict; // SAFE | SUSPICIOUS | PHISHING
  const score   = data.risk_score;

  // Show container
  document.getElementById('reportContent').style.display = 'block';
  document.getElementById('emptyState').style.display    = 'none';

  // Hero meter
  const maxScore = 12;
  const pct = Math.min(100, Math.round((score / maxScore) * 100));
  document.getElementById('heroMeter').style.width = pct + '%';

  // Verdict banner
  const banner = document.getElementById('verdictBanner');
  banner.className = `verdict-banner ${verdict}`;
  const icons = { SAFE: '✅', SUSPICIOUS: '⚠️', PHISHING: '🚨' };
  document.getElementById('verdictIcon').textContent = icons[verdict] || '?';
  const vv = document.getElementById('verdictValue');
  vv.textContent = verdict;
  vv.className = `verdict-value ${verdict}`;
  document.getElementById('riskNum').textContent = score;

  // Score fill
  const fill = document.getElementById('scoreFill');
  fill.className = `score-fill ${verdict}`;
  fill.style.width = Math.min(100, (score / 12) * 100) + '%';

  // Sender
  document.getElementById('dSender').textContent  = data.sender  || '—';
  document.getElementById('dDomain').textContent  = data.sender_domain || '—';
  document.getElementById('dSubject').textContent = data.subject || '(no subject)';

  // ML
  const ml = data.ml_prediction;
  const mlLabel = document.getElementById('mlLabel');
  mlLabel.textContent = ml.label;
  mlLabel.className   = `ml-label ${ml.label}`;
  const mlFill = document.getElementById('mlBarFill');
  mlFill.style.width  = (ml.probability * 100) + '%';
  mlFill.className    = `ml-bar-fill ${ml.label}`;
  document.getElementById('mlConf').textContent = `${ml.confidence_pct}% confidence`;

  // URLs
  const urlList = document.getElementById('urlList');
  if (data.urls && data.urls.length) {
    urlList.innerHTML = data.urls.map(u => {
      let cls = 'unknown', badge = 'UNKNOWN';
      if (u.trusted) { cls = 'trusted'; badge = 'TRUSTED'; }
      else if (u.vt_malicious) { cls = 'malicious'; badge = 'MALICIOUS'; }
      else if (u.typosquatting || u.suspicious_tld || u.risk_score >= 2) { cls = 'suspicious'; badge = 'SUSPICIOUS'; }
      return `<div class="url-item ${cls}">
        <span class="url-badge ${badge}">${badge}</span>
        <div>
          <div class="url-text">${esc(u.url)}</div>
          ${u.flags && u.flags.length
            ? `<div class="url-flags">${u.flags.map(esc).join(' · ')}</div>`
            : ''}
        </div>
      </div>`;
    }).join('');
  } else {
    urlList.innerHTML = '<span style="color:var(--text-dim);font-size:13px">No URLs detected.</span>';
  }

  // Keywords
  const kwList = document.getElementById('kwList');
  if (data.phishing_keywords && data.phishing_keywords.length) {
    kwList.innerHTML = data.phishing_keywords.map(k =>
      `<span class="kw-tag">${esc(k)}</span>`
    ).join('');
  } else {
    kwList.innerHTML = '<span style="color:var(--safe);font-size:12px;font-family:var(--mono)">None detected ✓</span>';
  }

  // Attachments
  const attList = document.getElementById('attList');
  if (data.attachments && data.attachments.length) {
    attList.innerHTML = data.attachments.map(a =>
      `<div style="font-family:var(--mono);font-size:12px;color:var(--suspicious)">⚠ ${esc(a)}</div>`
    ).join('');
  } else {
    attList.innerHTML = '<span style="color:var(--text-dim);font-size:12px;font-family:var(--mono)">No attachments.</span>';
  }

  // Reasons
  const reasons = document.getElementById('reasonsList');
  if (data.reasons && data.reasons.length) {
    reasons.innerHTML = data.reasons.map(r => `<li>${esc(r)}</li>`).join('');
    document.getElementById('reasonsBlock').style.display = 'block';
  } else {
    reasons.innerHTML = '<li>No risk factors detected.</li>';
  }

  // Scroll to report
  document.getElementById('resultsPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// ── Download PDF report ───────────────────────────────────────────────────────
async function downloadPDF() {
  if (!currentReport) return;
  const btn = document.getElementById('dlBtn');
  btn.textContent = '⏳ Generating...';
  btn.disabled = true;
  try {
    const res = await fetch('/api/report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(currentReport),
    });
    if (!res.ok) throw new Error('Server error');
    const blob = await res.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = 'phishing_detection_report.pdf';
    a.click();
    URL.revokeObjectURL(url);
    btn.textContent = '✓ Downloaded!';
    setTimeout(() => { btn.textContent = '⬇ PDF'; btn.disabled = false; }, 2500);
  } catch (e) {
    btn.textContent = '⬇ PDF';
    btn.disabled = false;
    alert('PDF generation failed: ' + e.message);
  }
}

// ── Copy report ───────────────────────────────────────────────────────────────
function copyReport() {
  if (!currentReport) return;
  const text = JSON.stringify(currentReport, null, 2);
  navigator.clipboard.writeText(text).then(() => {
    const btn = document.getElementById('copyBtn');
    btn.textContent = '✓ Copied!';
    setTimeout(() => btn.textContent = '⎘ Copy', 2000);
  });
}

// ── History ───────────────────────────────────────────────────────────────────
async function loadHistory() {
  try {
    const res  = await fetch('/api/history');
    const rows = await res.json();
    const tbody = document.getElementById('historyBody');
    if (!rows || rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-row">No history yet.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(r => `
      <tr>
        <td>${fmtTime(r.timestamp)}</td>
        <td>${esc(r.sender || '—')}</td>
        <td>${esc(r.subject || '—')}</td>
        <td>${r.risk_score}</td>
        <td><span class="verdict-chip ${r.verdict}">${r.verdict}</span></td>
      </tr>
    `).join('');
  } catch (e) { /* silently ignore */ }
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function esc(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return d.toLocaleString();
  } catch { return iso; }
}

function showError(msg) {
  document.getElementById('emptyState').innerHTML =
    `<div class="empty-icon">⛔</div><p style="color:var(--danger)">${esc(msg)}</p>`;
  document.getElementById('emptyState').style.display = 'flex';
  document.getElementById('reportContent').style.display = 'none';
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadHistory();
});
