// ── Admin Secret ──
let adminSecret = sessionStorage.getItem('adminSecret') || '';

function showNotice(message, kind = 'error') {
  let el = document.getElementById('app-notice');
  if (!el) {
    el = document.createElement('div');
    el.id = 'app-notice';
    el.style.position = 'fixed';
    el.style.right = '20px';
    el.style.bottom = '20px';
    el.style.zIndex = '9999';
    el.style.maxWidth = '420px';
    el.style.padding = '10px 14px';
    el.style.borderRadius = '10px';
    el.style.color = '#fff';
    el.style.fontSize = '14px';
    el.style.boxShadow = '0 10px 24px rgba(0,0,0,0.25)';
    document.body.appendChild(el);
  }

  if (kind === 'info') {
    el.style.background = '#2563eb';
  } else {
    el.style.background = '#b91c1c';
  }

  el.textContent = message;
  clearTimeout(showNotice._timer);
  showNotice._timer = setTimeout(() => {
    if (el) el.remove();
  }, 4000);
}

function safeParseJson(value, fallback = {}) {
  if (!value || typeof value !== 'string') return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[char]));
}

function promptSecret() {
  const secret = prompt('Enter Admin Secret:');
  if (secret) {
    adminSecret = secret;
    sessionStorage.setItem('adminSecret', secret);
    ui.dashboard.load();
  }
}

// ── API Wrapper (with Authorization header) ──
const api = {
  headers: () => ({
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${adminSecret}`
  }),
  request: async (endpoint, options = {}) => {
    try {
      const res = await fetch(`/api${endpoint}`, {
        headers: api.headers(),
        ...options,
      });

      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      const payload = contentType.includes('application/json')
        ? await res.json()
        : { success: false, detail: await res.text() };

      if (res.status === 401 || res.status === 403) {
        showNotice('Admin secret is missing/invalid. Re-enter it.', 'error');
        promptSecret();
        return { success: false, detail: 'Unauthorized' };
      }

      if (!res.ok) {
        showNotice(payload.detail || payload.error || `Request failed (${res.status})`, 'error');
        return payload;
      }

      return payload;
    } catch (err) {
      showNotice(`Network/API error: ${err.message || err}`, 'error');
      return { success: false, detail: String(err) };
    }
  },
  get: async (endpoint) => api.request(endpoint),
  post: async (endpoint, data) => api.request(endpoint, {
    method: 'POST',
    body: JSON.stringify(data),
  }),
  put: async (endpoint, data) => api.request(endpoint, {
    method: 'PUT',
    body: JSON.stringify(data),
  }),
  del: async (endpoint) => api.request(endpoint, { method: 'DELETE' }),
};

// ── Chart instances (track for destroy/recreate) ──
const charts = {
  authTimeline: null,
  authResults: null,
  riskDist: null,
  topUsers: null,
};

// ── Chart theme colors ──
const chartColors = {
  primary: '#2563eb',
  primaryLight: 'rgba(37, 99, 235, 0.12)',
  success: '#16a34a',
  successLight: 'rgba(22, 163, 74, 0.12)',
  danger: '#dc2626',
  dangerLight: 'rgba(220, 38, 38, 0.12)',
  warning: '#d97706',
  warningLight: 'rgba(217, 119, 6, 0.12)',
  purple: '#7c3aed',
  purpleLight: 'rgba(124, 58, 237, 0.12)',
  muted: '#64748b',
  border: '#e2e8f0',
  gridLine: 'rgba(226, 232, 240, 0.6)',
  font: "'Inter', sans-serif",
};

// ── Chart.js global defaults ──
if (typeof Chart !== 'undefined') {
  Chart.defaults.font.family = chartColors.font;
  Chart.defaults.font.size = 12;
  Chart.defaults.color = chartColors.muted;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 8;
  Chart.defaults.plugins.legend.labels.padding = 16;
}

// ── UI Controllers ──
const ui = {
  // Navigation
  initTabs: () => {
    document.querySelectorAll('.nav-item').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const tabId = e.currentTarget.dataset.tab;
        ui.switchTab(tabId);
      });
    });

    // Dashboard cards navigate to their related tab.
    document.getElementById('dashboard-stats').addEventListener('click', (e) => {
      const card = e.target.closest('.stat-card[data-tab]');
      if (!card) return;
      ui.switchTab(card.dataset.tab);
    });

    const brandHome = document.getElementById('brand-home');
    if (brandHome) {
      brandHome.addEventListener('click', () => ui.switchTab('dashboard'));
      brandHome.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          ui.switchTab('dashboard');
        }
      });
    }

    // Header/tab actions
    document.getElementById('btn-dashboard-refresh')?.addEventListener('click', () => ui.dashboard.load());
    document.getElementById('btn-trusted-add')?.addEventListener('click', () => ui.trustedIp.showAddModal());
    document.getElementById('btn-mfa-enroll')?.addEventListener('click', () => ui.mfa.showEnrollModal());
    document.getElementById('btn-mfa-verify')?.addEventListener('click', () => ui.mfa.showVerifyModal());

    // Modal + form actions
    document.getElementById('form-trusted-ip')?.addEventListener('submit', ui.trustedIp.add);
    document.getElementById('btn-trusted-cancel')?.addEventListener('click', () => ui.closeModal('modal-trusted-ip'));

    document.getElementById('form-mfa-enroll')?.addEventListener('submit', ui.mfa.enroll);
    document.getElementById('btn-mfa-enroll-cancel')?.addEventListener('click', () => ui.closeModal('modal-mfa-enroll'));
    document.getElementById('btn-mfa-enroll-done')?.addEventListener('click', () => ui.closeModal('modal-mfa-enroll'));

    document.getElementById('form-mfa-verify')?.addEventListener('submit', ui.mfa.verify);
    document.getElementById('btn-mfa-verify-cancel')?.addEventListener('click', () => ui.closeModal('modal-mfa-verify'));

    document.getElementById('form-risk-policy')?.addEventListener('submit', ui.risk.updatePolicies);
    document.getElementById('form-create-user')?.addEventListener('submit', ui.users.create);
    document.getElementById('form-add-department')?.addEventListener('submit', ui.users.addDepartment);
    document.getElementById('form-edit-user')?.addEventListener('submit', ui.users.update);
    document.getElementById('form-reset-password')?.addEventListener('submit', ui.users.resetPassword);
    document.getElementById('btn-disable-user')?.addEventListener('click', () => ui.users.setDisabled(true));
    document.getElementById('btn-enable-user')?.addEventListener('click', () => ui.users.setDisabled(false));
    document.getElementById('btn-reset-mfa')?.addEventListener('click', () => ui.users.resetMfa());
  },

  switchTab: (tabId) => {
    const nav = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
    const pane = document.getElementById(`tab-${tabId}`);
    if (!nav || !pane) {
      tabId = 'dashboard';
    }

    document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-pane').forEach(t => t.classList.remove('active'));
    const activeNav = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
    const activePane = document.getElementById(`tab-${tabId}`);
    if (activeNav) activeNav.classList.add('active');
    if (activePane) activePane.classList.add('active');

    const nextHash = `#${tabId}`;
    if (window.location.hash !== nextHash) {
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}${nextHash}`);
    }

    ui.currentTab = tabId;
    ui.loadData(tabId);
  },

  currentTab: 'dashboard',

  loadData: (tabId) => {
    if (tabId === 'dashboard') ui.dashboard.load();
    if (tabId === 'trusted-ips') ui.trustedIp.load();
    if (tabId === 'mfa') ui.mfa.load();
    if (tabId === 'sessions') ui.sessions.load();
    if (tabId === 'directory') ui.users.load();
    if (tabId === 'lockouts') ui.lockouts.load();
    if (tabId === 'browsers') ui.browsers.load();
    if (tabId === 'risk') ui.risk.load();
    if (tabId === 'logs') ui.logs.load();
  },

  // Helpers
  formatDate: (str) => {
    if (!str) return '—';
    // SQLite 'YYYY-MM-DD HH:MM:SS' is UTC but unmarked — append Z.
    // ISO strings that already carry timezone (+00:00 / -05:00 / Z) must not be double-tagged.
    const hasTz = /Z$|[+-]\d{2}:?\d{2}$/.test(str);
    const d = new Date(hasTz ? str : str + 'Z');
    return isNaN(d) ? str : d.toLocaleString();
  },
  badgeRisk: (score) => {
    if (score < 30) return `<span class="badge success">ALLOW</span>`;
    if (score <= 60) return `<span class="badge warning">MFA</span>`;
    return `<span class="badge danger">BLOCK</span>`;
  },
  showModal: (id) => { document.getElementById(id).style.display = 'flex'; },
  closeModal: (id) => { document.getElementById(id).style.display = 'none'; },

  // ── Dashboard ──
  dashboard: {
    load: async () => {
      const response = await api.get('/stats');
      const data = response?.data;
      if (!data) {
        document.getElementById('dashboard-stats').innerHTML = '<div class="stat-card"><h3>Unable to load dashboard data</h3><p class="text-muted">Check admin secret and API status.</p></div>';
        return;
      }
      document.getElementById('dashboard-stats').innerHTML = `
        <div class="stat-card clickable" data-tab="sessions" role="button" tabindex="0" aria-label="Open Active Sessions">
          <div class="stat-label"><i class="bi bi-clock-history"></i> Active Sessions</div>
          <div class="stat-value">${data.activeSessions}</div>
          <div class="stat-cta">View details</div>
        </div>
        <div class="stat-card clickable" data-tab="trusted-ips" role="button" tabindex="0" aria-label="Open Trusted IPs">
          <div class="stat-label"><i class="bi bi-shield-check"></i> Trusted IPs</div>
          <div class="stat-value">${data.trustedIps}</div>
          <div class="stat-cta">View details</div>
        </div>
        <div class="stat-card clickable" data-tab="mfa" role="button" tabindex="0" aria-label="Open MFA Enrollments">
          <div class="stat-label"><i class="bi bi-shield-lock"></i> MFA Enrollments</div>
          <div class="stat-value">${data.mfaEnrollments}</div>
          <div class="stat-cta">View details</div>
        </div>
        <div class="stat-card clickable" data-tab="browsers" role="button" tabindex="0" aria-label="Open Known Browsers">
          <div class="stat-label"><i class="bi bi-browser-chrome"></i> Known Browsers</div>
          <div class="stat-value">${data.knownBrowsers ?? data.knownDevices ?? 0}</div>
          <div class="stat-cta">View details</div>
        </div>
        <div class="stat-card clickable" data-tab="logs" role="button" tabindex="0" aria-label="Open Auth Logs">
          <div class="stat-label"><i class="bi bi-check2-circle"></i> Binds Allowed</div>
          <div class="stat-value success" style="color:var(--success)">${data.recentAuth.allowed}</div>
          <div class="stat-cta">View logs</div>
        </div>
        <div class="stat-card clickable" data-tab="risk" role="button" tabindex="0" aria-label="Open Risk Engine">
          <div class="stat-label"><i class="bi bi-activity"></i> Binds MFA Req.</div>
          <div class="stat-value warning" style="color:var(--warning)">${data.recentAuth.mfaRequired}</div>
          <div class="stat-cta">View risk</div>
        </div>
        <div class="stat-card clickable" data-tab="logs" role="button" tabindex="0" aria-label="Open Blocked Logins">
          <div class="stat-label"><i class="bi bi-x-octagon"></i> Binds Blocked</div>
          <div class="stat-value danger" style="color:var(--danger)">${data.recentAuth.denied}</div>
          <div class="stat-cta">View logs</div>
        </div>
      `;

      document.querySelectorAll('#dashboard-stats .stat-card').forEach((card, index) => {
        card.style.animation = `fadeIn 0.35s ease ${index * 0.04}s both`;
      });

      document.querySelectorAll('.stat-card[data-tab]').forEach((card) => {
        card.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            ui.switchTab(card.dataset.tab);
          }
        });
      });

      // Load charts
      await ui.dashboard.loadCharts();
    },

    loadCharts: async () => {
      if (typeof Chart === 'undefined') {
        console.warn('[Dashboard] Chart.js not loaded');
        return;
      }

      const response = await api.get('/stats/charts');
      const data = response?.data;
      if (!data) return;

      // ── Auth Timeline (Line Chart) ──
      if (charts.authTimeline) charts.authTimeline.destroy();
      const timelineCtx = document.getElementById('chart-auth-timeline');
      if (timelineCtx) {
        const labels = (data.authTimeline || []).map(d => {
          const date = new Date(d.date + 'T00:00:00');
          return date.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' });
        });
        charts.authTimeline = new Chart(timelineCtx, {
          type: 'line',
          data: {
            labels,
            datasets: [
              {
                label: 'Allowed',
                data: (data.authTimeline || []).map(d => d.allowed),
                borderColor: chartColors.success,
                backgroundColor: chartColors.successLight,
                fill: true,
                tension: 0.4,
                borderWidth: 2.5,
                pointRadius: 4,
                pointHoverRadius: 6,
                pointBackgroundColor: chartColors.success,
              },
              {
                label: 'Denied',
                data: (data.authTimeline || []).map(d => d.denied),
                borderColor: chartColors.danger,
                backgroundColor: chartColors.dangerLight,
                fill: true,
                tension: 0.4,
                borderWidth: 2.5,
                pointRadius: 4,
                pointHoverRadius: 6,
                pointBackgroundColor: chartColors.danger,
              },
              {
                label: 'MFA Required',
                data: (data.authTimeline || []).map(d => d.mfa_required),
                borderColor: chartColors.warning,
                backgroundColor: chartColors.warningLight,
                fill: true,
                tension: 0.4,
                borderWidth: 2.5,
                pointRadius: 4,
                pointHoverRadius: 6,
                pointBackgroundColor: chartColors.warning,
              }
            ]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
              legend: { position: 'bottom' },
              tooltip: {
                backgroundColor: '#0f172a',
                titleColor: '#f8fafc',
                bodyColor: '#cbd5e1',
                cornerRadius: 8,
                padding: 12,
              }
            },
            scales: {
              x: {
                grid: { display: false },
                ticks: { maxRotation: 0 },
              },
              y: {
                beginAtZero: true,
                grid: { color: chartColors.gridLine },
                ticks: { stepSize: 1, precision: 0 },
              }
            },
            animation: {
              duration: 800,
              easing: 'easeOutQuart',
            }
          }
        });
      }

      // ── Auth Results (Doughnut Chart) ──
      if (charts.authResults) charts.authResults.destroy();
      const resultsCtx = document.getElementById('chart-auth-results');
      if (resultsCtx) {
        const results = data.authResults || {};
        const resultLabels = Object.keys(results);
        const resultValues = Object.values(results);
        const resultColors = resultLabels.map(label => {
          if (label === 'Allowed') return chartColors.success;
          if (label === 'Denied') return chartColors.danger;
          if (label === 'MFA Required') return chartColors.warning;
          if (label === 'Rate Limited') return chartColors.purple;
          return chartColors.muted;
        });

        charts.authResults = new Chart(resultsCtx, {
          type: 'doughnut',
          data: {
            labels: resultLabels,
            datasets: [{
              data: resultValues,
              backgroundColor: resultColors,
              borderWidth: 0,
              hoverOffset: 8,
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
              legend: {
                position: 'bottom',
                labels: { padding: 16 },
              },
              tooltip: {
                backgroundColor: '#0f172a',
                titleColor: '#f8fafc',
                bodyColor: '#cbd5e1',
                cornerRadius: 8,
                padding: 12,
                callbacks: {
                  label: (ctx) => {
                    const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                    const pct = total > 0 ? ((ctx.raw / total) * 100).toFixed(1) : 0;
                    return ` ${ctx.label}: ${ctx.raw} (${pct}%)`;
                  }
                }
              }
            },
            animation: {
              animateRotate: true,
              duration: 1000,
              easing: 'easeOutQuart',
            }
          }
        });
      }

      // ── Risk Score Distribution (Bar Chart) ──
      if (charts.riskDist) charts.riskDist.destroy();
      const riskCtx = document.getElementById('chart-risk-dist');
      if (riskCtx) {
        const riskData = data.riskDistribution || [];
        const bucketColors = [
          chartColors.success,   // 0-20
          '#22c55e',             // 21-40
          chartColors.warning,   // 41-60
          '#f97316',             // 61-80
          chartColors.danger,    // 81-100
        ];

        charts.riskDist = new Chart(riskCtx, {
          type: 'bar',
          data: {
            labels: riskData.map(d => d.bucket),
            datasets: [{
              label: 'Evaluations',
              data: riskData.map(d => d.count),
              backgroundColor: bucketColors.map(c => c + '33'),
              borderColor: bucketColors,
              borderWidth: 2,
              borderRadius: 6,
              barPercentage: 0.7,
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { display: false },
              tooltip: {
                backgroundColor: '#0f172a',
                titleColor: '#f8fafc',
                bodyColor: '#cbd5e1',
                cornerRadius: 8,
                padding: 12,
                callbacks: {
                  title: (items) => `Risk Score: ${items[0].label}`,
                  label: (ctx) => ` ${ctx.raw} evaluations`
                }
              }
            },
            scales: {
              x: {
                grid: { display: false },
                title: { display: true, text: 'Risk Score Range', color: chartColors.muted, font: { size: 11 } },
              },
              y: {
                beginAtZero: true,
                grid: { color: chartColors.gridLine },
                ticks: { stepSize: 1, precision: 0 },
                title: { display: true, text: 'Count', color: chartColors.muted, font: { size: 11 } },
              }
            },
            animation: {
              duration: 800,
              easing: 'easeOutQuart',
            }
          }
        });
      }

      // ── Top Users (Horizontal Bar Chart) ──
      if (charts.topUsers) charts.topUsers.destroy();
      const usersCtx = document.getElementById('chart-top-users');
      if (usersCtx) {
        const usersData = data.topUsers || [];

        charts.topUsers = new Chart(usersCtx, {
          type: 'bar',
          data: {
            labels: usersData.map(d => d.username),
            datasets: [
              {
                label: 'Allowed',
                data: usersData.map(d => d.allowed),
                backgroundColor: chartColors.success + '99',
                borderColor: chartColors.success,
                borderWidth: 1.5,
                borderRadius: 4,
                barPercentage: 0.65,
              },
              {
                label: 'Denied',
                data: usersData.map(d => d.denied),
                backgroundColor: chartColors.danger + '99',
                borderColor: chartColors.danger,
                borderWidth: 1.5,
                borderRadius: 4,
                barPercentage: 0.65,
              }
            ]
          },
          options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
              legend: { position: 'bottom' },
              tooltip: {
                backgroundColor: '#0f172a',
                titleColor: '#f8fafc',
                bodyColor: '#cbd5e1',
                cornerRadius: 8,
                padding: 12,
              }
            },
            scales: {
              x: {
                stacked: true,
                beginAtZero: true,
                grid: { color: chartColors.gridLine },
                ticks: { stepSize: 1, precision: 0 },
              },
              y: {
                stacked: true,
                grid: { display: false },
              }
            },
            animation: {
              duration: 800,
              easing: 'easeOutQuart',
            }
          }
        });
      }
    }
  },

  // ── Trusted IPs ──
  trustedIp: {
    load: async () => {
      const { data } = await api.get('/trusted-ips');
      if (!data) return;
      const tbody = document.getElementById('table-trusted-ips');
      tbody.innerHTML = data.map(ip => {
        const statusBadge = ip.status === 'expired'
          ? '<span class="badge danger">Expired</span>'
          : '<span class="badge success">Active</span>';
        const expiresStr = ip.expires_at ? ui.formatDate(ip.expires_at) : '<span class="text-muted">Never</span>';
        const owner = (ip.username && ip.username !== '*') ? ip.username : '<span class="text-muted">Global</span>';
        return `
        <tr>
          <td>${owner}</td>
          <td><strong>${ip.ip_cidr}</strong></td>
          <td>${ip.label || '<span class="text-muted">—</span>'}</td>
          <td>${statusBadge}</td>
          <td>${expiresStr}</td>
          <td>${ui.formatDate(ip.created_at)}</td>
          <td><button class="btn danger-text text-sm btn-trusted-del" data-id="${ip.id}">Remove</button></td>
        </tr>
      `}).join('') || '<tr><td colspan="7" class="text-muted text-center">No trusted IPs found.</td></tr>';

      tbody.querySelectorAll('.btn-trusted-del').forEach((btn) => {
        btn.addEventListener('click', () => ui.trustedIp.del(parseInt(btn.dataset.id, 10)));
      });
    },
    showAddModal: () => {
      document.getElementById('input-ip-cidr').value = '';
      document.getElementById('input-ip-label').value = '';
      document.getElementById('input-ip-expires').value = '';
      const msg = document.getElementById('ip-validation-msg');
      if (msg) { msg.textContent = ''; msg.className = 'validation-msg'; }
      ui.showModal('modal-trusted-ip');
    },
    add: async (e) => {
      e.preventDefault();
      const ip_cidr = document.getElementById('input-ip-cidr').value.trim();
      const label = document.getElementById('input-ip-label').value.trim();
      const expiresInput = document.getElementById('input-ip-expires').value;
      const expires_at = expiresInput ? new Date(expiresInput).toISOString() : null;

      const res = await api.post('/trusted-ips', { ip_cidr, label, expires_at });

      if (res.success) {
        ui.closeModal('modal-trusted-ip');
        ui.trustedIp.load();
        showNotice(`Added ${ip_cidr}`, 'info');
      } else {
        const msg = document.getElementById('ip-validation-msg');
        if (msg) {
          msg.textContent = res.detail || 'Failed to add IP';
          msg.className = 'validation-msg error';
        }
      }
    },
    del: async (id) => {
      if (confirm('Remove this trusted IP?')) {
        await api.del(`/trusted-ips/${id}`);
        ui.trustedIp.load();
      }
    }
  },

  // ── MFA ──
  mfa: {
    load: async () => {
      const { data } = await api.get('/mfa/enrollments');
      if (!data) return;
      const tbody = document.getElementById('table-mfa');
      tbody.innerHTML = data.map(m => `
        <tr>
          <td><strong>${m.username}</strong></td>
          <td>${m.verified ? '<span class="badge success">Verified</span>' : '<span class="badge warning">Pending</span>'}</td>
          <td>${ui.formatDate(m.created_at)}</td>
          <td><button class="btn danger-text text-sm btn-mfa-del" data-username="${m.username}">Remove</button></td>
        </tr>
      `).join('') || '<tr><td colspan="4" class="text-muted text-center">No enrollments found.</td></tr>';

      tbody.querySelectorAll('.btn-mfa-del').forEach((btn) => {
        btn.addEventListener('click', () => ui.mfa.del(btn.dataset.username));
      });
    },
    showEnrollModal: () => {
      document.getElementById('mfa-qr-result').style.display = 'none';
      document.getElementById('form-mfa-enroll').style.display = 'block';
      document.getElementById('input-mfa-username').value = '';
      ui.showModal('modal-mfa-enroll');
    },
    enroll: async (e) => {
      e.preventDefault();
      const username = document.getElementById('input-mfa-username').value;
      const res = await api.post('/mfa/enroll', { username });
      if (res.success) {
        document.getElementById('form-mfa-enroll').style.display = 'none';
        document.getElementById('mfa-qr-result').style.display = 'block';
        document.getElementById('mfa-qr-img').src = res.data.qrDataUrl;
        ui.mfa.load();
      } else {
        showNotice(res.error || res.detail || 'Failed to enroll', 'error');
      }
    },
    showVerifyModal: () => {
      document.getElementById('input-verify-username').value = '';
      document.getElementById('input-verify-token').value = '';
      ui.showModal('modal-mfa-verify');
    },
    verify: async (e) => {
      e.preventDefault();
      const username = document.getElementById('input-verify-username').value;
      const tokenInput = document.getElementById('input-verify-token');
      const token = (tokenInput.value || '').replace(/\D/g, '').slice(0, 6);
      tokenInput.value = token;
      const res = await api.post('/mfa/verify', { username, token });
      if (res.success && res.data && res.data.valid) {
        showNotice('Verification successful. Browser is now trusted for this IP.', 'info');
        ui.closeModal('modal-mfa-verify');
        ui.mfa.load();
      } else {
        showNotice(res.detail || 'Invalid TOTP code or user not enrolled.', 'error');
      }
    },
    del: async (username) => {
      if (confirm(`Remove MFA for ${username}?`)) {
        await api.del(`/mfa/enrollments/${username}`);
        ui.mfa.load();
      }
    }
  },

  // ── Sessions ──
  sessions: {
    load: async () => {
      const { data } = await api.get('/sessions');
      if (!data) return;
      const tbody = document.getElementById('table-sessions');
      tbody.innerHTML = data.map(s => `
        <tr>
          <td><strong>${s.username}</strong></td>
          <td>${s.source_ip}</td>
          <td>${s.mfa_verified ? '<span class="badge success">Yes</span>' : '<span class="badge warning">No</span>'}</td>
          <td>${ui.formatDate(s.expires_at)}</td>
          <td><button class="btn danger-text text-sm btn-session-del" data-id="${s.id}">Revoke</button></td>
        </tr>
      `).join('') || '<tr><td colspan="5" class="text-muted text-center">No active sessions.</td></tr>';

      tbody.querySelectorAll('.btn-session-del').forEach((btn) => {
        btn.addEventListener('click', () => ui.sessions.del(btn.dataset.id));
      });
    },
    del: async (id) => {
      if (confirm('Revoke this session?')) {
        await api.del(`/sessions/${id}`);
        ui.sessions.load();
      }
    }
  },

  // ── Users & Lockouts ──
  users: {
    directoryUsers: [],
    sortKey: 'uid',
    sortDirection: 'asc',
    sortLabels: {
      uid: 'UID',
      cn: 'Name',
      department: 'Department',
      title: 'Title',
      mail: 'Email',
      status: 'Status',
      actions: 'Actions',
    },
    load: async () => {
      await Promise.all([ui.users.loadDepartments(), ui.users.loadDirectory()]);
    },
    loadDepartments: async () => {
      const { data } = await api.get('/departments');
      const departments = data || [];
      ui.users.departmentOptions = departments;
      ui.users.populateDepartmentSelect('input-create-department');
      ui.users.populateDepartmentSelect('input-edit-department', true);
      ui.users.renderDepartments();
    },
    renderDepartments: () => {
      const tbody = document.getElementById('table-departments');
      if (!tbody) return;
      const departments = ui.users.departmentOptions || [];
      tbody.innerHTML = departments.map((dept) => `
        <tr>
          <td><strong>${escapeHtml(dept)}</strong></td>
        </tr>
      `).join('') || '<tr><td class="text-muted text-center">No LDAP departments found.</td></tr>';
    },
    populateDepartmentSelect: (id, allowBlank = false, selected = '') => {
      const select = document.getElementById(id);
      if (!select) return;
      const current = selected || select.value;
      const departments = [...(ui.users.departmentOptions || [])];
      if (current && !departments.includes(current)) departments.push(current);
      select.innerHTML = [
        allowBlank ? '<option value="">Keep current department</option>' : '<option value="" disabled>Select department</option>',
        ...departments
          .sort((a, b) => a.localeCompare(b))
          .map(dept => `<option value="${escapeHtml(dept)}">${escapeHtml(dept)}</option>`),
      ].join('');
      select.value = current || '';
    },
    addDepartment: async (e) => {
      e.preventDefault();
      const input = document.getElementById('input-add-department');
      const name = (input?.value || '').trim();
      if (!name) {
        showNotice('Department name is required.', 'error');
        return;
      }
      const res = await api.post('/departments', { name });
      if (!res.success) {
        showNotice(res.message || res.detail || 'Failed to add department.', 'error');
        return;
      }
      ui.users.departmentOptions = res.data || [];
      ui.users.populateDepartmentSelect('input-create-department');
      ui.users.populateDepartmentSelect('input-edit-department', true);
      ui.users.renderDepartments();
      if (input) input.value = '';
      showNotice(res.message || 'Department added.', 'info');
    },
    loadDirectory: async () => {
      const { data } = await api.get('/users');
      ui.users.directoryUsers = data || [];
      ui.users.renderDirectory();
    },
    renderDirectory: () => {
      const tbody = document.getElementById('table-users');
      if (!tbody) return;
      ui.users.bindSortButtons();

      const sortKey = ui.users.sortKey;
      const direction = ui.users.sortDirection;
      const sortedUsers = [...(ui.users.directoryUsers || [])].sort((left, right) => {
        const leftValue = ui.users.sortValue(left, sortKey);
        const rightValue = ui.users.sortValue(right, sortKey);
        const compare = leftValue.localeCompare(rightValue, undefined, { sensitivity: 'base' });
        return direction === 'asc' ? compare : -compare;
      });

      tbody.innerHTML = sortedUsers.map(user => `
        <tr>
          <td><strong>${escapeHtml(user.uid)}</strong></td>
          <td>${escapeHtml(user.cn)}</td>
          <td>${escapeHtml(user.department || '—')}</td>
          <td>${escapeHtml(user.title || '—')}</td>
          <td>${escapeHtml(user.mail || '—')}</td>
          <td>${user.disabled ? '<span class="badge danger">Disabled</span>' : '<span class="badge success">Enabled</span>'}</td>
          <td>
            <button class="btn danger-text text-sm btn-user-mfa" data-username="${escapeHtml(user.uid)}">Reset MFA</button>
          </td>
        </tr>
      `).join('') || '<tr><td colspan="7" class="text-muted text-center">No LDAP users found.</td></tr>';

      tbody.querySelectorAll('.btn-user-mfa').forEach((btn) => {
        btn.addEventListener('click', () => ui.users.resetMfa(btn.dataset.username));
      });
    },
    sortValue: (user, key) => {
      if (key === 'status') {
        return user.disabled ? 'disabled' : 'enabled';
      }
      if (key === 'actions') {
        return 'reset mfa';
      }
      return String(user?.[key] || '');
    },
    bindSortButtons: () => {
      document.querySelectorAll('#tab-directory .table-sort-btn').forEach((button) => {
        const key = button.dataset.sortKey;
        const isActive = key === ui.users.sortKey;
        const arrow = isActive ? (ui.users.sortDirection === 'asc' ? ' ↑' : ' ↓') : ' ↕';
        button.textContent = `${ui.users.sortLabels[key] || key}${arrow}`;
        button.classList.toggle('active', isActive);
        if (button.dataset.bound === 'true') return;
        button.addEventListener('click', () => ui.users.toggleSort(key));
        button.dataset.bound = 'true';
      });
    },
    toggleSort: (key) => {
      if (ui.users.sortKey === key) {
        ui.users.sortDirection = ui.users.sortDirection === 'asc' ? 'desc' : 'asc';
      } else {
        ui.users.sortKey = key;
        ui.users.sortDirection = 'asc';
      }
      ui.users.renderDirectory();
    },
    fillEdit: (user) => {
      document.getElementById('input-edit-username').value = user.uid || '';
      document.getElementById('input-edit-cn').value = user.cn || '';
      document.getElementById('input-edit-given').value = user.given_name || '';
      document.getElementById('input-edit-sn').value = user.surname || '';
      document.getElementById('input-edit-mail').value = user.mail || '';
      ui.users.populateDepartmentSelect('input-edit-department', true, user.department || '');
      document.getElementById('input-edit-title').value = user.title || '';
      document.getElementById('input-action-username').value = user.uid || '';
      document.getElementById('input-reset-username').value = user.uid || '';
    },
    create: async (e) => {
      e.preventDefault();
      const payload = {
        uid: document.getElementById('input-create-uid').value.trim(),
        cn: document.getElementById('input-create-cn').value.trim(),
        given_name: document.getElementById('input-create-given').value.trim(),
        surname: document.getElementById('input-create-sn').value.trim(),
        mail: document.getElementById('input-create-mail').value.trim(),
        department: document.getElementById('input-create-department').value,
        title: document.getElementById('input-create-title').value.trim(),
        password: document.getElementById('input-create-password').value.trim(),
        create_ldap: document.getElementById('input-create-ldap').checked,
        create_roundcube: document.getElementById('input-create-roundcube').checked,
      };
      const res = await api.post('/users', payload);
      ui.users.showResult(res, 'User create completed.');
      if (res.success) {
        e.target.reset();
        document.getElementById('input-create-ldap').checked = true;
        ui.users.load();
      }
    },
    update: async (e) => {
      e.preventDefault();
      const form = e.target;
      const username = document.getElementById('input-edit-username').value.trim();
      const payload = {
        username,
        cn: document.getElementById('input-edit-cn').value.trim(),
        given_name: document.getElementById('input-edit-given').value.trim(),
        surname: document.getElementById('input-edit-sn').value.trim(),
        mail: document.getElementById('input-edit-mail').value.trim(),
        department: document.getElementById('input-edit-department').value,
        title: document.getElementById('input-edit-title').value.trim(),
      };
      const res = await api.put(`/users/${encodeURIComponent(username)}`, payload);
      ui.users.showResult(res, 'User updated.');
      if (res.success) {
        form.reset();
        ui.users.populateDepartmentSelect('input-edit-department', true);
        ui.users.load();
      }
    },
    unlock: async (username) => {
      if (confirm(`Unlock ${username}?`)) {
        await api.post('/lockouts/unlock', { username });
        ui.lockouts.load();
      }
    },
    resetPassword: async (e) => {
      e.preventDefault();
      const form = e.target;
      const username = document.getElementById('input-reset-username').value.trim();
      const newPassword = document.getElementById('input-reset-password').value.trim();
      const target = document.getElementById('input-reset-target').value;

      const res = await api.post('/users/reset-password', {
        username,
        new_password: newPassword,
        target,
      });

      ui.users.showResult(res, 'Password reset completed.');
      if (res.success) {
        form.reset();
        document.getElementById('input-reset-target').value = 'ldap';
      }
    },
    setDisabled: async (disabled) => {
      const username = document.getElementById('input-action-username').value.trim();
      const target = document.getElementById('input-action-target').value;
      if (!username) {
        showNotice('Username is required.', 'error');
        return;
      }
      if (!confirm(`${disabled ? 'Disable' : 'Enable'} login for ${username}?`)) return;
      const res = await api.post('/users/disable', { username, disabled, target });
      ui.users.showResult(res, `Login ${disabled ? 'disabled' : 'enabled'}.`);
      if (res.success) {
        document.getElementById('input-action-username').value = '';
        document.getElementById('input-action-target').value = 'ldap';
      }
      ui.users.load();
    },
    resetMfa: async (selectedUsername = '') => {
      const username = selectedUsername || document.getElementById('input-action-username').value.trim();
      if (!username) {
        showNotice('Username is required.', 'error');
        return;
      }
      if (!confirm(`Reset MFA for ${username}?`)) return;
      const res = await api.post(`/users/${encodeURIComponent(username)}/mfa-reset`, {});
      if (res.success) {
        document.getElementById('input-action-username').value = '';
        document.getElementById('input-action-target').value = 'ldap';
        showNotice('MFA reset completed.', 'info');
      } else showNotice(res.detail || 'MFA reset failed.', 'error');
    },
    showResult: (res, successMessage) => {
      const details = res.data
        ? Object.values(res.data.results || res.data)
            .map(item => item && item.message)
            .filter(Boolean)
            .join(' | ')
        : '';
      if (res.success) {
        showNotice(details ? `${successMessage} ${details}` : successMessage, 'info');
        return;
      }
      showNotice(details || res.detail || res.error || 'Operation failed.', 'error');
    },
  },

  lockouts: {
    load: async () => {
      const { data } = await api.get('/lockouts');
      const tbody = document.getElementById('table-lockouts');
      if (!tbody) return;

      tbody.innerHTML = (data || []).map(l => {
        const status = l.admin_locked ? '<span class="badge danger">Admin Lock</span>' : '<span class="badge warning">Timed Lock</span>';
        const remaining = l.admin_locked ? '—' : (l.remaining_seconds ?? 0) + 's';
        return `
          <tr>
            <td><strong>${l.username}</strong></td>
            <td>${status}</td>
            <td>${remaining}</td>
            <td>${l.locks_today ?? 0}</td>
            <td>${l.last_lock_date || '—'}</td>
            <td><button class="btn danger-text text-sm btn-unlock" data-username="${l.username}">Unlock</button></td>
          </tr>
        `;
      }).join('') || '<tr><td colspan="6" class="text-muted text-center">No locked users.</td></tr>';

      tbody.querySelectorAll('.btn-unlock').forEach((btn) => {
        btn.addEventListener('click', () => ui.users.unlock(btn.dataset.username));
      });
    },
  },

  // ── Known Browsers ──
  browsers: {
    load: async () => {
      const { data } = await api.get('/browsers');
      if (!data) return;
      const tbody = document.getElementById('table-browsers');
      tbody.innerHTML = data.map(d => `
        <tr>
          <td><strong>${d.username}</strong></td>
          <td>${escapeHtml(d.device_label || 'Known Browser')}<div class="text-muted text-xs">${escapeHtml(d.browser_fingerprint_short || '')}</div></td>
          <td>${d.source_ip}</td>
          <td>${
            d.status === 'Trusted'
              ? '<span class="badge success">Trusted</span>'
              : d.status === 'Expired'
                ? '<span class="badge danger">Expired</span>'
                : '<span class="badge warning">Known</span>'
          }</td>
          <td>${d.trusted_until ? ui.formatDate(d.trusted_until) : '—'}</td>
          <td>${ui.formatDate(d.first_seen)}</td>
          <td>${ui.formatDate(d.last_seen)}</td>
          <td><button class="btn danger-text text-sm btn-browser-del" data-id="${d.id}">Revoke</button></td>
        </tr>
      `).join('') || '<tr><td colspan="8" class="text-muted text-center">No known browsers.</td></tr>';

      tbody.querySelectorAll('.btn-browser-del').forEach((btn) => {
        btn.addEventListener('click', () => ui.browsers.del(parseInt(btn.dataset.id, 10)));
      });
    },
    del: async (id) => {
      if (confirm('Revoke trust for this browser?')) {
        await api.del(`/browsers/${id}`);
        ui.browsers.load();
      }
    }
  },

  // ── Risk Engine ──
  risk: {
    load: async () => {
      const policies = await api.get('/risk/policies');
      if (policies.data) {
        document.getElementById('input-risk-low').value = policies.data.threshold_low;
        document.getElementById('input-risk-high').value = policies.data.threshold_high;
      }

      const { data } = await api.get('/risk/logs?limit=50');
      if (!data) return;
      const tbody = document.getElementById('table-risk-logs');
      tbody.innerHTML = data.map(l => {
        const factors = safeParseJson(l.factors, {});
        const reasons = Object.values(factors).filter(f => f.value > 0).map(f => `[+${f.value}] ${f.reason}`).join('<br>');
        return `
        <tr>
          <td>${ui.formatDate(l.created_at)}</td>
          <td><strong>${l.username}</strong></td>
          <td>${l.source_ip}</td>
          <td><strong>${l.score}</strong></td>
          <td>${ui.badgeRisk(l.score)}</td>
          <td class="text-sm">${reasons || '<em>No risk factors</em>'}</td>
        </tr>
      `}).join('') || '<tr><td colspan="6" class="text-muted text-center">No risk logs.</td></tr>';
    },
    updatePolicies: async (e) => {
      e.preventDefault();
      const low = document.getElementById('input-risk-low').value;
      const high = document.getElementById('input-risk-high').value;
      await api.put('/risk/policies', { threshold_low: parseInt(low), threshold_high: parseInt(high) });
      showNotice('Risk policies updated.', 'info');
    }
  },

  // ── Auth Logs ──
  logs: {
    load: async () => {
      const { data } = await api.get('/auth/logs?limit=200');
      if (!data) return;
      const tbody = document.getElementById('table-auth-logs');
      tbody.innerHTML = data.map(l => {
        let badge = '<span class="badge warning">MFA REQ</span>';
        if (l.result === 'ALLOW') badge = '<span class="badge success">ALLOW</span>';
        if (l.result === 'DENY') badge = '<span class="badge danger">DENY</span>';
        if (l.result === 'MFA_ENROLLMENT_REQUIRED') badge = '<span class="badge info">ENROLL MFA</span>';

        const detailsObj = safeParseJson(l.details, {});
        const detailsStr = detailsObj.reason || detailsObj.event || detailsObj.message || JSON.stringify(detailsObj);

        return `
        <tr>
          <td>${ui.formatDate(l.created_at)}</td>
          <td><strong>${l.username}</strong></td>
          <td>${l.source_ip}</td>
          <td>${badge}</td>
          <td class="text-sm">${detailsStr}</td>
        </tr>
      `}).join('') || '<tr><td colspan="5" class="text-muted text-center">No auth logs.</td></tr>';
    }
  }
};

// Initialize
if (!adminSecret) {
  promptSecret();
}

// Expose controllers for inline HTML handlers (onclick/onsubmit).
window.api = api;
window.ui = ui;

ui.initTabs();

// Restore active tab from URL hash so refresh stays on the same tab.
const hashTab = (window.location.hash || '').replace('#', '').trim();
const initialTab = document.querySelector(`.nav-item[data-tab="${hashTab}"]`) ? hashTab : 'dashboard';
ui.switchTab(initialTab);

window.addEventListener('hashchange', () => {
  const tabFromHash = (window.location.hash || '').replace('#', '').trim();
  if (!tabFromHash || tabFromHash === ui.currentTab) return;
  if (document.querySelector(`.nav-item[data-tab="${tabFromHash}"]`)) {
    ui.switchTab(tabFromHash);
  }
});

// Real-time updates: refresh active tab every 30s when page is visible.
// Countdown + manual button live in the sidebar's .refresh-panel.
const REFRESH_INTERVAL_SECONDS = 30;
let refreshSecondsLeft = REFRESH_INTERVAL_SECONDS;

const refreshActiveTab = () => {
  const btn = document.getElementById('btn-global-refresh');
  if (btn) {
    btn.classList.remove('spinning');
    // re-trigger CSS animation
    void btn.offsetWidth;
    btn.classList.add('spinning');
  }
  ui.loadData(ui.currentTab || 'dashboard');
  refreshSecondsLeft = REFRESH_INTERVAL_SECONDS;
  const countdown = document.getElementById('refresh-countdown');
  if (countdown) countdown.textContent = String(refreshSecondsLeft);
};

document.getElementById('btn-global-refresh')?.addEventListener('click', refreshActiveTab);

// Tick once a second so the countdown updates smoothly. Auto-refresh fires
// when the counter hits zero (and only while the tab is visible).
setInterval(() => {
  if (document.hidden) return;
  refreshSecondsLeft -= 1;
  const countdown = document.getElementById('refresh-countdown');
  if (countdown) countdown.textContent = String(Math.max(0, refreshSecondsLeft));
  if (refreshSecondsLeft <= 0) refreshActiveTab();
}, 1000);
