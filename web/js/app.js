(function () {
  var m = location.pathname.match(/^(\/[0-9a-f]{16})(?=\/|$)/);
  var ADMIN_BASE = m ? m[1] : '';
  var TOKEN = localStorage.getItem('pgdns_session') || '';
  if (!TOKEN) {
    location.href = ADMIN_BASE + '/login';
    return;
  }

  var qpsHistory = new Array(60).fill(0);
  var bwDownHistory = new Array(60).fill(0);
  var bwUpHistory = new Array(60).fill(0);
  var bwSelectedClient = '';
  var bwLastData = null;
  var streamPaused = false;
  var streamRows = [];
  var cfgCache = null;
  var clientsCache = [];
  var policiesCache = [];
  var activePolicyCat = 'All';
  var activeInspectKey = '';
  var activeSnipLang = 'curl';
  var activeCardClient = null;
  var activeCardLang = 'en';
  var tfaMode = '';
  var confirmCb = null;

  var savedTheme = localStorage.getItem('pgdns_theme') || 'dark';
  if (savedTheme === 'light') document.documentElement.setAttribute('data-theme', 'light');
  if (window.PGDNS_I18N) window.PGDNS_I18N.apply();

  if (localStorage.getItem('pgdns_pwd_weak') === '1') {
    document.getElementById('weak-pwd-banner').style.display = 'block';
  }

  function toast(msg, kind) {
    var stack = document.getElementById('toast-stack');
    var el = document.createElement('div');
    el.className = 'toast ' + (kind || 'info');
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 3600);
  }

  async function copyText(txt, label) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(txt);
      } else {
        var ta = document.createElement('textarea');
        ta.value = txt;
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      toast((label || 'Copied') + ' copied to clipboard', 'ok');
    } catch (e) {
      toast('Copy failed', 'err');
    }
  }

  function openConfirm(title, msg, onConfirm) {
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-msg').textContent = msg;
    confirmCb = onConfirm;
    document.getElementById('confirm-modal').classList.add('open');
  }
  document.getElementById('confirm-cancel').addEventListener('click', function () {
    document.getElementById('confirm-modal').classList.remove('open');
    confirmCb = null;
  });
  document.getElementById('confirm-ok').addEventListener('click', async function () {
    document.getElementById('confirm-modal').classList.remove('open');
    if (confirmCb) await confirmCb();
    confirmCb = null;
  });

  async function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ 'Authorization': 'Bearer ' + TOKEN }, opts.headers || {});
    var res = await fetch(ADMIN_BASE + path, opts);
    if (res.status === 401 && path.indexOf('/api/auth/2fa/') !== 0 && path.indexOf('/api/config/server') !== 0 && path.indexOf('/api/auth/ldap') !== 0 && path.indexOf('/api/settings/regenerate-api-key') !== 0) {
      localStorage.removeItem('pgdns_session');
      location.href = ADMIN_BASE + '/login';
      throw new Error('Unauthorized');
    }
    return res;
  }

  async function apiJSON(path, opts) {
    var res = await api(path, opts);
    var text = await res.text();
    var data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (e) {}
    if (!res.ok) throw new Error(data.error || data.detail || ('HTTP ' + res.status));
    return data;
  }

  // Navigation + Hash Persistence
  function switchTab(tab) {
    var valid = document.getElementById('tab-' + tab);
    if (!valid) tab = 'dashboard';
    document.querySelectorAll('.nav-btn').forEach(function (b) {
      b.classList.toggle('active', b.dataset.tab === tab);
    });
    document.querySelectorAll('.tab-panel').forEach(function (p) {
      p.classList.toggle('active', p.id === 'tab-' + tab);
    });
    location.hash = '#' + tab;
    document.getElementById('sidebar').classList.remove('open');
    if (tab === 'clients') loadClients();
    if (tab === 'policy') loadPolicies();
  }

  document.querySelectorAll('.nav-btn').forEach(function (btn) {
    btn.addEventListener('click', function () { switchTab(btn.dataset.tab); });
  });
  document.getElementById('menu-toggle').addEventListener('click', function () {
    document.getElementById('sidebar').classList.toggle('open');
  });
  document.getElementById('lang-btn').addEventListener('click', function () {
    if (window.PGDNS_I18N) window.PGDNS_I18N.toggle();
    drawQPSChart();
    drawBWChart();
  });
  document.getElementById('theme-btn').addEventListener('click', function () {
    var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    if (next === 'light') document.documentElement.setAttribute('data-theme', 'light');
    else document.documentElement.removeAttribute('data-theme');
    localStorage.setItem('pgdns_theme', next);
    drawQPSChart();
    drawBWChart();
  });
  document.getElementById('logout-btn').addEventListener('click', async function () {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch (e) {}
    localStorage.removeItem('pgdns_session');
    location.href = ADMIN_BASE + '/login';
  });

  // Load Config & Populate Settings
  async function loadConfig() {
    try {
      var data = await apiJSON('/api/config');
      cfgCache = data;
      var ver = (data.version && data.version.version) ? ('v' + data.version.version + ' ' + (data.version.codename || '')) : 'v1.0.0';
      document.getElementById('ver-badge').textContent = ver;

      document.getElementById('s-pubip').value = data.server.public_ip || '';
      document.getElementById('s-apibind').value = data.server.api_bind || '127.0.0.1';
      document.getElementById('s-idle').value = data.server.session_idle_minutes || 15;
      document.getElementById('s-doh-tokens').value = ((data.access && data.access.doh_tokens) || []).join(', ');
      document.getElementById('s-rl-qps').value = (data.access && data.access.rate_limit_qps != null) ? data.access.rate_limit_qps : 200;
      document.getElementById('locked-count').textContent = String((data.locked_ips || []).length);
      document.getElementById('cur-admin-path').textContent = '/' + (data.server.admin_path || '') + '/';

      document.getElementById('tls-domain').value = (data.tls && data.tls.domain) || '';
      document.getElementById('tls-email').value = (data.tls && data.tls.email) || '';
      renderCertSummary(data.cert_info, data.tls);

      if (data.subscription) {
        document.getElementById('sub-enabled').checked = !!data.subscription.enabled;
        document.getElementById('sub-title').value = data.subscription.title || '';
        document.getElementById('sub-domain').value = data.subscription.domain || '';
        document.getElementById('sub-port').value = data.subscription.port || 0;
        document.getElementById('sub-sync').value = data.subscription.default_sync_mode || 'secret';
        document.getElementById('sub-css').value = data.subscription.theme_css || '';
      }

      if (data.auth) {
        document.getElementById('tfa-state').textContent = '2FA Status: ' + (data.auth.totp_enabled ? 'ENABLED' : 'Disabled');
        document.getElementById('ldap-enabled').checked = !!data.auth.ldap_enabled;
        document.getElementById('ldap-mode').value = data.auth.ldap_login_mode || 'local';
        document.getElementById('ldap-url').value = data.auth.ldap_server_url || '';
        document.getElementById('ldap-bind-dn').value = data.auth.ldap_bind_dn || '';
        document.getElementById('ldap-base-dn').value = data.auth.ldap_base_dn || '';
        document.getElementById('ldap-user-attr').value = data.auth.ldap_user_attr || 'uid';
      }

      document.getElementById('api-bind-val').textContent = data.server.api_bind || '127.0.0.1';
      renderApiSnippet();

      document.getElementById('c-ip').textContent = data.server.public_ip || 'Unset';
      document.getElementById('c-doh').textContent = data.doh_url || 'Requires TLS domain';
      document.getElementById('c-dot').textContent = ((data.tls && (data.tls.dot_domain || data.tls.domain)) || 'Requires TLS domain');
      document.getElementById('m-race-mode').textContent = ((data.dns && data.dns.race_mode) || 'hedged').toUpperCase();

      if (data.rules) {
        document.getElementById('r-proxied').value = (data.rules.custom_proxied || []).join('\n');
        document.getElementById('r-direct').value = (data.rules.custom_direct || []).join('\n');
        document.getElementById('r-blocked').value = (data.rules.custom_blocked || []).join('\n');
        var recLines = [];
        if (data.rules.custom_records) {
          Object.keys(data.rules.custom_records).forEach(function (k) {
            recLines.push(k + '=' + data.rules.custom_records[k]);
          });
        }
        document.getElementById('r-records').value = recLines.join('\n');
      }
    } catch (e) {
      toast('Failed to load config: ' + e.message, 'err');
    }
  }

  function renderCertSummary(info, tls) {
    var box = document.getElementById('cert-summary');
    if (!info || !info.valid) {
      box.innerHTML = '<strong>TLS Status:</strong> ' + ((tls && tls.domain) ? ('Pending/Fallback cert for ' + esc(tls.domain)) : 'No domain configured (loopback HTTP mode)');
      return;
    }
    var exp = info.not_after ? String(info.not_after).slice(0, 10) : '';
    box.innerHTML = '<strong>Active Cert:</strong> <code>' + esc(info.subject || '') + '</code> • Issuer: ' + esc(info.issuer || '') + ' • Expires: ' + esc(exp) + ' (' + info.days_left + 'd left)';
  }

  // Stats & HiDPI Chart
  async function refreshStats() {
    try {
      var st = await apiJSON('/api/stats');
      document.getElementById('m-qps').textContent = Number(st.qps || 0).toFixed(1);
      document.getElementById('m-total').textContent = (st.total_queries || 0) + ' total • ' + (st.rate_limited || 0) + ' limited';
      document.getElementById('m-hit').textContent = Number(st.cache.hit_rate_percent || 0).toFixed(1) + '%';
      document.getElementById('m-cache-sz').textContent = st.cache.size + ' / ' + st.cache.max_size + ' entries • ' + (st.cache.stale_served || 0) + ' stale';
      document.getElementById('m-relays').textContent = String(st.proxy.active_relays || 0);
      document.getElementById('m-bw').textContent = Number(st.speed_in_kbps || 0).toFixed(1) + ' ↓ / ' + Number(st.speed_out_kbps || 0).toFixed(1) + ' ↑ KB/s';
      document.getElementById('m-lat').textContent = st.latency.p50_ms + ' / ' + st.latency.p95_ms + ' ms';
      var cpu = (st.system && st.system.cpu_percent >= 0) ? st.system.cpu_percent.toFixed(1) : Number(st.process_cpu_percent || 0).toFixed(1);
      document.getElementById('m-sys').textContent = 'CPU ' + cpu + '% • RAM ' + Number(st.process_mem_mb || 0).toFixed(1) + ' MB';
      document.getElementById('m-uptime').textContent = 'Uptime: ' + formatDuration(st.uptime_seconds || 0);

      qpsHistory.push(Number(st.qps || 0));
      if (qpsHistory.length > 60) qpsHistory.shift();
      drawQPSChart();
      renderUpstreams(st.upstreams || []);
    } catch (e) {}
    refreshBandwidth();
  }

  function formatBytes(b) {
    b = Number(b || 0);
    if (b < 1024) return b.toFixed(0) + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1073741824) return (b / 1048576).toFixed(2) + ' MB';
    return (b / 1073741824).toFixed(2) + ' GB';
  }

  function formatRate(kbps) {
    kbps = Number(kbps || 0);
    if (kbps >= 1024) return (kbps / 1024).toFixed(2) + ' MB/s';
    return kbps.toFixed(1) + ' KB/s';
  }

  function drawBWChart() {
    var canvas = document.getElementById('bw-canvas');
    if (!canvas) return;
    var rect = canvas.getBoundingClientRect();
    var dpr = window.devicePixelRatio || 1;
    var w = Math.max(260, Math.floor(rect.width || 480));
    var h = 210;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    var ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    var gridColor = isLight ? 'rgba(15,23,42,0.08)' : 'rgba(148,163,184,0.12)';
    var labelColor = isLight ? '#475569' : '#8fa3c4';
    var downColor = isLight ? '#0284c7' : '#00f0ff';
    var upColor = isLight ? '#059669' : '#10b981';

    var maxVal = Math.max.apply(null, bwDownHistory.concat(bwUpHistory, [10]));
    var padL = 48, padR = 12, padT = 14, padB = 20;
    var pw = w - padL - padR, ph = h - padT - padB;

    ctx.strokeStyle = gridColor;
    ctx.fillStyle = labelColor;
    ctx.font = '11px ui-monospace, monospace';
    ctx.textAlign = 'left';
    ctx.direction = 'ltr';
    ctx.lineWidth = 1;
    for (var g = 0; g <= 4; g++) {
      var gy = padT + (ph * g) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
      ctx.stroke();
      var val = maxVal * (1 - g / 4);
      var lbl = val >= 1024 ? (val / 1024).toFixed(1) + 'M' : val.toFixed(0) + 'K';
      ctx.fillText(lbl, 4, gy + 4);
    }

    function plotSeries(arr, color, fillAlpha) {
      var pts = arr.map(function (v, idx) {
        return { x: padL + (pw * idx) / (arr.length - 1), y: padT + ph - (Math.min(v, maxVal) / maxVal) * ph };
      });
      ctx.beginPath();
      ctx.moveTo(pts[0].x, padT + ph);
      pts.forEach(function (p) { ctx.lineTo(p.x, p.y); });
      ctx.lineTo(pts[pts.length - 1].x, padT + ph);
      ctx.closePath();
      ctx.fillStyle = fillAlpha;
      ctx.fill();

      ctx.beginPath();
      pts.forEach(function (p, i) { if (i === 0) ctx.moveTo(p.x, p.y); else ctx.lineTo(p.x, p.y); });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    plotSeries(bwDownHistory, downColor, isLight ? 'rgba(2,132,199,0.16)' : 'rgba(0,240,255,0.14)');
    plotSeries(bwUpHistory, upColor, isLight ? 'rgba(5,150,105,0.14)' : 'rgba(16,185,129,0.14)');
  }

  function renderBandwidthTable() {
    var tb = document.getElementById('bw-users-tbody');
    if (!tb) return;
    var rows = (bwLastData && bwLastData.clients) || [];
    var q = (document.getElementById('bw-user-search').value || '').trim().toLowerCase();
    var filtered = rows.filter(function (c) {
      if (!q) return true;
      return (c.name || '').toLowerCase().indexOf(q) >= 0 ||
        (c.allowed_ips || []).join(' ').toLowerCase().indexOf(q) >= 0;
    });
    if (filtered.length === 0) {
      tb.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:14px">' + (rows.length === 0 ? 'No subscribers yet' : 'No matching subscribers') + '</td></tr>';
      return;
    }
    tb.innerHTML = filtered.map(function (c) {
      var active = bwSelectedClient && bwSelectedClient === c.id;
      var qInfo = c.traffic_limit_gb > 0
        ? (Number(c.traffic_limit_gb) + ' GB cap')
        : (Number(c.share_percent || 0).toFixed(1) + '%');
      var badge = c.quota_exceeded ? ' <span class="badge badge-warn">Quota</span>' : (!c.enabled ? ' <span class="badge badge-bad">Off</span>' : '');
      return '<tr class="bw-row' + (active ? ' bw-row-active' : '') + '" data-bw-cid="' + esc(c.id) + '">' +
        '<td><strong>' + esc(c.name) + '</strong>' + badge + '</td>' +
        '<td class="bw-down">' + formatBytes(c.traffic_down_bytes) + '</td>' +
        '<td class="bw-up">' + formatBytes(c.traffic_up_bytes) + '</td>' +
        '<td><strong>' + formatBytes(c.traffic_used_bytes) + '</strong></td>' +
        '<td>' + formatRate(c.speed_down_kbps) + ' ↓<br><span class="stat-sub">' + formatRate(c.speed_up_kbps) + ' ↑</span></td>' +
        '<td>' + qInfo + '</td>' +
      '</tr>';
    }).join('');
  }

  function populateBandwidthFilter(clients) {
    var sel = document.getElementById('bw-user-filter');
    if (!sel) return;
    var existing = Array.prototype.map.call(sel.options, function (o) { return o.value + ':' + o.text; }).join('|');
    var target = ['' + ':' + 'All Users (Overall DNS)'].concat((clients || []).map(function (c) { return c.id + ':' + c.name; })).join('|');
    if (existing !== target) {
      sel.innerHTML = '<option value="">All Users (Overall DNS)</option>';
      (clients || []).forEach(function (c) {
        var opt = document.createElement('option');
        opt.value = c.id;
        opt.textContent = c.name;
        sel.appendChild(opt);
      });
    }
    sel.value = bwSelectedClient;
  }

  function selectBandwidthUser(clientID) {
    if (bwSelectedClient === clientID) return;
    bwSelectedClient = clientID || '';
    bwDownHistory = new Array(60).fill(0);
    bwUpHistory = new Array(60).fill(0);
    document.getElementById('bw-user-filter').value = bwSelectedClient;
    document.getElementById('bw-clear-filter').style.display = bwSelectedClient ? 'inline-flex' : 'none';
    refreshBandwidth();
  }

  async function refreshBandwidth() {
    var url = '/api/stats/bandwidth' + (bwSelectedClient ? ('?client_id=' + encodeURIComponent(bwSelectedClient)) : '');
    try {
      var data = await apiJSON(url);
      bwLastData = data;
      populateBandwidthFilter(data.clients || []);

      var sum = data.summary || {};
      var downB = Number(sum.down_bytes || 0);
      var upB = Number(sum.up_bytes || 0);
      var totB = Number(sum.total_bytes || 0);
      var dRate = Number(sum.speed_down_kbps || 0);
      var uRate = Number(sum.speed_up_kbps || 0);

      document.getElementById('bw-down-total').textContent = formatBytes(downB);
      document.getElementById('bw-down-rate').textContent = formatRate(dRate) + ' live';
      document.getElementById('bw-up-total').textContent = formatBytes(upB);
      document.getElementById('bw-up-rate').textContent = formatRate(uRate) + ' live';
      document.getElementById('bw-all-total').textContent = formatBytes(totB);

      var qBar = document.getElementById('bw-quota-bar');
      var qFill = document.getElementById('bw-quota-fill');
      var legacyNote = Number(sum.legacy_unsplit_bytes || 0) > 0 ? (' • ' + formatBytes(sum.legacy_unsplit_bytes) + ' legacy') : '';

      if (bwSelectedClient) {
        document.getElementById('bw-scope-sub').textContent = 'Filtered subscriber: ' + (sum.label || bwSelectedClient) + legacyNote;
        document.getElementById('bw-chart-label').textContent = (sum.label || 'User') + ' • Live';
        var lim = Number(sum.limit_gb || 0);
        if (lim > 0) {
          var pct = Math.min(100, Math.round((totB / (lim * 1073741824)) * 100));
          qBar.style.display = 'block';
          qFill.style.width = pct + '%';
          document.getElementById('bw-all-sub').textContent = pct + '% of ' + lim + ' GB limit' + (sum.quota_exceeded ? ' (Exceeded)' : '');
        } else {
          qBar.style.display = 'none';
          document.getElementById('bw-all-sub').textContent = 'Unlimited quota' + legacyNote;
        }
      } else {
        qBar.style.display = 'none';
        document.getElementById('bw-scope-sub').textContent = 'DNS Gateway & SNI Relay bandwidth across all users' + legacyNote;
        document.getElementById('bw-chart-label').textContent = 'All Users • Live';
        document.getElementById('bw-all-sub').textContent = 'Since boot: ' + formatBytes(data.gateway_down_bytes) + ' ↓ / ' + formatBytes(data.gateway_up_bytes) + ' ↑';
      }

      document.getElementById('bw-clear-filter').style.display = bwSelectedClient ? 'inline-flex' : 'none';

      bwDownHistory.push(dRate);
      bwUpHistory.push(uRate);
      if (bwDownHistory.length > 60) bwDownHistory.shift();
      if (bwUpHistory.length > 60) bwUpHistory.shift();
      drawBWChart();
      renderBandwidthTable();
    } catch (e) {
      if (bwSelectedClient && /not found/i.test(e.message || '')) {
        selectBandwidthUser('');
      }
    }
  }

  document.getElementById('bw-user-filter').addEventListener('change', function () {
    selectBandwidthUser(this.value);
  });
  document.getElementById('bw-clear-filter').addEventListener('click', function () {
    selectBandwidthUser('');
  });
  document.getElementById('bw-user-search').addEventListener('input', renderBandwidthTable);
  document.getElementById('bw-users-tbody').addEventListener('click', function (ev) {
    var tr = ev.target.closest('tr[data-bw-cid]');
    if (!tr) return;
    var cid = tr.getAttribute('data-bw-cid');
    selectBandwidthUser(bwSelectedClient === cid ? '' : cid);
  });

  function formatDuration(sec) {
    var d = Math.floor(sec / 86400); sec %= 86400;
    var h = Math.floor(sec / 3600); sec %= 3600;
    var m = Math.floor(sec / 60); sec %= 60;
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + sec + 's';
    return sec + 's';
  }

  function drawQPSChart() {
    var canvas = document.getElementById('qps-canvas');
    if (!canvas) return;
    var rect = canvas.getBoundingClientRect();
    var dpr = window.devicePixelRatio || 1;
    var w = Math.max(300, Math.floor(rect.width || 600));
    var h = 210;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    var ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    var isLight = document.documentElement.getAttribute('data-theme') === 'light';
    var gridColor = isLight ? 'rgba(15,23,42,0.08)' : 'rgba(148,163,184,0.12)';
    var labelColor = isLight ? '#475569' : '#8fa3c4';
    var strokeColor = isLight ? '#0284c7' : '#00f0ff';

    var maxVal = Math.max.apply(null, qpsHistory.concat([10]));
    var padL = 38, padR = 12, padT = 14, padB = 20;
    var pw = w - padL - padR, ph = h - padT - padB;

    ctx.strokeStyle = gridColor;
    ctx.fillStyle = labelColor;
    ctx.font = '11px ui-monospace, monospace';
    ctx.textAlign = 'left';
    ctx.direction = 'ltr';
    ctx.lineWidth = 1;
    for (var g = 0; g <= 4; g++) {
      var gy = padT + (ph * g) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
      ctx.stroke();
      var val = maxVal * (1 - g / 4);
      ctx.fillText(val.toFixed(0), 4, gy + 4);
    }

    var grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
    grad.addColorStop(0, isLight ? 'rgba(2,132,199,0.28)' : 'rgba(0,240,255,0.28)');
    grad.addColorStop(1, 'rgba(0,240,255,0)');

    ctx.beginPath();
    for (var i = 0; i < qpsHistory.length; i++) {
      var x = padL + (i / (qpsHistory.length - 1)) * pw;
      var y = padT + ph - (qpsHistory[i] / maxVal) * ph;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(padL + pw, padT + ph);
    ctx.lineTo(padL, padT + ph);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
  }
  window.addEventListener('resize', drawQPSChart);

  function renderUpstreams(list) {
    var tb = document.getElementById('upstream-tbody');
    tb.innerHTML = '';
    list.forEach(function (u) {
      var tr = document.createElement('tr');
      tr.innerHTML =
        '<td><code>' + esc(u.address) + '</code></td>' +
        '<td><span class="badge badge-info">' + esc(u.protocol.toUpperCase()) + '</span></td>' +
        '<td>' + Number(u.latency_ms || 0).toFixed(1) + ' ms</td>' +
        '<td>' + u.hits + ' / ' + u.errors + '</td>' +
        '<td>' + (u.healthy ? '<span class="badge badge-ok">Healthy</span>' : '<span class="badge badge-bad">Open</span>') + '</td>' +
        '<td><button class="btn btn-sm btn-danger" data-del-up="' + esc(u.address) + '">✕</button></td>';
      tb.appendChild(tr);
    });
  }

  document.getElementById('up-add-btn').addEventListener('click', async function () {
    var inp = document.getElementById('up-add-input');
    var addr = inp.value.trim();
    if (!addr) return;
    try {
      await apiJSON('/api/upstreams/add', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ address: addr }) });
      inp.value = '';
      toast('Upstream added', 'ok');
      refreshStats();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('upstream-tbody').addEventListener('click', function (e) {
    var btn = e.target.closest('button[data-del-up]');
    if (!btn) return;
    var addr = btn.dataset.delUp;
    openConfirm('Remove Upstream', 'Remove ' + addr + ' from upstream resolvers?', async function () {
      try {
        await apiJSON('/api/upstreams/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ address: addr }) });
        toast('Upstream removed', 'ok');
        refreshStats();
      } catch (err) { toast(err.message, 'err'); }
    });
  });

  // Overview Buttons
  document.getElementById('flush-btn').addEventListener('click', async function () {
    try {
      await apiJSON('/api/cache/flush', { method: 'POST' });
      toast('DNS cache flushed', 'ok');
      refreshStats();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('bench-btn').addEventListener('click', async function (e) {
    var btn = e.currentTarget;
    btn.disabled = true;
    try {
      await apiJSON('/api/benchmark', { method: 'POST' });
      toast('Upstream benchmark running...', 'info');
      setTimeout(refreshStats, 1600);
    } catch (err) { toast(err.message, 'err'); }
    finally { setTimeout(function () { btn.disabled = false; }, 1600); }
  });

  document.getElementById('diag-btn').addEventListener('click', async function (e) {
    var btn = e.currentTarget;
    btn.disabled = true;
    var out = document.getElementById('diag-out');
    out.innerHTML = '<div class="card">Probing gaming endpoints...</div>';
    try {
      var data = await apiJSON('/api/diagnostics/run', { method: 'POST' });
      var html = '<div class="card"><div class="row-between"><h3>Gateway Score: ' + data.score + '% (' + data.passed + '/' + data.total + ')</h3>' +
        '<button class="btn btn-sm" onclick="this.closest(\'.card\').remove()">Close</button></div><table><tbody>';
      (data.results || []).forEach(function (r) {
        html += '<tr><td>' + esc(r.name) + '</td><td><code>' + esc(r.addr) + '</code></td><td>' +
          (r.reachable ? '<span class="badge badge-ok">' + r.latency_ms + ' ms</span>' : '<span class="badge badge-bad">Failed</span>') + '</td></tr>';
      });
      html += '</tbody></table></div>';
      out.innerHTML = html;
    } catch (err) {
      out.innerHTML = '';
      toast(err.message, 'err');
    } finally { btn.disabled = false; }
  });

  function populatePolicyTestClients() {
    var sel = document.getElementById('pol-test-client');
    if (!sel) return;
    var cur = sel.value;
    sel.innerHTML = '<option value="">Global Server Rules</option>';
    clientsCache.forEach(function (c) {
      var opt = document.createElement('option');
      opt.value = c.id;
      opt.textContent = c.name + (c.enabled ? '' : ' (Disabled)');
      sel.appendChild(opt);
    });
    if (cur) sel.value = cur;
  }

  // Clients
  async function loadClients() {
    try {
      var data = await apiJSON('/api/clients');
      clientsCache = data.clients || [];
      document.getElementById('allow-all-chk').checked = !!data.allow_all;
      renderClients();
      populatePolicyTestClients();
    } catch (e) { toast('Load clients failed: ' + e.message, 'err'); }
  }

  function clientState(c) {
    var exp = c.expires_at && !c.expires_at.startsWith('0001') && new Date(c.expires_at) < new Date();
    if (exp) return 'expired';
    if (!c.enabled) return 'disabled';
    if (c.quota_exceeded) return 'quota';
    return 'active';
  }

  function renderClients() {
    var q = (document.getElementById('client-search').value || '').toLowerCase();
    var flt = document.getElementById('client-filter').value;
    var tb = document.getElementById('clients-tbody');
    tb.innerHTML = '';
    var shown = 0;

    clientsCache.forEach(function (c) {
      var st = clientState(c);
      if (flt !== 'all' && st !== flt) return;
      var hay = (c.name + ' ' + (c.allowed_ips || []).join(' ') + ' ' + (c.note || '')).toLowerCase();
      if (q && hay.indexOf(q) < 0) return;
      shown++;

      var usedGB = (c.traffic_used_bytes / 1073741824).toFixed(2);
      var quotaHtml = c.traffic_limit_gb > 0
        ? (usedGB + ' / ' + c.traffic_limit_gb + ' GB<div class="bar"><div style="width:' + Math.min(100, Math.round((c.traffic_used_bytes / (c.traffic_limit_gb * 1073741824)) * 100)) + '%"></div></div>')
        : (usedGB + ' GB <span class="stat-sub">(∞)</span>');
      var expStr = (!c.expires_at || c.expires_at.startsWith('0001')) ? 'Lifetime' : c.expires_at.slice(0, 10);
      var badge = '<span class="badge badge-ok">Active</span>';
      if (st === 'disabled') badge = '<span class="badge badge-bad">Disabled</span>';
      if (st === 'expired') badge = '<span class="badge badge-bad">Expired</span>';
      if (st === 'quota') badge = '<span class="badge badge-warn">Quota</span>';

      var policyBadges = [];
      var ov = c.policy_overrides || {};
      var ovKeys = Object.keys(ov);
      if (ov.enable_downloads === true) policyBadges.push('<span class="badge badge-ok">Downloads ON</span>');
      else if (ov.enable_downloads === false) policyBadges.push('<span class="badge badge-warn">Downloads OFF</span>');
      var otherOv = ovKeys.filter(function (k) { return k !== 'enable_downloads'; }).length;
      if (otherOv > 0) policyBadges.push('<span class="badge badge-info">' + otherOv + ' override' + (otherOv > 1 ? 's' : '') + '</span>');
      if (c.policy_mode === 'only') policyBadges.push('<span class="badge badge-warn">Only: ' + ((c.custom_policies || []).length) + '</span>');
      if ((c.custom_proxied && c.custom_proxied.length) || (c.custom_direct && c.custom_direct.length) || (c.custom_blocked && c.custom_blocked.length)) {
        policyBadges.push('<span class="badge badge-info">Custom Domains</span>');
      }

      var tr = document.createElement('tr');
      tr.innerHTML =
        '<td><strong>' + esc(c.name) + '</strong><div class="stat-sub">' + esc(c.sync_mode || 'secret') + (c.note ? ' • ' + esc(c.note) : '') + '</div>' +
          (policyBadges.length ? '<div class="row" style="gap:4px;margin-top:4px">' + policyBadges.join('') + '</div>' : '') +
        '</td>' +
        '<td><code>' + esc((c.allowed_ips || []).join(', ') || 'None') + '</code></td>' +
        '<td>' + quotaHtml + '</td>' +
        '<td>' + expStr + '</td>' +
        '<td>' + badge + '</td>' +
        '<td class="row">' +
          '<button class="btn btn-sm" data-act="card" data-id="' + c.id + '">Card</button>' +
          '<button class="btn btn-sm" data-act="edit" data-id="' + c.id + '">Edit</button>' +
          '<button class="btn btn-sm" data-act="toggle" data-id="' + c.id + '" data-en="' + (!c.enabled) + '">' + (c.enabled ? 'Disable' : 'Enable') + '</button>' +
          '<button class="btn btn-sm" data-act="reset" data-id="' + c.id + '">Reset GB</button>' +
          '<button class="btn btn-sm btn-danger" data-act="del" data-id="' + c.id + '">Delete</button>' +
        '</td>';
      tb.appendChild(tr);
    });
    document.getElementById('clients-summary').textContent = shown + ' / ' + clientsCache.length + ' subscribers';
  }
  document.getElementById('client-search').addEventListener('input', renderClients);
  document.getElementById('client-filter').addEventListener('change', renderClients);

  document.getElementById('clients-tbody').addEventListener('click', async function (e) {
    var btn = e.target.closest('button[data-act]');
    if (!btn) return;
    var act = btn.dataset.act, id = btn.dataset.id;
    var c = clientsCache.find(function (x) { return x.id === id; });
    if (!c) return;

    if (act === 'card') {
      showClientCard(c);
    } else if (act === 'edit') {
      await openEditClientModal(c);
    } else if (act === 'toggle') {
      try {
        await apiJSON('/api/clients/toggle', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id, enabled: btn.dataset.en === 'true' }) });
        toast('Subscriber updated', 'ok');
        loadClients();
      } catch (err) { toast(err.message, 'err'); }
    } else if (act === 'reset') {
      try {
        await apiJSON('/api/clients/' + id + '/reset-traffic', { method: 'POST' });
        toast('Traffic counter reset', 'ok');
        loadClients();
      } catch (err) { toast(err.message, 'err'); }
    } else if (act === 'del') {
      openConfirm('Delete Subscriber', 'Permanently delete "' + c.name + '"? Their portal token and bound IPs will stop working.', async function () {
        try {
          await apiJSON('/api/clients/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id }) });
          toast('Subscriber deleted', 'ok');
          loadClients();
        } catch (err) { toast(err.message, 'err'); }
      });
    }
  });

  function showClientCard(c) {
    activeCardClient = c;
    var origin = (cfgCache && cfgCache.subscription_origin) || location.origin;
    var portal = origin + '/sub/' + c.token;
    var linkEl = document.getElementById('card-portal-link');
    linkEl.textContent = portal;
    linkEl.href = portal;
    document.getElementById('card-secret-val').textContent = c.register_secret || 'N/A (1-Tap Mode)';
    document.getElementById('card-qr').src = '/sub/' + c.token + '/qr/portal.svg';
    renderCardText();
    document.getElementById('card-modal').classList.add('open');
  }

  function renderCardText() {
    if (!activeCardClient) return;
    var c = activeCardClient;
    var origin = (cfgCache && cfgCache.subscription_origin) || location.origin;
    var portal = origin + '/sub/' + c.token;
    var dnsIP = (cfgCache && cfgCache.server && cfgCache.server.public_ip) || location.hostname;
    if (activeCardLang === 'fa') {
      document.getElementById('card-text').value =
        '⚡ اشتراک گیمینگ PowerGamesDNS\n' +
        '👤 کاربر: ' + c.name + '\n' +
        '🌐 دی‌ان‌اس اصلی: ' + dnsIP + '\n' +
        '🌐 دی‌ان‌اس دوم: 1.1.1.1\n' +
        '🔗 پورتال و ثبت آی‌پی: ' + portal + '\n' +
        (c.sync_mode === 'one_tap' ? '📡 همگام‌سازی آی‌پی: تک‌کلیک داخل پورتال\n' : ('🔑 کد ثبت آی‌پی: ' + (c.register_secret || '') + '\n')) +
        '📱 پروفایل آیفون/مک: ' + portal + '/profile.mobileconfig';
    } else {
      document.getElementById('card-text').value =
        '⚡ PowerGamesDNS Gaming Access\n' +
        '👤 Account: ' + c.name + '\n' +
        '🌐 Primary DNS: ' + dnsIP + '\n' +
        '🌐 Secondary DNS: 1.1.1.1\n' +
        '🔗 Subscriber Portal: ' + portal + '\n' +
        (c.sync_mode === 'one_tap' ? '📡 IP Sync: 1-Tap inside Portal\n' : ('🔑 Registration Secret: ' + (c.register_secret || '') + '\n')) +
        '📱 Apple Profile: ' + portal + '/profile.mobileconfig';
    }
  }

  document.getElementById('card-lang-en').addEventListener('click', function () { activeCardLang = 'en'; renderCardText(); });
  document.getElementById('card-lang-fa').addEventListener('click', function () { activeCardLang = 'fa'; renderCardText(); });
  document.getElementById('copy-card-btn').addEventListener('click', function () { copyText(document.getElementById('card-text').value, 'Access card'); });
  document.getElementById('close-card-modal').addEventListener('click', function () { document.getElementById('card-modal').classList.remove('open'); });
  document.getElementById('card-secret-rot-btn').addEventListener('click', function () {
    if (!activeCardClient) return;
    openConfirm('Rotate Registration Secret', 'Generate a new registration secret for ' + activeCardClient.name + '?', async function () {
      try {
        var updated = await apiJSON('/api/clients/' + activeCardClient.id + '/regenerate-register-secret', { method: 'POST' });
        activeCardClient = updated;
        showClientCard(updated);
        loadClients();
        toast('Registration secret rotated', 'ok');
      } catch (e) { toast(e.message, 'err'); }
    });
  });

  // Add Client Modal
  document.querySelectorAll('[data-days-preset]').forEach(function (b) {
    b.addEventListener('click', function () { document.getElementById('nc-days').value = b.dataset.daysPreset; });
  });
  document.getElementById('open-add-client').addEventListener('click', function () {
    if (cfgCache && cfgCache.subscription) {
      document.getElementById('nc-sync').value = cfgCache.subscription.default_sync_mode || 'secret';
    }
    document.getElementById('nc-policy-mode').value = 'inherit';
    document.getElementById('nc-allow-downloads').checked = false;
    document.getElementById('add-client-modal').classList.add('open');
  });
  document.getElementById('close-add-client').addEventListener('click', function () { document.getElementById('add-client-modal').classList.remove('open'); });
  document.getElementById('submit-add-client').addEventListener('click', async function (e) {
    var btn = e.currentTarget;
    btn.disabled = true;
    try {
      var ips = document.getElementById('nc-ips').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var polMode = document.getElementById('nc-policy-mode').value || 'inherit';
      var allowDL = document.getElementById('nc-allow-downloads').checked;
      var payload = {
        name: document.getElementById('nc-name').value.trim(),
        allowed_ips: ips,
        days: parseInt(document.getElementById('nc-days').value || '30', 10),
        traffic_limit_gb: parseFloat(document.getElementById('nc-quota').value || '0'),
        traffic_reset_cycle: document.getElementById('nc-cycle').value,
        sync_mode: document.getElementById('nc-sync').value,
        policy_mode: polMode,
        note: document.getElementById('nc-note').value.trim()
      };
      if (allowDL) {
        payload.policy_overrides = { enable_downloads: true };
        if (polMode === 'only') payload.custom_policies = ['enable_downloads'];
      }
      var created = await apiJSON('/api/clients/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      document.getElementById('add-client-modal').classList.remove('open');
      document.getElementById('nc-name').value = '';
      document.getElementById('nc-ips').value = '';
      document.getElementById('nc-note').value = '';
      document.getElementById('nc-allow-downloads').checked = false;
      toast('Subscriber created', 'ok');
      await loadClients();
      showClientCard(created);
    } catch (err) { toast(err.message, 'err'); }
    finally { btn.disabled = false; }
  });

  // Edit Client Modal
  var ecPolicyState = { mode: 'inherit', allow: {}, overrides: {} };

  function renderEditClientPolicies() {
    var polBox = document.getElementById('ec-policies');
    var q = (document.getElementById('ec-pol-search').value || '').toLowerCase();
    var mode = ecPolicyState.mode;
    polBox.innerHTML = '';

    var ordered = policiesCache.slice().sort(function (a, b) {
      if (a.key === 'enable_downloads') return -1;
      if (b.key === 'enable_downloads') return 1;
      return 0;
    });

    ordered.forEach(function (p) {
      var hay = (p.name + ' ' + p.category + ' ' + (p.domains || []).join(' ')).toLowerCase();
      if (q && hay.indexOf(q) < 0) return;

      var val = '';
      if (ecPolicyState.overrides[p.key] === true) val = 'on';
      else if (ecPolicyState.overrides[p.key] === false) val = 'off';
      else if (mode === 'only' && ecPolicyState.allow[p.key]) val = 'allow';

      var row = document.createElement('div');
      row.className = 'rule-row';
      row.innerHTML =
        '<div style="min-width:0;flex:1">' +
          '<div class="row" style="gap:6px"><strong style="font-size:.82rem">' + esc(p.name) + '</strong>' +
            '<span class="badge ' + (p.enabled ? 'badge-ok' : 'badge-bad') + '">Global: ' + (p.enabled ? 'ON' : 'OFF') + '</span>' +
          '</div>' +
          '<div class="stat-sub">' + esc(p.category) + ' • ' + p.domain_count + ' rules</div>' +
        '</div>' +
        '<select data-ec-pol="' + esc(p.key) + '" style="width:175px;flex-shrink:0;padding:6px 8px;font-size:.8rem">' +
          (mode === 'only'
            ? ('<option value=""' + (val === '' ? ' selected' : '') + '>Not Allowed</option>' +
               '<option value="allow"' + (val === 'allow' || val === 'on' ? ' selected' : '') + '>Allow Preset</option>' +
               '<option value="off"' + (val === 'off' ? ' selected' : '') + '>Force OFF</option>')
            : ('<option value=""' + (val === '' ? ' selected' : '') + '>Inherit Global</option>' +
               '<option value="on"' + (val === 'on' ? ' selected' : '') + '>Force Enable (ON)</option>' +
               '<option value="off"' + (val === 'off' ? ' selected' : '') + '>Force Disable (OFF)</option>')) +
        '</select>';
      polBox.appendChild(row);
    });
  }

  async function openEditClientModal(c) {
    if (policiesCache.length === 0) {
      try {
        var pd = await apiJSON('/api/policies');
        policiesCache = pd.policies || [];
      } catch (e) {}
    }
    document.getElementById('ec-id').value = c.id;
    document.getElementById('ec-name').value = c.name || '';
    document.getElementById('ec-ips').value = (c.allowed_ips || []).join('\n');
    document.getElementById('ec-days-add').value = 0;
    document.getElementById('ec-quota').value = c.traffic_limit_gb || 0;
    document.getElementById('ec-cycle').value = c.traffic_reset_cycle || '';
    document.getElementById('ec-sync').value = c.sync_mode || 'secret';
    document.getElementById('ec-enabled').checked = !!c.enabled;
    document.getElementById('ec-lifetime').checked = false;
    document.getElementById('ec-note').value = c.note || '';
    document.getElementById('ec-custom-proxied').value = (c.custom_proxied || []).join('\n');
    document.getElementById('ec-custom-direct').value = (c.custom_direct || []).join('\n');
    document.getElementById('ec-custom-blocked').value = (c.custom_blocked || []).join('\n');

    var recs = [];
    if (c.custom_records) {
      Object.keys(c.custom_records).forEach(function (k) { recs.push(k + '=' + c.custom_records[k]); });
    }
    document.getElementById('ec-records').value = recs.join('\n');

    var effMode = c.policy_mode || ((c.custom_policies && c.custom_policies.length) ? 'only' : 'inherit');
    ecPolicyState = { mode: effMode, allow: {}, overrides: {} };
    (c.custom_policies || []).forEach(function (p) {
      var found = policiesCache.find(function (x) { return x.key === p || x.name === p; });
      ecPolicyState.allow[found ? found.key : p] = true;
    });
    if (c.policy_overrides) {
      Object.keys(c.policy_overrides).forEach(function (k) {
        var found = policiesCache.find(function (x) { return x.key === k || x.name === k; });
        ecPolicyState.overrides[found ? found.key : k] = !!c.policy_overrides[k];
      });
    }
    document.getElementById('ec-policy-mode').value = effMode;
    document.getElementById('ec-pol-search').value = '';
    renderEditClientPolicies();
    document.getElementById('edit-client-modal').classList.add('open');
  }

  document.getElementById('ec-policy-mode').addEventListener('change', function (e) {
    ecPolicyState.mode = e.target.value;
    renderEditClientPolicies();
  });
  document.getElementById('ec-pol-search').addEventListener('input', renderEditClientPolicies);
  document.getElementById('ec-policies').addEventListener('change', function (e) {
    var key = e.target.dataset.ecPol;
    if (!key) return;
    var v = e.target.value;
    delete ecPolicyState.overrides[key];
    delete ecPolicyState.allow[key];
    if (v === 'on') ecPolicyState.overrides[key] = true;
    else if (v === 'off') ecPolicyState.overrides[key] = false;
    else if (v === 'allow') ecPolicyState.allow[key] = true;
  });

  document.getElementById('close-edit-client').addEventListener('click', function () { document.getElementById('edit-client-modal').classList.remove('open'); });
  document.getElementById('submit-edit-client').addEventListener('click', async function (e) {
    var btn = e.currentTarget;
    btn.disabled = true;
    try {
      var id = document.getElementById('ec-id').value;
      var ips = document.getElementById('ec-ips').value.split(/[\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
      var pols = [];
      if (ecPolicyState.mode === 'only') {
        Object.keys(ecPolicyState.allow).forEach(function (k) { if (ecPolicyState.allow[k]) pols.push(k); });
        Object.keys(ecPolicyState.overrides).forEach(function (k) {
          if (ecPolicyState.overrides[k] === true && pols.indexOf(k) < 0) pols.push(k);
        });
      }
      var lines = function (elId) {
        return document.getElementById(elId).value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
      };
      var recs = {};
      lines('ec-records').forEach(function (line) {
        var idx = line.indexOf('=');
        if (idx > 0) recs[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      });
      await apiJSON('/api/clients/' + id, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: document.getElementById('ec-name').value.trim(),
          allowed_ips: ips,
          days_to_add: parseInt(document.getElementById('ec-days-add').value || '0', 10),
          lifetime: document.getElementById('ec-lifetime').checked,
          traffic_limit_gb: parseFloat(document.getElementById('ec-quota').value || '0'),
          traffic_reset_cycle: document.getElementById('ec-cycle').value,
          sync_mode: document.getElementById('ec-sync').value,
          enabled: document.getElementById('ec-enabled').checked,
          policy_mode: ecPolicyState.mode,
          policy_overrides: ecPolicyState.overrides,
          custom_policies: pols,
          custom_proxied: lines('ec-custom-proxied'),
          custom_direct: lines('ec-custom-direct'),
          custom_blocked: lines('ec-custom-blocked'),
          custom_records: recs,
          note: document.getElementById('ec-note').value.trim()
        })
      });
      document.getElementById('edit-client-modal').classList.remove('open');
      toast('Subscriber saved', 'ok');
      loadClients();
    } catch (err) { toast(err.message, 'err'); }
    finally { btn.disabled = false; }
  });

  document.getElementById('allow-all-chk').addEventListener('change', async function (e) {
    var val = e.target.checked;
    try {
      await apiJSON('/api/access/mode', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ allow_all: val }) });
      toast(val ? 'Whitelist disabled (Allow All ON)' : 'Whitelist enabled', val ? 'info' : 'ok');
    } catch (err) {
      e.target.checked = !val;
      toast(err.message, 'err');
    }
  });

  // Policies + Inspector + Live Domain Tester
  async function loadPolicies() {
    try {
      var data = await apiJSON('/api/policies');
      policiesCache = data.policies || [];
      if (clientsCache.length === 0) loadClients(); else populatePolicyTestClients();
      renderPolicyCategories();
      renderPolicies();
      if (activeInspectKey) {
        var cur = policiesCache.find(function (x) { return x.key === activeInspectKey; });
        if (cur && document.getElementById('policy-inspect-modal').classList.contains('open')) {
          renderInspectModal(cur);
        }
      }
    } catch (e) { toast('Load policies failed: ' + e.message, 'err'); }
  }

  function policyActionBadge(act) {
    if (act === 'BLOCK') return '<span class="badge badge-bad">BLOCK</span>';
    if (act === 'BANDWIDTH_VETO') return '<span class="badge badge-warn">VETO / PROXY</span>';
    if (act === 'CUSTOM_RECORD') return '<span class="badge badge-info">CUSTOM RECORD</span>';
    if (act === 'DIRECT') return '<span class="badge badge-ok">DIRECT</span>';
    return '<span class="badge badge-info">PROXY</span>';
  }

  function renderPolicyCategories() {
    var cats = { All: true };
    policiesCache.forEach(function (p) { if (p.category) cats[p.category] = true; });
    var box = document.getElementById('policy-cats');
    box.innerHTML = '';
    Object.keys(cats).forEach(function (cat) {
      var b = document.createElement('button');
      b.className = 'btn btn-sm btn-pill' + (activePolicyCat === cat ? ' active' : '');
      b.textContent = cat;
      b.addEventListener('click', function () { activePolicyCat = cat; renderPolicyCategories(); renderPolicies(); });
      box.appendChild(b);
    });
  }

  function renderPolicies() {
    var q = (document.getElementById('policy-search').value || '').toLowerCase();
    var grid = document.getElementById('policy-grid');
    grid.innerHTML = '';
    policiesCache.forEach(function (p) {
      if (activePolicyCat !== 'All' && p.category !== activePolicyCat) return;
      var doms = p.domains || [];
      var hay = (p.name + ' ' + p.category + ' ' + (p.description || '') + ' ' + doms.join(' ')).toLowerCase();
      if (q && hay.indexOf(q) < 0) return;

      var preview = doms.slice(0, 3).map(function (d) { return '<span class="chip">' + esc(d) + '</span>'; }).join('');
      if (doms.length > 3) preview += '<span class="chip">+' + (doms.length - 3) + ' more</span>';

      var div = document.createElement('div');
      div.className = 'policy-item';
      div.innerHTML =
        '<div style="min-width:0;flex:1">' +
          '<div class="row" style="gap:6px"><strong>' + esc(p.name) + '</strong>' + policyActionBadge(p.action) + '</div>' +
          '<div class="stat-sub">' + esc(p.category) + ' • ' + p.domain_count + ' rules</div>' +
          '<div class="stat-sub">' + esc(p.description || '') + '</div>' +
          '<div class="domain-chips">' + preview + '</div>' +
        '</div>' +
        '<div style="display:grid;gap:8px;justify-items:end;flex-shrink:0">' +
          '<label class="switch"><input type="checkbox" ' + (p.enabled ? 'checked' : '') + ' data-pol-key="' + esc(p.key) + '"><span class="slider"></span></label>' +
          '<button class="btn btn-sm" data-inspect-pol="' + esc(p.key) + '">Inspect (' + p.domain_count + ')</button>' +
        '</div>';
      grid.appendChild(div);
    });
  }
  document.getElementById('policy-search').addEventListener('input', renderPolicies);

  function renderInspectModal(p) {
    activeInspectKey = p.key;
    document.getElementById('pi-title').textContent = p.name;
    document.getElementById('pi-desc').textContent = p.description || '';
    document.getElementById('pi-meta').innerHTML =
      policyActionBadge(p.action) +
      '<span class="badge badge-info">' + esc(p.category) + '</span>' +
      '<span class="badge ' + (p.enabled ? 'badge-ok' : 'badge-bad') + '">' + (p.enabled ? 'Enabled' : 'Disabled') + '</span>' +
      '<span class="stat-sub">' + (p.domains || []).length + ' rules</span>';

    var toggleBtn = document.getElementById('pi-toggle-btn');
    toggleBtn.textContent = p.enabled ? 'Disable Preset' : 'Enable Preset';
    toggleBtn.className = 'btn btn-sm ' + (p.enabled ? 'btn-danger' : 'btn-primary');

    var exclBox = document.getElementById('pi-exclusions');
    if (p.exclusions && p.exclusions.length > 0) {
      exclBox.style.display = 'block';
      exclBox.innerHTML = '<strong>Built-in Bypass / Safety Exceptions:</strong> ' + p.exclusions.map(esc).join(' • ');
    } else {
      exclBox.style.display = 'none';
      exclBox.textContent = '';
    }

    var q = (document.getElementById('pi-search').value || '').toLowerCase();
    var listEl = document.getElementById('pi-rules-list');
    listEl.innerHTML = '';
    var doms = p.domains || [];
    var shown = 0;
    doms.forEach(function (pat) {
      if (q && pat.toLowerCase().indexOf(q) < 0) return;
      shown++;
      var sample = pat.replace(/^\*\./, '');
      var row = document.createElement('div');
      row.className = 'rule-row';
      row.innerHTML =
        '<code>' + esc(pat) + '</code>' +
        '<div class="row">' +
          '<button class="btn btn-sm" data-pi-copy="' + esc(pat) + '">Copy</button>' +
          '<button class="btn btn-sm btn-primary" data-pi-test="' + esc(sample) + '">Test</button>' +
        '</div>';
      listEl.appendChild(row);
    });
    if (shown === 0) {
      listEl.innerHTML = '<div class="rule-row"><span class="stat-sub">No matching rules inside preset.</span></div>';
    }
  }

  function openInspectModal(key) {
    var p = policiesCache.find(function (x) { return x.key === key; });
    if (!p) return;
    document.getElementById('pi-search').value = '';
    var testOut = document.getElementById('pi-test-out');
    testOut.classList.remove('open');
    testOut.innerHTML = '';
    renderInspectModal(p);
    document.getElementById('policy-inspect-modal').classList.add('open');
  }

  function formatPolicyTestHTML(res) {
    var html =
      '<div class="row-between">' +
        '<div class="row">' + policyActionBadge(res.action) +
          '<code>' + esc(res.domain) + '</code>' +
          '<span class="stat-sub">Rule: <strong>' + esc(res.matched_rule) + '</strong>' +
          (res.matched_pattern ? ' (<code>' + esc(res.matched_pattern) + '</code>)' : '') +
          '</span>' +
        '</div>' +
        '<span class="stat-sub">DNS Answer: <code>' + esc(res.effective_answer) + '</code></span>' +
      '</div>';

    if (res.client_name) {
      html += '<div class="stat-sub" style="margin-top:6px">Evaluated for subscriber: <strong>' + esc(res.client_name) + '</strong></div>';
    }

    if (res.matching_presets && res.matching_presets.length > 0) {
      html += '<div class="row" style="margin-top:8px"><span class="stat-sub">Presets containing domain:</span>';
      res.matching_presets.forEach(function (mp) {
        html += '<button type="button" class="btn btn-sm" data-jump-inspect="' + esc(mp.key) + '">' +
          esc(mp.name) + ' (' + (mp.enabled ? 'ON' : 'OFF') + ')</button>';
      });
      html += '</div>';
    }

    if (res.probed) {
      var dnsLine = '';
      if (res.upstream_error) {
        dnsLine = '<span class="badge badge-bad">Upstream Error</span> ' + esc(res.upstream_error);
      } else {
        var ips = (res.upstream_ips && res.upstream_ips.length) ? res.upstream_ips.join(', ') : 'No A/AAAA';
        dnsLine = '<span class="badge badge-ok">Upstream ' + esc(res.upstream_rcode || 'OK') + ' (' + Number(res.upstream_rtt_ms || 0).toFixed(1) + ' ms)</span> <code>' + esc(ips) + '</code>';
        if (res.sni_443_reachable === true) {
          dnsLine += ' • <span class="badge badge-ok">TCP :443 ' + Number(res.sni_443_rtt_ms || 0).toFixed(1) + ' ms</span>';
        } else if (res.sni_443_reachable === false) {
          dnsLine += ' • <span class="badge badge-bad">TCP :443 Failed</span>';
        }
      }
      html += '<div class="row" style="margin-top:8px">' + dnsLine + '</div>';
    }
    return html;
  }

  async function runDomainPolicyTest(rawDomain, targetBox, probeOverride) {
    var dom = (rawDomain || '').trim();
    if (!dom) { toast('Enter a domain or URL to test', 'err'); return; }
    var probe = typeof probeOverride === 'boolean' ? probeOverride : document.getElementById('pol-test-probe').checked;
    var clientId = document.getElementById('pol-test-client').value;
    targetBox.classList.add('open');
    targetBox.innerHTML = '<div class="stat-sub">Evaluating policy rules' + (probe ? ' & probing upstream/TCP:443' : '') + '...</div>';
    try {
      var res = await apiJSON('/api/policies/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: dom, client_id: clientId, probe: probe })
      });
      targetBox.innerHTML = formatPolicyTestHTML(res);
    } catch (err) {
      targetBox.innerHTML = '<div class="badge badge-bad">Error</div> <span class="stat-sub">' + esc(err.message) + '</span>';
      toast(err.message, 'err');
    }
  }

  document.getElementById('pol-test-btn').addEventListener('click', function () {
    runDomainPolicyTest(document.getElementById('pol-test-domain').value, document.getElementById('pol-test-result'));
  });
  document.getElementById('pol-test-domain').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      document.getElementById('pol-test-btn').click();
    }
  });
  document.getElementById('pol-test-result').addEventListener('click', function (e) {
    var jb = e.target.closest('button[data-jump-inspect]');
    if (jb) openInspectModal(jb.dataset.jumpInspect);
  });

  document.getElementById('close-pi-modal').addEventListener('click', function () {
    document.getElementById('policy-inspect-modal').classList.remove('open');
  });
  document.getElementById('pi-search').addEventListener('input', function () {
    var p = policiesCache.find(function (x) { return x.key === activeInspectKey; });
    if (p) renderInspectModal(p);
  });
  document.getElementById('pi-copy-btn').addEventListener('click', function () {
    var p = policiesCache.find(function (x) { return x.key === activeInspectKey; });
    if (p && p.domains) copyText(p.domains.join('\n'), p.name + ' rules');
  });
  document.getElementById('pi-toggle-btn').addEventListener('click', async function () {
    var p = policiesCache.find(function (x) { return x.key === activeInspectKey; });
    if (!p) return;
    var next = !p.enabled;
    try {
      await apiJSON('/api/policies', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: p.key, enabled: next }) });
      p.enabled = next;
      renderInspectModal(p);
      renderPolicies();
      toast(p.name + (next ? ' enabled' : ' disabled'), 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });
  document.getElementById('pi-rules-list').addEventListener('click', function (e) {
    var cb = e.target.closest('button[data-pi-copy]');
    if (cb) { copyText(cb.dataset.piCopy, 'Pattern'); return; }
    var tb = e.target.closest('button[data-pi-test]');
    if (tb) {
      document.getElementById('pol-test-domain').value = tb.dataset.piTest;
      runDomainPolicyTest(tb.dataset.piTest, document.getElementById('pi-test-out'));
    }
  });

  document.getElementById('policy-grid').addEventListener('click', function (e) {
    var ib = e.target.closest('button[data-inspect-pol]');
    if (ib) openInspectModal(ib.dataset.inspectPol);
  });

  document.getElementById('policy-grid').addEventListener('change', async function (e) {
    var key = e.target.dataset.polKey;
    if (!key) return;
    var enabled = e.target.checked;
    try {
      await apiJSON('/api/policies', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: key, enabled: enabled }) });
      var found = policiesCache.find(function (x) { return x.key === key; });
      if (found) found.enabled = enabled;
      toast((found ? found.name : key) + (enabled ? ' enabled' : ' disabled'), 'ok');
    } catch (err) {
      e.target.checked = !enabled;
      toast(err.message, 'err');
    }
  });

  document.getElementById('pol-all-gaming').addEventListener('click', async function () {
    var overrides = {};
    policiesCache.forEach(function (p) {
      if (p.category === 'Gaming' || p.category === 'Consoles' || p.category === 'Platforms') {
        overrides[p.key] = true;
        p.enabled = true;
      }
    });
    try {
      await apiJSON('/api/config/rules', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ overrides: overrides }) });
      renderPolicies();
      toast('All gaming & console presets enabled', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('save-custom-rules').addEventListener('click', async function () {
    var lines = function (id) {
      return document.getElementById(id).value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    };
    var recs = {};
    lines('r-records').forEach(function (line) {
      var idx = line.indexOf('=');
      if (idx > 0) recs[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    });
    try {
      await apiJSON('/api/config/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          custom_proxied: lines('r-proxied'),
          custom_direct: lines('r-direct'),
          custom_blocked: lines('r-blocked'),
          custom_records: recs
        })
      });
      toast('Custom rules saved & cache flushed', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  // Live SSE Stream
  async function connectSSE() {
    var badge = document.getElementById('sse-badge');
    try {
      var data = await apiJSON('/api/auth/sse-ticket', { method: 'POST' });
      var es = new EventSource(ADMIN_BASE + '/api/stream/queries?ticket=' + encodeURIComponent(data.ticket));
      es.onopen = function () { badge.textContent = streamPaused ? 'Paused' : 'Live'; badge.className = 'badge badge-ok'; };
      es.addEventListener('history', function (ev) {
        var list = JSON.parse(ev.data || '[]');
        streamRows = list.slice(-100).reverse();
        renderStream();
      });
      es.addEventListener('query', function (ev) {
        if (streamPaused) return;
        streamRows.unshift(JSON.parse(ev.data));
        if (streamRows.length > 200) streamRows.pop();
        renderStream();
      });
      es.onerror = function () {
        badge.textContent = 'Reconnecting...';
        badge.className = 'badge badge-warn';
        es.close();
        setTimeout(connectSSE, 4000);
      };
    } catch (e) {
      badge.textContent = 'Disconnected';
      badge.className = 'badge badge-bad';
      setTimeout(connectSSE, 5000);
    }
  }

  function renderStream() {
    var filter = (document.getElementById('stream-filter').value || '').toLowerCase();
    var proto = document.getElementById('stream-proto').value;
    var tb = document.getElementById('stream-tbody');
    tb.innerHTML = '';
    streamRows.forEach(function (q) {
      if (proto && q.protocol !== proto) return;
      var line = (q.domain + ' ' + q.client_ip + ' ' + q.account_name + ' ' + q.action + ' ' + q.rule_matched).toLowerCase();
      if (filter && line.indexOf(filter) < 0) return;
      var tr = document.createElement('tr');
      var cls = q.action === 'PROXY' ? 'badge-info' : (q.action === 'BLOCK' || q.action === 'REFUSED' || q.action === 'QUOTA' ? 'badge-bad' : 'badge-ok');
      tr.innerHTML =
        '<td>' + esc((q.timestamp || '').slice(11, 19)) + '</td>' +
        '<td>' + esc(q.account_name) + ' <span class="stat-sub">' + esc(q.client_ip) + '</span></td>' +
        '<td>' + esc(q.protocol) + '</td>' +
        '<td><code>' + esc(q.domain) + '</code></td>' +
        '<td>' + esc(q.rule_matched) + '</td>' +
        '<td><span class="badge ' + cls + '">' + esc(q.action) + '</span></td>' +
        '<td>' + Number(q.latency_ms || 0).toFixed(2) + ' ms</td>';
      tb.appendChild(tr);
    });
  }
  document.getElementById('stream-toggle').addEventListener('click', function (e) {
    streamPaused = !streamPaused;
    e.target.textContent = streamPaused ? 'Resume' : 'Pause';
    document.getElementById('sse-badge').textContent = streamPaused ? 'Paused' : 'Live';
  });
  document.getElementById('stream-clear').addEventListener('click', function () { streamRows = []; renderStream(); });
  document.getElementById('stream-export').addEventListener('click', function () {
    var blob = new Blob([JSON.stringify(streamRows, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'powergamesdns-queries.json';
    a.click();
  });
  document.getElementById('stream-filter').addEventListener('input', renderStream);
  document.getElementById('stream-proto').addEventListener('change', renderStream);

  // API Tab
  function renderApiSnippet() {
    var key = (cfgCache && cfgCache.server && cfgCache.server.api_key) || 'YOUR_API_KEY';
    var base = location.origin + ADMIN_BASE + '/api/v2';
    var snips = {
      curl: 'curl -H "X-API-Key: ' + key + '" \\\n  ' + base + '/status',
      python: 'import requests\n\nr = requests.get("' + base + '/clients", headers={"X-API-Key": "' + key + '"})\nprint(r.json())',
      node: 'const res = await fetch("' + base + '/clients", {\n  headers: { "X-API-Key": "' + key + '" }\n});\nconsole.log(await res.json());'
    };
    document.getElementById('api-snippet').textContent = snips[activeSnipLang] || snips.curl;
  }
  document.querySelectorAll('[data-snip]').forEach(function (b) {
    b.addEventListener('click', function () {
      activeSnipLang = b.dataset.snip;
      document.querySelectorAll('[data-snip]').forEach(function (x) { x.classList.toggle('active', x === b); });
      renderApiSnippet();
    });
  });
  document.getElementById('copy-snip-btn').addEventListener('click', function () { copyText(document.getElementById('api-snippet').textContent, 'Snippet'); });
  document.getElementById('toggle-key-btn').addEventListener('click', function () {
    if (cfgCache && cfgCache.server && cfgCache.server.api_key) {
      document.getElementById('api-key-val').textContent = cfgCache.server.api_key;
      copyText(cfgCache.server.api_key, 'Master API Key');
    }
  });
  document.getElementById('open-swagger-btn').addEventListener('click', function () { window.open(ADMIN_BASE + '/api/v1/docs', '_blank'); });
  document.getElementById('open-rotate-key-btn').addEventListener('click', function () { document.getElementById('rotate-key-modal').classList.add('open'); });
  document.getElementById('close-rk-modal').addEventListener('click', function () { document.getElementById('rotate-key-modal').classList.remove('open'); });
  document.getElementById('cancel-rk-modal').addEventListener('click', function () { document.getElementById('rotate-key-modal').classList.remove('open'); });
  document.getElementById('submit-rk-modal').addEventListener('click', async function () {
    try {
      var res = await apiJSON('/api/settings/regenerate-api-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_password: document.getElementById('rk-pwd').value,
          code: document.getElementById('rk-totp').value.trim()
        })
      });
      document.getElementById('rotate-key-modal').classList.remove('open');
      document.getElementById('rk-pwd').value = '';
      document.getElementById('rk-totp').value = '';
      if (cfgCache && cfgCache.server) cfgCache.server.api_key = res.api_key;
      document.getElementById('api-key-val').textContent = res.api_key;
      renderApiSnippet();
      toast('API Key rotated', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  // Settings Tab
  document.getElementById('save-server-settings').addEventListener('click', async function () {
    try {
      await apiJSON('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          public_ip: document.getElementById('s-pubip').value.trim(),
          api_bind: document.getElementById('s-apibind').value,
          session_idle_minutes: parseInt(document.getElementById('s-idle').value || '15', 10)
        })
      });
      var toks = document.getElementById('s-doh-tokens').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var qps = parseInt(document.getElementById('s-rl-qps').value || '200', 10);
      await apiJSON('/api/config/access', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ doh_tokens: toks, rate_limit_qps: qps })
      });
      toast('Server & access settings applied live', 'ok');
      loadConfig();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('clear-lockouts-btn').addEventListener('click', async function () {
    try {
      await apiJSON('/api/auth/unlock', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip: '' }) });
      document.getElementById('locked-count').textContent = '0';
      toast('All login lockouts cleared', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('issue-tls-btn').addEventListener('click', async function (e) {
    var btn = e.currentTarget;
    btn.disabled = true;
    try {
      await apiJSON('/api/tls/issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: document.getElementById('tls-domain').value.trim(),
          email: document.getElementById('tls-email').value.trim(),
          purpose: document.getElementById('tls-purpose').value
        })
      });
      toast('ACME certificate job started', 'info');
      var poll = setInterval(async function () {
        try {
          var st = await apiJSON('/api/tls/acme/status');
          document.getElementById('acme-bar').style.width = (st.progress_pct || 0) + '%';
          document.getElementById('acme-status').textContent = (st.progress_pct || 0) + '% — ' + (st.message || '') + (st.last_error ? (' (' + st.last_error + ')') : '');
          if (!st.running) {
            clearInterval(poll);
            btn.disabled = false;
            if (!st.last_error) {
              toast('Certificate issued and hot-swapped!', 'ok');
              loadConfig();
            } else {
              toast('ACME failed: ' + st.last_error, 'err');
            }
          }
        } catch (err) { clearInterval(poll); btn.disabled = false; }
      }, 1500);
    } catch (err) {
      btn.disabled = false;
      toast(err.message, 'err');
    }
  });

  document.getElementById('save-sub-settings').addEventListener('click', async function () {
    try {
      await apiJSON('/api/settings/subscription', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: document.getElementById('sub-enabled').checked,
          title: document.getElementById('sub-title').value.trim(),
          domain: document.getElementById('sub-domain').value.trim(),
          port: parseInt(document.getElementById('sub-port').value || '0', 10),
          default_sync_mode: document.getElementById('sub-sync').value,
          theme_css: document.getElementById('sub-css').value
        })
      });
      toast('Subscriber portal settings saved', 'ok');
      loadConfig();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('save-pwd-btn').addEventListener('click', async function () {
    try {
      await apiJSON('/api/config/server', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_password: document.getElementById('pw-cur').value,
          new_username: document.getElementById('pw-user').value.trim(),
          new_password: document.getElementById('pw-new').value,
          code: document.getElementById('pw-totp').value.trim()
        })
      });
      localStorage.removeItem('pgdns_session');
      localStorage.removeItem('pgdns_pwd_weak');
      location.href = ADMIN_BASE + '/login';
    } catch (e) { toast(e.message, 'err'); }
  });

  // Inline TOTP 2FA Flow (no window.prompt!)
  document.getElementById('tfa-setup-btn').addEventListener('click', function () {
    tfaMode = 'setup';
    document.getElementById('tfa-secret-row').style.display = 'none';
    document.getElementById('tfa-code-input').style.display = 'none';
    document.getElementById('tfa-cur-pwd').value = '';
    document.getElementById('tfa-action-box').style.display = 'grid';
  });
  document.getElementById('tfa-disable-btn').addEventListener('click', function () {
    tfaMode = 'disable';
    document.getElementById('tfa-secret-row').style.display = 'none';
    document.getElementById('tfa-code-input').style.display = 'block';
    document.getElementById('tfa-cur-pwd').value = '';
    document.getElementById('tfa-code-input').value = '';
    document.getElementById('tfa-action-box').style.display = 'grid';
  });
  document.getElementById('tfa-cancel-btn').addEventListener('click', function () {
    document.getElementById('tfa-action-box').style.display = 'none';
  });
  document.getElementById('tfa-confirm-btn').addEventListener('click', async function () {
    var pwd = document.getElementById('tfa-cur-pwd').value;
    var code = document.getElementById('tfa-code-input').value.trim();
    try {
      if (tfaMode === 'setup') {
        var res = await apiJSON('/api/auth/2fa/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: pwd }) });
        document.getElementById('tfa-secret').textContent = res.secret;
        document.getElementById('tfa-secret-row').style.display = 'block';
        document.getElementById('tfa-code-input').style.display = 'block';
        tfaMode = 'enable';
        toast('Scan/enter secret in authenticator app, then enter 6-digit code', 'info');
      } else if (tfaMode === 'enable') {
        await apiJSON('/api/auth/2fa/enable', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: pwd, code: code }) });
        localStorage.removeItem('pgdns_session');
        location.href = ADMIN_BASE + '/login';
      } else if (tfaMode === 'disable') {
        await apiJSON('/api/auth/2fa/disable', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: pwd, code: code }) });
        localStorage.removeItem('pgdns_session');
        location.href = ADMIN_BASE + '/login';
      }
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('save-ldap-btn').addEventListener('click', async function () {
    if (document.getElementById('ldap-enabled').checked && !document.getElementById('ldap-url').value.trim()) {
      toast('LDAP Server URL is required when LDAP is enabled', 'err');
      return;
    }
    try {
      await apiJSON('/api/auth/ldap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ldap_enabled: document.getElementById('ldap-enabled').checked,
          ldap_login_mode: document.getElementById('ldap-mode').value,
          ldap_server_url: document.getElementById('ldap-url').value.trim(),
          ldap_bind_dn: document.getElementById('ldap-bind-dn').value.trim(),
          ldap_bind_password: document.getElementById('ldap-bind-pwd').value,
          ldap_base_dn: document.getElementById('ldap-base-dn').value.trim(),
          ldap_user_attr: document.getElementById('ldap-user-attr').value.trim(),
          current_password: document.getElementById('ldap-cur-pwd').value,
          code: document.getElementById('ldap-totp').value.trim()
        })
      });
      toast('LDAP updated — please sign in again', 'ok');
      localStorage.removeItem('pgdns_session');
      setTimeout(function () { location.href = ADMIN_BASE + '/login'; }, 800);
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('backup-export-btn').addEventListener('click', async function () {
    try {
      var res = await api('/api/backup/export');
      if (!res.ok) throw new Error('Export failed');
      var blob = await res.blob();
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'powergamesdns-backup.pgdnsbak';
      a.click();
      toast('Encrypted backup downloaded', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('backup-restore-btn').addEventListener('click', async function () {
    var f = document.getElementById('backup-file').files[0];
    if (!f) { toast('Select a .pgdnsbak file first', 'err'); return; }
    try {
      var buf = await f.arrayBuffer();
      var d = await apiJSON('/api/backup/restore', { method: 'POST', body: buf });
      toast('Restored ' + d.clients_restored + ' subscribers!', 'ok');
      loadConfig();
      loadClients();
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('check-update-btn').addEventListener('click', async function () {
    var out = document.getElementById('update-status');
    out.textContent = 'Checking GitHub Releases...';
    try {
      var d = await apiJSON('/api/update/check');
      out.textContent = d.update_available
        ? ('Update available: ' + d.latest_version + ' (run `sudo pgdns update` on server)')
        : ('Up to date (' + d.current_version + ')');
    } catch (e) { out.textContent = e.message; }
  });

  document.getElementById('rotate-admin-path-btn').addEventListener('click', function () {
    openConfirm('Rotate Hidden Admin Path', 'Generate a new random 16-hex admin URL path? All active sessions and old bookmarks will immediately stop working.', async function () {
      try {
        var d = await apiJSON('/api/settings/regenerate-admin-path', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: true }) });
        localStorage.removeItem('pgdns_session');
        location.href = d.login_url;
      } catch (e) { toast(e.message, 'err'); }
    });
  });

  // Connect Tab Copy Buttons
  document.getElementById('copy-c-ip').addEventListener('click', function () { copyText(document.getElementById('c-ip').textContent, 'DNS IP'); });
  document.getElementById('copy-c-doh').addEventListener('click', function () { copyText(document.getElementById('c-doh').textContent, 'DoH URL'); });
  document.getElementById('copy-c-dot').addEventListener('click', function () { copyText(document.getElementById('c-dot').textContent, 'DoT Host'); });

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Boot
  var initialTab = (location.hash || '').replace(/^#/, '');
  loadConfig();
  refreshStats();
  connectSSE();
  if (initialTab) switchTab(initialTab);
  setInterval(refreshStats, 2000);
})();
