(function () {
  var m = location.pathname.match(/^(\/[0-9a-f]{16})(?=\/|$)/);
  var ADMIN_BASE = m ? m[1] : '';
  var TOKEN = localStorage.getItem('pgdns_session') || '';
  if (!TOKEN) {
    location.href = ADMIN_BASE + '/login';
    return;
  }

  if (localStorage.getItem('pgdns_pwd_weak') === '1') {
    document.getElementById('weak-pwd-banner').style.display = 'block';
  }

  async function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ 'Authorization': 'Bearer ' + TOKEN }, opts.headers || {});
    var res = await fetch(ADMIN_BASE + path, opts);
    if (res.status === 401) {
      localStorage.removeItem('pgdns_session');
      location.href = ADMIN_BASE + '/login';
      throw new Error('Unauthorized');
    }
    return res;
  }

  var qpsHistory = new Array(60).fill(0);
  var streamPaused = false;
  var streamRows = [];
  var cfgCache = null;

  // Navigation
  document.querySelectorAll('.nav-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('.nav-btn').forEach(function (b) { b.classList.remove('active'); });
      document.querySelectorAll('.tab-panel').forEach(function (p) { p.classList.remove('active'); });
      btn.classList.add('active');
      document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
      if (btn.dataset.tab === 'clients') loadClients();
      if (btn.dataset.tab === 'policy') loadPolicies();
    });
  });

  document.getElementById('logout-btn').addEventListener('click', async function () {
    try { await api('/api/auth/logout', { method: 'POST' }); } catch (e) {}
    localStorage.removeItem('pgdns_session');
    location.href = ADMIN_BASE + '/login';
  });

  // Load initial config
  async function loadConfig() {
    var res = await api('/api/config');
    var data = await res.json();
    cfgCache = data;
    document.getElementById('ver-badge').textContent = (data.version && data.version.version) ? 'v' + data.version.version + ' ' + data.version.codename : 'v1.0.0';
    document.getElementById('s-pubip').value = data.server.public_ip || '';
    document.getElementById('s-apibind').value = data.server.api_bind || '127.0.0.1';
    document.getElementById('s-idle').value = data.server.session_idle_minutes || 15;
    document.getElementById('tls-domain').value = data.tls.domain || '';
    document.getElementById('tls-email').value = data.tls.email || '';
    document.getElementById('api-bind-val').textContent = data.server.api_bind || '127.0.0.1';
    document.getElementById('api-snippet').textContent =
      'curl -H "X-API-Key: ' + (data.server.api_key || 'YOUR_KEY') + '" \\\n  ' + location.origin + ADMIN_BASE + '/api/v2/status';
    document.getElementById('c-ip').textContent = data.server.public_ip || 'Unset';
    document.getElementById('c-doh').textContent = data.doh_url || 'Requires TLS domain';
    document.getElementById('c-dot').textContent = (data.tls.dot_domain || data.tls.domain || 'Requires TLS domain');
    document.getElementById('tfa-state').textContent = '2FA Status: ' + (data.auth && data.auth.totp_enabled ? 'ENABLED' : 'Disabled');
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
  }

  // Stats & QPS Canvas
  async function refreshStats() {
    try {
      var res = await api('/api/stats');
      var st = await res.json();
      document.getElementById('m-qps').textContent = st.qps.toFixed(1);
      document.getElementById('m-total').textContent = st.total_queries + ' total queries';
      document.getElementById('m-hit').textContent = st.cache.hit_rate_percent.toFixed(1) + '%';
      document.getElementById('m-cache-sz').textContent = st.cache.size + ' / ' + st.cache.max_size + ' entries';
      document.getElementById('m-relays').textContent = st.proxy.active_relays;
      document.getElementById('m-bw').textContent = st.speed_in_kbps.toFixed(1) + ' ↓ / ' + st.speed_out_kbps.toFixed(1) + ' ↑ KB/s';
      document.getElementById('m-lat').textContent = st.latency.p50_ms + ' / ' + st.latency.p95_ms + ' ms';
      var cpu = (st.system && st.system.cpu_percent >= 0) ? st.system.cpu_percent.toFixed(1) : st.process_cpu_percent.toFixed(1);
      document.getElementById('m-sys').textContent = 'CPU ' + cpu + '% • RAM ' + st.process_mem_mb.toFixed(1) + ' MB';

      qpsHistory.push(st.qps);
      if (qpsHistory.length > 60) qpsHistory.shift();
      drawQPSChart();

      var tb = document.getElementById('upstream-tbody');
      tb.innerHTML = '';
      (st.upstreams || []).forEach(function (u) {
        var tr = document.createElement('tr');
        tr.innerHTML = '<td><code>' + esc(u.address) + '</code></td><td>' + esc(u.protocol.toUpperCase()) + '</td><td>' +
          u.latency_ms.toFixed(1) + ' ms</td><td>' + u.hits + ' / ' + u.errors + '</td><td>' +
          (u.healthy ? '<span class="badge badge-ok">Healthy</span>' : '<span class="badge badge-bad">Circuit Open</span>') + '</td>';
        tb.appendChild(tr);
      });
    } catch (e) {}
  }

  function drawQPSChart() {
    var c = document.getElementById('qps-canvas');
    if (!c) return;
    var ctx = c.getContext('2d');
    var w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    var maxVal = Math.max.apply(null, qpsHistory.concat([10]));
    ctx.strokeStyle = '#00f0ff';
    ctx.lineWidth = 2;
    ctx.beginPath();
    for (var i = 0; i < qpsHistory.length; i++) {
      var x = (i / (qpsHistory.length - 1)) * w;
      var y = h - 12 - ((qpsHistory[i] / maxVal) * (h - 24));
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }

  // Overview actions
  document.getElementById('flush-btn').addEventListener('click', async function () {
    await api('/api/cache/flush', { method: 'POST' });
    refreshStats();
  });
  document.getElementById('bench-btn').addEventListener('click', async function () {
    await api('/api/benchmark', { method: 'POST' });
    setTimeout(refreshStats, 1500);
  });
  document.getElementById('diag-btn').addEventListener('click', async function () {
    var out = document.getElementById('diag-out');
    out.innerHTML = '<div class="card">Running outbound gaming endpoint diagnostics...</div>';
    var res = await api('/api/diagnostics/run', { method: 'POST' });
    var data = await res.json();
    var html = '<div class="card"><h3>Diagnostics Score: ' + data.score + '% (' + data.passed + '/' + data.total + ')</h3><table><tbody>';
    data.results.forEach(function (r) {
      html += '<tr><td>' + esc(r.name) + '</td><td><code>' + esc(r.addr) + '</code></td><td>' +
        (r.reachable ? '<span class="badge badge-ok">' + r.latency_ms + ' ms</span>' : '<span class="badge badge-bad">Failed</span>') + '</td></tr>';
    });
    html += '</tbody></table></div>';
    out.innerHTML = html;
  });

  // Clients
  async function loadClients() {
    var res = await api('/api/clients');
    var data = await res.json();
    document.getElementById('allow-all-chk').checked = !!data.allow_all;
    var tb = document.getElementById('clients-tbody');
    tb.innerHTML = '';
    (data.clients || []).forEach(function (c) {
      var usedGB = (c.traffic_used_bytes / 1073741824).toFixed(2);
      var quotaStr = c.traffic_limit_gb > 0 ? (usedGB + ' / ' + c.traffic_limit_gb + ' GB') : (usedGB + ' GB (Unlimited)');
      var expStr = (!c.expires_at || c.expires_at.startsWith('0001')) ? 'Lifetime' : c.expires_at.slice(0, 10);
      var statusBadge = c.enabled ? '<span class="badge badge-ok">Active</span>' : '<span class="badge badge-bad">Disabled</span>';
      if (c.quota_exceeded) statusBadge = '<span class="badge badge-warn">Quota</span>';
      var tr = document.createElement('tr');
      tr.innerHTML =
        '<td><strong>' + esc(c.name) + '</strong><br><span class="stat-sub">' + esc(c.sync_mode || 'secret') + '</span></td>' +
        '<td><code>' + esc((c.allowed_ips || []).join(', ') || 'None') + '</code></td>' +
        '<td>' + quotaStr + '</td>' +
        '<td>' + expStr + '</td>' +
        '<td>' + statusBadge + '</td>' +
        '<td class="row">' +
          '<button class="btn btn-sm" data-act="card" data-id="' + c.id + '">Card</button>' +
          '<button class="btn btn-sm" data-act="toggle" data-id="' + c.id + '" data-en="' + (!c.enabled) + '">' + (c.enabled ? 'Disable' : 'Enable') + '</button>' +
          '<button class="btn btn-sm" data-act="reset" data-id="' + c.id + '">Reset GB</button>' +
          '<button class="btn btn-sm btn-danger" data-act="del" data-id="' + c.id + '">Delete</button>' +
        '</td>';
      tr.dataset.client = JSON.stringify(c);
      tb.appendChild(tr);
    });
  }

  document.getElementById('clients-tbody').addEventListener('click', async function (e) {
    var btn = e.target.closest('button');
    if (!btn) return;
    var act = btn.dataset.act, id = btn.dataset.id;
    if (act === 'card') {
      var c = JSON.parse(btn.closest('tr').dataset.client);
      var portal = location.origin + '/sub/' + c.token;
      var card = '⚡ PowerGamesDNS Access Card\n' +
        '👤 Account: ' + c.name + '\n' +
        '🌐 Primary DNS: ' + ((cfgCache && cfgCache.server.public_ip) || location.hostname) + '\n' +
        '🔗 Portal: ' + portal + '\n' +
        '🔑 Registration Secret: ' + (c.register_secret || 'N/A (1-Tap Mode)') + '\n' +
        '📱 iOS Profile: ' + portal + '/profile.mobileconfig';
      document.getElementById('card-text').value = card;
      document.getElementById('card-modal').classList.add('open');
    } else if (act === 'toggle') {
      await api('/api/clients/toggle', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id, enabled: btn.dataset.en === 'true' }) });
      loadClients();
    } else if (act === 'reset') {
      await api('/api/clients/' + id + '/reset-traffic', { method: 'POST' });
      loadClients();
    } else if (act === 'del') {
      if (!confirm('Delete this subscriber?')) return;
      await api('/api/clients/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id }) });
      loadClients();
    }
  });

  document.getElementById('copy-card-btn').addEventListener('click', function () {
    navigator.clipboard.writeText(document.getElementById('card-text').value);
  });

  document.getElementById('allow-all-chk').addEventListener('change', async function (e) {
    await api('/api/access/mode', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ allow_all: e.target.checked }) });
  });

  document.getElementById('open-add-client').addEventListener('click', function () {
    document.getElementById('add-client-modal').classList.add('open');
  });
  document.getElementById('close-add-client').addEventListener('click', function () {
    document.getElementById('add-client-modal').classList.remove('open');
  });
  document.getElementById('submit-add-client').addEventListener('click', async function () {
    var ips = document.getElementById('nc-ips').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
    var res = await api('/api/clients/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: document.getElementById('nc-name').value.trim(),
        allowed_ips: ips,
        days: parseInt(document.getElementById('nc-days').value || '30', 10),
        traffic_limit_gb: parseFloat(document.getElementById('nc-quota').value || '0'),
        traffic_reset_cycle: document.getElementById('nc-cycle').value,
        sync_mode: document.getElementById('nc-sync').value,
        note: document.getElementById('nc-note').value.trim()
      })
    });
    if (res.ok) {
      document.getElementById('add-client-modal').classList.remove('open');
      loadClients();
    } else {
      var err = await res.json();
      alert(err.error || 'Failed to add client');
    }
  });

  // Policies
  async function loadPolicies() {
    var res = await api('/api/policies');
    var data = await res.json();
    var grid = document.getElementById('policy-grid');
    grid.innerHTML = '';
    (data.policies || []).forEach(function (p) {
      var div = document.createElement('div');
      div.className = 'policy-item';
      div.innerHTML = '<div><strong>' + esc(p.name) + '</strong><div class="stat-sub">' + esc(p.category) + ' • ' + p.domain_count + ' rules</div></div>' +
        '<input type="checkbox" ' + (p.enabled ? 'checked' : '') + ' data-key="' + esc(p.key) + '">';
      grid.appendChild(div);
    });
    grid.onchange = async function (e) {
      if (e.target.type !== 'checkbox') return;
      await api('/api/policies', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: e.target.dataset.key, enabled: e.target.checked })
      });
    };
  }

  document.getElementById('save-custom-rules').addEventListener('click', async function () {
    var lines = function (id) {
      return document.getElementById(id).value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    };
    var recs = {};
    lines('r-records').forEach(function (line) {
      var idx = line.indexOf('=');
      if (idx > 0) recs[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    });
    await api('/api/config/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        custom_proxied: lines('r-proxied'),
        custom_direct: lines('r-direct'),
        custom_blocked: lines('r-blocked'),
        custom_records: recs
      })
    });
    alert('Custom rules saved and cache flushed.');
  });

  // Live SSE Stream
  async function connectSSE() {
    try {
      var res = await api('/api/auth/sse-ticket', { method: 'POST' });
      var data = await res.json();
      var es = new EventSource(ADMIN_BASE + '/api/stream/queries?ticket=' + encodeURIComponent(data.ticket));
      es.addEventListener('history', function (ev) {
        var list = JSON.parse(ev.data || '[]');
        streamRows = list.slice(-100).reverse();
        renderStream();
      });
      es.addEventListener('query', function (ev) {
        if (streamPaused) return;
        streamRows.unshift(JSON.parse(ev.data));
        if (streamRows.length > 150) streamRows.pop();
        renderStream();
      });
      es.onerror = function () {
        es.close();
        setTimeout(connectSSE, 4000);
      };
    } catch (e) {}
  }

  function renderStream() {
    var filter = (document.getElementById('stream-filter').value || '').toLowerCase();
    var tb = document.getElementById('stream-tbody');
    tb.innerHTML = '';
    streamRows.forEach(function (q) {
      var line = (q.domain + ' ' + q.client_ip + ' ' + q.action + ' ' + q.rule_matched).toLowerCase();
      if (filter && line.indexOf(filter) < 0) return;
      var tr = document.createElement('tr');
      var cls = q.action === 'PROXY' ? 'badge-info' : (q.action === 'BLOCK' || q.action === 'REFUSED' ? 'badge-bad' : 'badge-ok');
      tr.innerHTML = '<td>' + esc((q.timestamp || '').slice(11, 19)) + '</td>' +
        '<td>' + esc(q.account_name) + ' <span class="stat-sub">' + esc(q.client_ip) + '</span></td>' +
        '<td>' + esc(q.protocol) + '</td>' +
        '<td><code>' + esc(q.domain) + '</code></td>' +
        '<td>' + esc(q.rule_matched) + '</td>' +
        '<td><span class="badge ' + cls + '">' + esc(q.action) + '</span></td>' +
        '<td>' + (q.latency_ms || 0).toFixed(2) + ' ms</td>';
      tb.appendChild(tr);
    });
  }
  document.getElementById('stream-toggle').addEventListener('click', function (e) {
    streamPaused = !streamPaused;
    e.target.textContent = streamPaused ? 'Resume' : 'Pause';
  });
  document.getElementById('stream-filter').addEventListener('input', renderStream);

  // API Tab
  document.getElementById('toggle-key-btn').addEventListener('click', function () {
    var el = document.getElementById('api-key-val');
    if (cfgCache && cfgCache.server && cfgCache.server.api_key) {
      el.textContent = cfgCache.server.api_key;
      navigator.clipboard.writeText(cfgCache.server.api_key);
    }
  });
  document.getElementById('open-swagger-btn').addEventListener('click', function () {
    window.open(ADMIN_BASE + '/api/v1/docs', '_blank');
  });

  // Settings Tab
  document.getElementById('save-server-settings').addEventListener('click', async function () {
    await api('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        public_ip: document.getElementById('s-pubip').value.trim(),
        api_bind: document.getElementById('s-apibind').value,
        session_idle_minutes: parseInt(document.getElementById('s-idle').value || '15', 10)
      })
    });
    alert('Settings saved.');
    loadConfig();
  });

  document.getElementById('issue-tls-btn').addEventListener('click', async function () {
    var res = await api('/api/tls/issue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        domain: document.getElementById('tls-domain').value.trim(),
        email: document.getElementById('tls-email').value.trim(),
        purpose: document.getElementById('tls-purpose').value
      })
    });
    if (!res.ok) {
      var err = await res.json();
      alert(err.error || 'Failed');
      return;
    }
    var poll = setInterval(async function () {
      var sr = await api('/api/tls/acme/status');
      var st = await sr.json();
      document.getElementById('acme-status').textContent = (st.progress_pct || 0) + '% — ' + (st.message || '') + (st.last_error ? (' (' + st.last_error + ')') : '');
      if (!st.running) clearInterval(poll);
    }, 1500);
  });

  document.getElementById('save-pwd-btn').addEventListener('click', async function () {
    var res = await api('/api/config/server', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: document.getElementById('pw-cur').value,
        new_password: document.getElementById('pw-new').value,
        code: document.getElementById('pw-totp').value.trim()
      })
    });
    var d = await res.json();
    if (!res.ok) { alert(d.error || 'Failed'); return; }
    localStorage.removeItem('pgdns_session');
    location.href = ADMIN_BASE + '/login';
  });

  document.getElementById('tfa-setup-btn').addEventListener('click', async function () {
    var cur = prompt('Enter current password to generate 2FA secret:');
    if (!cur) return;
    var res = await api('/api/auth/2fa/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ current_password: cur }) });
    var d = await res.json();
    if (!res.ok) { alert(d.error || 'Failed'); return; }
    document.getElementById('tfa-secret').textContent = d.secret;
    document.getElementById('tfa-enroll-box').style.display = 'block';
  });

  document.getElementById('tfa-enable-btn').addEventListener('click', async function () {
    var cur = prompt('Re-enter current password:');
    var res = await api('/api/auth/2fa/enable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: cur || '', code: document.getElementById('tfa-confirm-code').value.trim() })
    });
    if (!res.ok) { alert('Verification failed'); return; }
    localStorage.removeItem('pgdns_session');
    location.href = ADMIN_BASE + '/login';
  });

  document.getElementById('tfa-disable-btn').addEventListener('click', async function () {
    var cur = prompt('Current password:');
    var code = prompt('Current 6-digit 2FA code:');
    var res = await api('/api/auth/2fa/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: cur || '', code: code || '' })
    });
    if (!res.ok) { alert('Failed'); return; }
    localStorage.removeItem('pgdns_session');
    location.href = ADMIN_BASE + '/login';
  });

  document.getElementById('backup-export-btn').addEventListener('click', async function () {
    var res = await api('/api/backup/export');
    var blob = await res.blob();
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'powergamesdns-backup.pgdnsbak';
    a.click();
  });

  document.getElementById('backup-restore-btn').addEventListener('click', async function () {
    var f = document.getElementById('backup-file').files[0];
    if (!f) { alert('Select a .pgdnsbak file first'); return; }
    var buf = await f.arrayBuffer();
    var res = await api('/api/backup/restore', { method: 'POST', body: buf });
    var d = await res.json();
    if (!res.ok) { alert(d.error || 'Restore failed'); return; }
    alert('Restored ' + d.clients_restored + ' subscribers!');
    loadConfig();
  });

  document.getElementById('check-update-btn').addEventListener('click', async function () {
    var out = document.getElementById('update-status');
    out.textContent = 'Checking GitHub Releases...';
    var res = await api('/api/update/check');
    var d = await res.json();
    if (!res.ok) { out.textContent = d.error || 'Check failed'; return; }
    out.textContent = d.update_available
      ? ('Update available: ' + d.latest_version + ' (run `sudo pgdns update` on server)')
      : ('Up to date (' + d.current_version + ')');
  });

  document.getElementById('rotate-admin-path-btn').addEventListener('click', async function () {
    if (!confirm('Rotate the hidden admin URL path? All active sessions will be invalidated.')) return;
    var res = await api('/api/settings/regenerate-admin-path', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: true }) });
    var d = await res.json();
    if (res.ok) {
      localStorage.removeItem('pgdns_session');
      location.href = d.login_url;
    }
  });

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  loadConfig();
  refreshStats();
  connectSSE();
  setInterval(refreshStats, 2000);
})();
