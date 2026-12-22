(() => {
  'use strict';

  const state = {
    username: '',
    mustChangePassword: false,
    snapshot: null,
    filter: 'all',
    search: '',
    sort: 'rate_desc',
    viewMode: 'flat',
    paused: false,
    eventSource: null,
    selectedKey: null,
    selectedMeta: null,
    detailTimer: null,
    latestDetail: null,
  };

  const $ = (id) => document.getElementById(id);

  function initTheme() {
    const saved = localStorage.getItem('wpr_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('wpr_theme', next);
    if (state.latestDetail) drawDetailChart(state.latestDetail.history60s);
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
  }

  function showView(name) {
    $('view-login').classList.toggle('hidden', name !== 'login');
    $('view-reset').classList.toggle('hidden', name !== 'reset');
    $('view-dashboard').classList.toggle('hidden', name !== 'dashboard');
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    let v = bytes;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return (v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
  }

  function formatBps(bps) {
    return formatBytes(bps) + '/s';
  }

  function formatDuration(sec) {
    if (!sec || sec < 0) sec = 0;
    if (sec < 60) return `${sec}秒`;
    if (sec < 3600) return `${Math.floor(sec / 60)}分${sec % 60}秒`;
    if (sec < 86400) {
      const h = Math.floor(sec / 3600);
      const m = Math.floor((sec % 3600) / 60);
      return `${h}小时${m}分`;
    }
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    return `${d}天${h}小时`;
  }

  function formatLocalTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleTimeString('zh-CN', { hour12: false });
  }

  function scopeLabel(scope) {
    if (scope === 'all') return { text: '对外监听', cls: 'scope-all' };
    if (scope === 'interface') return { text: '指定网卡', cls: 'scope-interface' };
    return { text: '仅本机', cls: 'scope-loopback' };
  }

  function statusInfo(status) {
    if (status === 'active') return { text: '实时有流量', dot: 'dot-active', cls: 'status-active' };
    if (status === 'recent') return { text: '近期有流量', dot: 'dot-recent', cls: 'status-recent' };
    return { text: '暂无流量', dot: 'dot-idle', cls: 'status-idle' };
  }

  function renderSparklineSvg(values, status) {
    const arr = Array.isArray(values) && values.length ? values : [0];
    const max = Math.max(1, ...arr);
    const w = 74;
    const h = 24;
    const step = arr.length > 1 ? w / (arr.length - 1) : w;
    const pts = arr.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - 2 - (v / max) * (h - 4)).toFixed(1);
      return `${x},${y}`;
    }).join(' ');
    const color = status === 'active' ? '#22c55e' : (status === 'recent' ? '#f59e0b' : '#64748b');
    return `<svg class="sparkline" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <polyline fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" points="${pts}" opacity="${status === 'idle' ? 0.35 : 0.95}" />
    </svg>`;
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options,
    });
    let data = null;
    try { data = await res.json(); } catch {}
    return { ok: res.ok, status: res.status, data };
  }

  async function checkAuthStatus() {
    const { ok, data } = await apiJson('/api/auth/status');
    if (!ok || !data) {
      showView('login');
      return;
    }

    $('login-hostname').textContent = data.hostName || '—';
    $('login-version').textContent = 'v' + (data.version || '1.0.0');
    $('login-default-hint').classList.toggle('hidden', !data.mustChangePassword);

    if (!data.authenticated) {
      stopStream();
      showView('login');
      return;
    }

    state.username = data.username || 'admin';
    state.mustChangePassword = !!data.mustChangePassword;

    if (state.mustChangePassword) {
      stopStream();
      $('reset-username').value = state.username;
      showView('reset');
      return;
    }

    enterDashboard();
  }

  async function enterDashboard() {
    $('hdr-user').textContent = state.username;
    showView('dashboard');
    await loadSnapshotOnce();
    startStream();
  }

  async function loadSnapshotOnce() {
    const { ok, status, data } = await apiJson('/api/snapshot');
    if (status === 401) {
      stopStream();
      showView('login');
      return;
    }
    if (status === 403 && data?.error === 'MUST_CHANGE_PASSWORD') {
      stopStream();
      $('reset-username').value = state.username || 'admin';
      showView('reset');
      return;
    }
    if (ok && data) {
      applySnapshot(data);
    }
  }

  function startStream() {
    stopStream();
    setConnState('live', '实时连接中');

    const es = new EventSource('/api/stream');
    state.eventSource = es;

    es.onopen = () => {
      setConnState(state.paused ? 'paused' : 'live', state.paused ? '已暂停刷新' : '实时监测中');
    };

    es.onmessage = (evt) => {
      if (state.paused) return;
      try {
        const snap = JSON.parse(evt.data);
        applySnapshot(snap);
        setConnState('live', '实时监测中');
      } catch {}
    };

    es.onerror = () => {
      setConnState('offline', '连接重连中...');
      // Verify session hasn't expired
      apiJson('/api/auth/status').then(({ data }) => {
        if (data && !data.authenticated) {
          stopStream();
          showView('login');
        }
      });
    };
  }

  function stopStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    closeDrawer();
  }

  function setConnState(mode, text) {
    const el = $('hdr-conn-state');
    el.textContent = text;
    el.classList.remove('paused', 'offline');
    if (mode === 'paused') el.classList.add('paused');
    if (mode === 'offline') el.classList.add('offline');
  }

  function applySnapshot(snap) {
    state.snapshot = snap;

    $('hdr-hostname').textContent = snap.hostName || '—';
    $('hdr-runmode').textContent = snap.runMode === 'WindowsService' ? 'Windows 服务' : '控制台模式';
    $('hdr-uptime').textContent = formatDuration(snap.uptimeSeconds);
    $('hdr-updated').textContent = formatLocalTime(snap.timestampUtc);

    const etwEl = $('hdr-etw');
    const warnBanner = $('etw-warning-banner');
    if (snap.etwStatus === 'Running') {
      etwEl.textContent = 'ETW 内核监测正常';
      etwEl.className = 'badge badge-ok';
      warnBanner.classList.add('hidden');
    } else if (snap.etwStatus === 'AccessDenied') {
      etwEl.textContent = 'ETW 降级（非管理员）';
      etwEl.className = 'badge badge-warn';
      warnBanner.textContent = snap.etwMessage || '当前非管理员权限，无法启用内核 ETW 实时流量监测。';
      warnBanner.classList.remove('hidden');
    } else if (snap.etwStatus === 'Error') {
      etwEl.textContent = 'ETW 异常';
      etwEl.className = 'badge badge-err';
      warnBanner.textContent = snap.etwMessage || 'ETW 初始化异常';
      warnBanner.classList.remove('hidden');
    } else {
      etwEl.textContent = 'ETW 未启用';
      etwEl.className = 'badge badge-neutral';
      warnBanner.classList.add('hidden');
    }
    etwEl.title = snap.etwMessage || '';

    const s = snap.summary || {};
    $('kpi-total-ports').textContent = s.totalPorts ?? 0;
    $('kpi-proto-split').textContent = `TCP ${s.tcpPorts ?? 0} · UDP ${s.udpPorts ?? 0}`;
    $('kpi-active-ports').textContent = s.activeTrafficPorts ?? 0;
    $('kpi-recent-ports').textContent = s.recentTrafficPorts ?? 0;
    $('kpi-recent-meta').textContent = `近 ${Math.round((snap.idleThresholdSeconds || 300) / 60)} 分钟内活跃`;
    $('kpi-idle-ports').textContent = s.idlePorts ?? 0;
    $('kpi-total-conns').textContent = s.totalConnections ?? 0;
    $('kpi-rx-bps').textContent = formatBps(s.totalRxBytesPerSec || 0);
    $('kpi-tx-bps').textContent = formatBps(s.totalTxBytesPerSec || 0);

    $('cnt-all').textContent = s.totalPorts ?? 0;
    $('cnt-active').textContent = s.activeTrafficPorts ?? 0;
    $('cnt-recent').textContent = s.recentTrafficPorts ?? 0;
    $('cnt-idle').textContent = s.idlePorts ?? 0;

    renderTable();
  }

  function getFilteredPorts() {
    const ports = state.snapshot?.ports || [];
    const q = state.search.trim().toLowerCase();

    const filtered = ports.filter((p) => {
      switch (state.filter) {
        case 'active': if (p.trafficStatus !== 'active') return false; break;
        case 'recent': if (p.trafficStatus !== 'recent') return false; break;
        case 'idle': if (p.trafficStatus !== 'idle') return false; break;
        case 'external': if (p.exposureScope !== 'all') return false; break;
        case 'tcp': if (p.protocol !== 'TCP') return false; break;
        case 'udp': if (p.protocol !== 'UDP') return false; break;
        case 'service': if (!p.services || p.services.length === 0) return false; break;
      }

      if (!q) return true;
      const hay = [
        String(p.localPort),
        p.protocol,
        p.processName,
        p.appSummary,
        p.commandLine,
        p.executablePath,
        String(p.pid),
        ...(p.bindAddresses || []),
        ...(p.httpSysBindings || []),
        ...(p.services || []).flatMap((s) => [s.serviceName, s.displayName]),
      ].filter(Boolean).join(' ').toLowerCase();
      return hay.includes(q);
    });

    filtered.sort((a, b) => {
      switch (state.sort) {
        case 'port_asc': return a.localPort - b.localPort || a.protocol.localeCompare(b.protocol);
        case 'port_desc': return b.localPort - a.localPort || a.protocol.localeCompare(b.protocol);
        case 'total_desc': return (b.totalRxBytes + b.totalTxBytes) - (a.totalRxBytes + a.totalTxBytes) || a.localPort - b.localPort;
        case 'conns_desc': return b.activeConnectionCount - a.activeConnectionCount || b.totalBytesPerSec - a.totalBytesPerSec;
        case 'idle_desc': return b.idleSeconds - a.idleSeconds || a.localPort - b.localPort;
        default: {
          if (b.totalBytesPerSec !== a.totalBytesPerSec) return b.totalBytesPerSec - a.totalBytesPerSec;
          const rank = (x) => (x === 'active' ? 0 : x === 'recent' ? 1 : 2);
          const rc = rank(a.trafficStatus) - rank(b.trafficStatus);
          if (rc !== 0) return rc;
          return a.localPort - b.localPort;
        }
      }
    });

    return filtered;
  }

  function renderPortRow(p) {
    const scope = scopeLabel(p.exposureScope);
    const st = statusInfo(p.trafficStatus);
    const protoCls = p.protocol === 'UDP' ? 'proto-udp' : 'proto-tcp';
    const isSelected = state.selectedKey === p.key;

    const svcBadges = (p.services || []).slice(0, 2).map((s) =>
      `<span class="svc-pill" title="${escapeHtml(s.displayName)} (${escapeHtml(s.matchSource)})">服务: ${escapeHtml(s.serviceName)}</span>`
    ).join('');
    const extraSvc = (p.services || []).length > 2 ? `<span class="svc-pill">+${p.services.length - 2}</span>` : '';

    let subText = p.appSummary || p.commandLine || p.executablePath || '';
    if (p.pid === 4 && p.httpSysBindings && p.httpSysBindings.length > 0) {
      subText = p.httpSysBindings[0];
    }

    const bindMain = (p.bindAddresses || []).join(', ');
    const lastText = p.trafficStatus === 'active'
      ? '<span style="color:var(--green);font-weight:600;">刚刚活跃</span>'
      : (p.lastTrafficUtc
        ? `<div>${escapeHtml(formatLocalTime(p.lastTrafficUtc))}</div><div class="muted small">静默 ${formatDuration(p.idleSeconds)}</div>`
        : `<div class="muted">无记录</div><div class="muted small">静默 ${formatDuration(p.idleSeconds)}</div>`);

    return `<tr class="data-row ${isSelected ? 'selected' : ''}" data-key="${escapeHtml(p.key)}" data-proto="${escapeHtml(p.protocol)}" data-port="${p.localPort}" data-pid="${p.pid}">
      <td>
        <div class="port-cell">
          <span class="proto-badge ${protoCls}">${escapeHtml(p.protocol)}</span>
          <span class="port-num">${p.localPort}</span>
        </div>
        <div class="muted small">${escapeHtml(p.addressFamily)}</div>
      </td>
      <td>
        <div class="addr-main" title="${escapeHtml(bindMain)}">${escapeHtml(bindMain)}</div>
        <span class="scope-tag ${scope.cls}">${scope.text}</span>
      </td>
      <td>
        <div class="owner-main">
          <span class="proc-name">${escapeHtml(p.processName)}</span>
          ${p.isSelf ? '<span class="self-tag">本监测服务</span>' : ''}
          ${svcBadges}${extraSvc}
        </div>
        <div class="owner-sub" title="${escapeHtml(p.commandLine || p.executablePath || subText)}">${escapeHtml(subText)}</div>
      </td>
      <td class="num-cell">${p.pid}</td>
      <td>
        <div class="traffic-cell">
          <div class="traffic-info">
            <span class="status-pill ${st.cls}"><span class="dot ${st.dot}"></span>${st.text}</span>
            <div class="rate-line">
              <span class="rx">↓${formatBps(p.rxBytesPerSec)}</span>
              <span class="tx">↑${formatBps(p.txBytesPerSec)}</span>
            </div>
          </div>
          ${renderSparklineSvg(p.sparkline60s, p.trafficStatus)}
        </div>
      </td>
      <td class="small">${lastText}</td>
      <td class="num-cell">${p.activeConnectionCount}</td>
      <td class="num-cell small">
        <div class="rx">↓ ${formatBytes(p.totalRxBytes)}</div>
        <div class="tx">↑ ${formatBytes(p.totalTxBytes)}</div>
      </td>
    </tr>`;
  }

  function renderTable() {
    const tbody = $('port-tbody');
    const list = getFilteredPorts();

    if (list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">没有匹配的端口记录</td></tr>';
      return;
    }

    if (state.viewMode === 'flat') {
      tbody.innerHTML = list.map(renderPortRow).join('');
      return;
    }

    const groups = new Map();
    for (const p of list) {
      const label = (p.services && p.services.length > 0)
        ? `Windows 服务 · ${p.services[0].displayName} (${p.services[0].serviceName})`
        : `${p.processName} (PID ${p.pid})`;
      if (!groups.has(label)) groups.set(label, []);
      groups.get(label).push(p);
    }

    let html = '';
    for (const [label, items] of groups) {
      const sumRx = items.reduce((acc, x) => acc + x.rxBytesPerSec, 0);
      const sumTx = items.reduce((acc, x) => acc + x.txBytesPerSec, 0);
      html += `<tr class="group-row"><td colspan="8">
        ${escapeHtml(label)} · ${items.length} 个端口 ·
        <span class="rx">↓ ${formatBps(sumRx)}</span> /
        <span class="tx">↑ ${formatBps(sumTx)}</span>
      </td></tr>`;
      html += items.map(renderPortRow).join('');
    }
    tbody.innerHTML = html;
  }

  function openDrawer(protocol, port, pid, key) {
    state.selectedKey = key;
    state.selectedMeta = { protocol, port, pid };
    $('drawer-backdrop').classList.remove('hidden');
    $('detail-drawer').classList.remove('hidden');
    renderTable();
    fetchAndRenderDetail();
    clearInterval(state.detailTimer);
    state.detailTimer = setInterval(() => {
      if (!state.paused && state.selectedMeta) fetchAndRenderDetail();
    }, 1000);
  }

  function closeDrawer() {
    state.selectedKey = null;
    state.selectedMeta = null;
    state.latestDetail = null;
    clearInterval(state.detailTimer);
    state.detailTimer = null;
    $('drawer-backdrop').classList.add('hidden');
    $('detail-drawer').classList.add('hidden');
    renderTable();
  }

  async function fetchAndRenderDetail() {
    const m = state.selectedMeta;
    if (!m) return;
    const { ok, data } = await apiJson(`/api/ports/${encodeURIComponent(m.protocol)}/${m.port}/${m.pid}`);
    if (!ok || !data) return;

    state.latestDetail = data;
    const p = data.port;
    const st = statusInfo(p.trafficStatus);

    $('d-proto').textContent = p.protocol;
    $('d-proto').className = 'proto-badge ' + (p.protocol === 'UDP' ? 'proto-udp' : 'proto-tcp');
    $('d-port').textContent = `:${p.localPort}`;
    $('d-status-badge').className = `status-pill ${st.cls}`;
    $('d-status-badge').innerHTML = `<span class="dot ${st.dot}"></span>${st.text}`;
    $('d-subtitle').textContent = `${p.processName} (PID ${p.pid}) · ${p.appSummary || ''}`;

    $('d-rx-bps').textContent = formatBps(p.rxBytesPerSec);
    $('d-tx-bps').textContent = formatBps(p.txBytesPerSec);
    drawDetailChart(data.history60s || []);

    const kv = [
      ['监听地址', (p.bindAddresses || []).join(', ')],
      ['暴露范围', scopeLabel(p.exposureScope).text],
      ['进程 PID', `${p.pid}${p.parentPid ? ` (父进程: ${p.parentProcessName || ''} #${p.parentPid})` : ''}`],
      ['内存占用', p.workingSetBytes ? formatBytes(p.workingSetBytes) : '—'],
      ['启动时间', p.processStartTimeUtc ? new Date(p.processStartTimeUtc).toLocaleString('zh-CN', { hour12: false }) : '—'],
      ['累计流量', `↓ ${formatBytes(p.totalRxBytes)} / ↑ ${formatBytes(p.totalTxBytes)} (${p.totalPackets || 0} 包)`],
      ['最近活跃', p.lastTrafficUtc ? `${new Date(p.lastTrafficUtc).toLocaleString('zh-CN', { hour12: false })} (静默 ${formatDuration(p.idleSeconds)})` : `暂无流量记录 (已静默 ${formatDuration(p.idleSeconds)})`],
      ['程序路径', p.executablePath || '无权限或内核进程'],
      ['启动命令行', p.commandLine || '无权限或内核进程'],
    ];
    $('d-kv-grid').innerHTML = kv.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join('');

    if (p.services && p.services.length > 0) {
      $('d-services-section').classList.remove('hidden');
      $('d-services-list').innerHTML = p.services.map((s) => `
        <div class="svc-card">
          <div class="svc-card-head">
            <span>${escapeHtml(s.displayName)}</span>
            <span class="badge badge-ok">${escapeHtml(s.serviceName)}</span>
            <span class="badge badge-neutral">${escapeHtml(s.startType)}</span>
            <span class="badge badge-neutral">${escapeHtml(s.matchSource)}</span>
          </div>
          ${s.binaryPath ? `<div class="svc-card-sub">${escapeHtml(s.binaryPath)}</div>` : ''}
        </div>
      `).join('');
    } else {
      $('d-services-section').classList.add('hidden');
    }

    if (p.httpSysBindings && p.httpSysBindings.length > 0) {
      $('d-http-section').classList.remove('hidden');
      $('d-http-list').innerHTML = p.httpSysBindings.map((u) => `<div class="code-item">${escapeHtml(u)}</div>`).join('');
    } else {
      $('d-http-section').classList.add('hidden');
    }

    const conns = data.connections || [];
    $('d-conn-count').textContent = conns.length;
    if (conns.length === 0) {
      $('d-conn-tbody').innerHTML = '<tr><td colspan="4" class="empty-cell" style="padding:14px !important;">暂无活跃连接或对端流量</td></tr>';
    } else {
      $('d-conn-tbody').innerHTML = conns.map((c) => `
        <tr>
          <td class="mono">${escapeHtml(c.remoteAddress)}:${c.remotePort}</td>
          <td>${escapeHtml(c.state)}</td>
          <td class="mono"><span class="rx">↓${formatBps(c.rxBytesPerSec)}</span> <span class="tx">↑${formatBps(c.txBytesPerSec)}</span></td>
          <td class="mono">${formatBytes(c.totalRxBytes + c.totalTxBytes)}</td>
        </tr>
      `).join('');
    }
  }

  function drawDetailChart(history) {
    const canvas = $('detail-chart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(260, rect.width || 520);
    const h = 150;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    ctx.scale(dpr, dpr);

    ctx.clearRect(0, 0, w, h);

    const style = getComputedStyle(document.documentElement);
    const gridColor = style.getPropertyValue('--border').trim() || '#253347';
    const rxColor = style.getPropertyValue('--rx').trim() || '#38bdf8';
    const txColor = style.getPropertyValue('--tx').trim() || '#a78bfa';

    const pts = Array.isArray(history) ? history : [];
    const peak = Math.max(1024, ...pts.map((p) => Math.max(p.rxBps || 0, p.txBps || 0)));
    $('d-peak-bps').textContent = formatBps(Math.max(0, ...pts.map((p) => Math.max(p.rxBps || 0, p.txBps || 0))));

    // Horizontal grid lines
    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    ctx.globalAlpha = 0.45;
    for (let i = 0; i <= 3; i++) {
      const y = 10 + ((h - 22) * i) / 3;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;

    if (pts.length < 2) return;

    const plotLine = (selector, color) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      ctx.beginPath();
      pts.forEach((p, i) => {
        const x = (i / Math.max(1, pts.length - 1)) * w;
        const val = selector(p);
        const y = h - 12 - (val / peak) * (h - 24);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    };

    plotLine((p) => p.rxBps || 0, rxColor);
    plotLine((p) => p.txBps || 0, txColor);
  }

  function copyDiagnosticSummary() {
    if (!state.latestDetail) return;
    const p = state.latestDetail.port;
    const lines = [
      `[WinPortRadar 端口排查摘要]`,
      `服务器: ${state.snapshot?.hostName || ''}`,
      `端口: ${p.protocol} :${p.localPort} (${(p.bindAddresses || []).join(', ')})`,
      `进程: ${p.processName} (PID ${p.pid})`,
      `摘要: ${p.appSummary || ''}`,
      `路径: ${p.executablePath || 'N/A'}`,
      `命令行: ${p.commandLine || 'N/A'}`,
      `Windows服务: ${(p.services || []).map((s) => `${s.serviceName}(${s.displayName})`).join('; ') || '无'}`,
      `HTTP.sys绑定: ${(p.httpSysBindings || []).join('; ') || '无'}`,
      `流量状态: ${statusInfo(p.trafficStatus).text} | 实时 RX=${formatBps(p.rxBytesPerSec)}, TX=${formatBps(p.txBytesPerSec)} | 累计 RX=${formatBytes(p.totalRxBytes)}, TX=${formatBytes(p.totalTxBytes)} | 静默 ${formatDuration(p.idleSeconds)}`,
    ];
    const text = lines.join('\n');
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast('已复制排查摘要到剪贴板'));
    } else {
      showToast('当前浏览器不支持自动复制，请手动复制');
    }
  }

  function bindEvents() {
    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      $('login-submit').disabled = true;

      const username = $('login-username').value.trim();
      const password = $('login-password').value;
      const { ok, data } = await apiJson('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });

      $('login-submit').disabled = false;
      if (!ok || !data?.ok) {
        $('login-error').textContent = data?.message || '登录失败，请重试。';
        $('login-error').classList.remove('hidden');
        return;
      }

      state.username = data.username || username;
      state.mustChangePassword = !!data.mustChangePassword;
      $('login-password').value = '';

      if (state.mustChangePassword) {
        $('reset-username').value = state.username;
        $('reset-current').value = password;
        $('reset-new').value = '';
        $('reset-confirm').value = '';
        showView('reset');
      } else {
        enterDashboard();
      }
    });

    $('reset-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('reset-error').classList.add('hidden');
      const newUsername = $('reset-username').value.trim();
      const currentPassword = $('reset-current').value;
      const newPassword = $('reset-new').value;
      const confirm = $('reset-confirm').value;

      if (newPassword !== confirm) {
        $('reset-error').textContent = '两次输入的新密码不一致。';
        $('reset-error').classList.remove('hidden');
        return;
      }

      $('reset-submit').disabled = true;
      const { ok, data } = await apiJson('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword, newUsername }),
      });
      $('reset-submit').disabled = false;

      if (!ok || !data?.ok) {
        $('reset-error').textContent = data?.message || '重置密码失败。';
        $('reset-error').classList.remove('hidden');
        return;
      }

      state.username = data.username || newUsername;
      state.mustChangePassword = false;
      showToast('密码已更新，欢迎进入监控台');
      enterDashboard();
    });

    const doLogout = async () => {
      stopStream();
      await apiJson('/api/auth/logout', { method: 'POST' });
      showView('login');
    };
    $('reset-logout').addEventListener('click', doLogout);
    $('btn-logout').addEventListener('click', doLogout);

    $('btn-theme').addEventListener('click', toggleTheme);

    $('btn-change-pwd').addEventListener('click', () => {
      $('mp-username').value = state.username;
      $('mp-current').value = '';
      $('mp-new').value = '';
      $('mp-confirm').value = '';
      $('mp-error').classList.add('hidden');
      $('pwd-modal-backdrop').classList.remove('hidden');
    });
    const closePwdModal = () => $('pwd-modal-backdrop').classList.add('hidden');
    $('btn-close-pwd-modal').addEventListener('click', closePwdModal);
    $('btn-cancel-pwd-modal').addEventListener('click', closePwdModal);

    $('pwd-modal-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('mp-error').classList.add('hidden');
      const newUsername = $('mp-username').value.trim();
      const currentPassword = $('mp-current').value;
      const newPassword = $('mp-new').value;
      const confirm = $('mp-confirm').value;

      if (newPassword !== confirm) {
        $('mp-error').textContent = '两次输入的新密码不一致。';
        $('mp-error').classList.remove('hidden');
        return;
      }

      const { ok, data } = await apiJson('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword, newUsername }),
      });

      if (!ok || !data?.ok) {
        $('mp-error').textContent = data?.message || '修改失败。';
        $('mp-error').classList.remove('hidden');
        return;
      }

      state.username = data.username || newUsername;
      $('hdr-user').textContent = state.username;
      closePwdModal();
      showToast('账号密码已更新');
    });

    $('search-input').addEventListener('input', (e) => {
      state.search = e.target.value;
      renderTable();
    });

    $('sort-select').addEventListener('change', (e) => {
      state.sort = e.target.value;
      renderTable();
    });

    $('view-flat').addEventListener('click', () => {
      state.viewMode = 'flat';
      $('view-flat').classList.add('active');
      $('view-group').classList.remove('active');
      renderTable();
    });
    $('view-group').addEventListener('click', () => {
      state.viewMode = 'group';
      $('view-group').classList.add('active');
      $('view-flat').classList.remove('active');
      renderTable();
    });

    document.querySelectorAll('.filter-bar .chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        document.querySelectorAll('.filter-bar .chip').forEach((c) => c.classList.remove('active'));
        chip.classList.add('active');
        state.filter = chip.dataset.filter || 'all';
        renderTable();
      });
    });

    $('btn-pause').addEventListener('click', () => {
      state.paused = !state.paused;
      $('btn-pause').textContent = state.paused ? '继续刷新' : '暂停刷新';
      $('btn-pause').classList.toggle('active', state.paused);
      setConnState(state.paused ? 'paused' : 'live', state.paused ? '已暂停刷新' : '实时监测中');
    });

    $('btn-export-csv').addEventListener('click', () => {
      window.location.href = '/api/export?format=csv';
    });
    $('btn-export-json').addEventListener('click', () => {
      window.location.href = '/api/export?format=json';
    });

    $('port-tbody').addEventListener('click', (e) => {
      const row = e.target.closest('tr.data-row');
      if (!row) return;
      openDrawer(row.dataset.proto, Number(row.dataset.port), Number(row.dataset.pid), row.dataset.key);
    });

    $('drawer-backdrop').addEventListener('click', closeDrawer);
    $('btn-close-drawer').addEventListener('click', closeDrawer);
    $('btn-copy-summary').addEventListener('click', copyDiagnosticSummary);
  }

  initTheme();
  bindEvents();
  checkAuthStatus();
})();
