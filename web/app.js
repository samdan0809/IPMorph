/* IPMorph Web 管理端：原生 JS，无外部依赖 */
(function () {
  'use strict';

  const SECRET_KEEP = '__IPMORPH_KEEP__';
  const INTERVAL_PRESETS = [
    { value: 30, label: '30 秒' },
    { value: 60, label: '1 分钟' },
    { value: 300, label: '5 分钟' },
    { value: 600, label: '10 分钟' },
    { value: 1800, label: '30 分钟' },
  ];
  const PAGE_META = {
    overview: { title: '概览', subtitle: '公网 IP 监听状态与插件运行情况' },
    plugins: { title: '插件管理', subtitle: '配置、启停、运行与卸载已安装插件' },
    store: { title: '插件市场', subtitle: '安装官方插件（自动同步 GitHub）或上传自定义插件包' },
    logs: { title: '运行日志', subtitle: '监听器、插件与 Web 操作的最近日志' },
  };
  const TRIGGER_LABELS = {
    monitor: 'IP 变化监听',
    install: '安装后自动触发',
    manual: '手动运行',
  };
  const EVENT_LABELS = {
    'ip.changed': 'IP 变化时触发',
    'ip.checked': '每次检测后触发',
  };
  const LEVEL_LABELS = {
    info: '信息',
    warning: '警告',
    error: '错误',
    debug: '调试',
  };

  const state = {
    csrf: null,
    authenticated: false,
    page: 'overview',
    overview: null,
    plugins: [],
    store: [],
    storeMarket: null,
    logs: [],
    modalOpen: false,
    closeModalFn: null,
    uploadFile: null,
    pollTimer: null,
    tickTimer: null,
    clockOffset: 0,
    monitorDirty: false,
    providersRendered: false,
  };

  // ------------------------------------------------------------------
  // DOM / 基础工具
  // ------------------------------------------------------------------
  function $(sel, root) {
    return (root || document).querySelector(sel);
  }

  function h(tag, attrs) {
    const node = document.createElement(tag);
    const a = attrs || {};
    Object.keys(a).forEach(function (k) {
      const v = a[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.indexOf('on') === 0 && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v === true) node.setAttribute(k, '');
      else node.setAttribute(k, String(v));
    });
    for (let i = 2; i < arguments.length; i++) {
      const child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        child.forEach(function (c) {
          if (c === null || c === undefined || c === false) return;
          node.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
        });
      } else {
        node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
      }
    }
    return node;
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function fmtTime(epoch) {
    if (!epoch) return '—';
    const d = new Date(epoch * 1000);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtClock(epoch) {
    if (!epoch) return '—';
    const d = new Date(epoch * 1000);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function shortText(text, max) {
    const s = String(text || '');
    return s.length > max ? s.slice(0, max) + '…' : s;
  }

  function withBusy(btn, busyText) {
    if (!btn) return function () {};
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '';
    btn.appendChild(h('span', { class: 'spin' }));
    btn.appendChild(document.createTextNode(' ' + busyText));
    return function () {
      btn.disabled = false;
      btn.innerHTML = orig;
    };
  }

  function toast(message, type, timeout) {
    const node = h('div', { class: 'toast ' + (type || 'info') }, String(message || ''));
    $('#toast-root').appendChild(node);
    setTimeout(function () {
      node.remove();
    }, timeout || 3800);
  }

  class ApiError extends Error {
    constructor(message, status) {
      super(message);
      this.status = status;
    }
  }

  async function api(path, options) {
    const opt = options || {};
    const method = opt.method || 'GET';
    const headers = {};
    const fetchOpts = { method: method, headers: headers, credentials: 'same-origin' };
    if (opt.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      fetchOpts.body = JSON.stringify(opt.body);
    }
    if (method !== 'GET' && method !== 'HEAD' && state.csrf) {
      headers['X-CSRF-Token'] = state.csrf;
    }
    let resp;
    try {
      resp = await fetch(path, fetchOpts);
    } catch (e) {
      throw new ApiError('无法连接到 IPMorph 服务，请确认服务仍在运行', 0);
    }
    let data = {};
    try {
      data = await resp.json();
    } catch (e) {
      data = {};
    }
    if (resp.status === 401 && path !== '/api/login') {
      handleSessionExpired();
      throw new ApiError(data.error || '会话已过期，请重新登录', 401);
    }
    if (!resp.ok) {
      throw new ApiError(data.error || '请求失败（HTTP ' + resp.status + '）', resp.status);
    }
    return data;
  }

  function handleSessionExpired() {
    if (!state.authenticated) return;
    showLogin('会话已过期，请重新登录');
  }

  // ------------------------------------------------------------------
  // 登录 / 视图切换
  // ------------------------------------------------------------------
  function showLogin(message) {
    state.authenticated = false;
    state.csrf = null;
    state.overview = null;
    state.monitorDirty = false;
    state.providersRendered = false;
    clearInterval(state.pollTimer);
    clearInterval(state.tickTimer);
    closeModal();
    $('#app-view').classList.add('hidden');
    $('#login-view').classList.remove('hidden');
    const err = $('#login-error');
    if (message) {
      err.textContent = message;
      err.classList.remove('hidden');
    } else {
      err.classList.add('hidden');
      err.textContent = '';
    }
    setTimeout(function () {
      const input = $('#login-password');
      if (input) input.focus();
    }, 60);
  }

  function showApp() {
    $('#login-view').classList.add('hidden');
    $('#app-view').classList.remove('hidden');
    state.authenticated = true;
    startTimers();
    switchPage('overview');
  }

  function startTimers() {
    clearInterval(state.pollTimer);
    clearInterval(state.tickTimer);
    state.tickTimer = setInterval(updateCountdown, 1000);
    state.pollTimer = setInterval(function () {
      if (!state.authenticated || state.modalOpen || document.hidden) return;
      if (state.page === 'overview') loadOverview(true);
      else if (state.page === 'plugins') loadPlugins(true);
      else if (state.page === 'store') loadStore(true);
      else if (state.page === 'logs') loadLogs(true);
    }, 5000);
  }

  function switchPage(page) {
    if (!PAGE_META[page]) page = 'overview';
    state.page = page;
    document.querySelectorAll('.nav-item').forEach(function (btn) {
      btn.classList.toggle('active', btn.dataset.page === page);
    });
    document.querySelectorAll('.page').forEach(function (sec) {
      sec.classList.add('hidden');
    });
    const target = document.getElementById('page-' + page);
    if (target) target.classList.remove('hidden');
    $('#page-title').textContent = PAGE_META[page].title;
    $('#page-subtitle').textContent = PAGE_META[page].subtitle;
    window.scrollTo({ top: 0, behavior: 'instant' in window ? 'instant' : 'auto' });
    if (page === 'overview') loadOverview(false);
    else if (page === 'plugins') loadPlugins(false);
    else if (page === 'store') loadStore(false);
    else if (page === 'logs') loadLogs(false);
  }

  // ------------------------------------------------------------------
  // 概览
  // ------------------------------------------------------------------
  async function loadOverview(silent) {
    try {
      const data = await api('/api/overview');
      state.overview = data;
      if (data.server_time) state.clockOffset = data.server_time - Date.now() / 1000;
      renderOverview();
    } catch (e) {
      if (!silent && e.status !== 401) toast(e.message, 'error');
    }
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    const mon = ov.monitor || {};
    const st = ov.state || {};
    $('#version-chip').textContent = 'v' + (ov.version || '1.0.0');

    // IP 主卡片
    const ipEl = $('#current-ip');
    if (ov.ip) {
      ipEl.textContent = ov.ip;
      ipEl.classList.remove('empty');
    } else {
      ipEl.textContent = '尚未获取';
      ipEl.classList.add('empty');
    }
    $('#copy-ip-btn').disabled = !ov.ip;

    const badge = $('#monitor-state-badge');
    badge.className = 'status-badge';
    if (!mon.running) {
      badge.classList.add('neutral');
      badge.textContent = '未启动';
    } else if (mon.enabled) {
      badge.classList.add('success');
      badge.textContent = '监听中';
    } else {
      badge.classList.add('warning');
      badge.textContent = '已暂停';
    }

    const pill = $('#sidebar-monitor');
    pill.className = 'monitor-pill';
    let pillText = '监听中 · 每 ' + mon.interval_seconds + ' 秒';
    if (!mon.running) {
      pill.classList.add('paused');
      pillText = '监听器未启动';
    } else if (!mon.enabled) {
      pill.classList.add('paused');
      pillText = '监听已暂停';
    } else if (st.last_ok === false) {
      pill.classList.add('error');
      pillText = '最近一次检测失败';
    }
    $('#sidebar-monitor-text').textContent = pillText;

    $('#ip-meta-provider').textContent = '来源：' + (st.last_provider || '—');
    $('#ip-meta-changed').textContent = '最近变化：' + fmtTime(st.last_changed_at);

    const toggleBtn = $('#toggle-monitor-btn');
    toggleBtn.textContent = mon.enabled ? '暂停监听' : '恢复监听';

    const errBox = $('#monitor-error');
    if (st.last_ok === false && st.last_error) {
      errBox.textContent = '最近一次检测失败：' + st.last_error;
      errBox.classList.remove('hidden');
    } else {
      errBox.classList.add('hidden');
      errBox.textContent = '';
    }

    // 统计卡片
    $('#stat-last-check').textContent = st.last_checked_at ? fmtClock(st.last_checked_at) : '—';
    if (st.last_checked_at) {
      $('#stat-last-check-sub').textContent =
        (st.last_ok ? '成功' : '失败') + (st.last_duration_ms !== null && st.last_duration_ms !== undefined ? ' · 耗时 ' + st.last_duration_ms + ' ms' : '');
    } else {
      $('#stat-last-check-sub').textContent = '等待首次检测';
    }
    $('#stat-count').textContent = String(st.check_count || 0);
    $('#stat-duration').textContent =
      st.last_duration_ms !== null && st.last_duration_ms !== undefined ? '最近耗时 ' + st.last_duration_ms + ' ms' : '尚无耗时数据';
    const plugins = ov.plugins || [];
    const enabledCount = plugins.filter(function (p) {
      return p.enabled;
    }).length;
    $('#stat-plugins').textContent = String(plugins.length);
    $('#stat-plugins-sub').textContent = plugins.length ? enabledCount + ' 个启用' + (plugins.length - enabledCount ? ' · ' + (plugins.length - enabledCount) + ' 个停用' : '') : '前往插件市场安装';
    $('#nav-plugin-count').textContent = String(plugins.length);
    $('#nav-plugin-count').classList.toggle('hidden', plugins.length === 0);

    // 监听设置
    const intervalInput = $('#interval-input');
    if (document.activeElement !== intervalInput && !state.monitorDirty) {
      intervalInput.value = String(mon.interval_seconds || 60);
    }
    renderIntervalPresets();
    if (!state.providersRendered) {
      renderProviderList();
      state.providersRendered = true;
    }
    updateCountdown();

    // 插件状态列表
    const pList = $('#overview-plugins');
    pList.innerHTML = '';
    if (!plugins.length) {
      pList.appendChild(h('div', { class: 'empty-hint' }, '尚未安装插件，前往「插件市场」安装阿里云防火墙、消息通知等插件'));
    } else {
      plugins.forEach(function (p) {
        const last = p.last_run;
        let dotClass = 'off';
        let sub = '尚未运行过';
        if (!p.enabled) {
          sub = '已停用';
        } else if (last) {
          dotClass = last.ok ? 'ok' : 'fail';
          sub = (last.ok ? '成功' : '失败') + ' · ' + shortText(last.message || last.error || '', 42) + ' · ' + (last.time || '');
        } else {
          sub = p.configured ? '等待 IP 变化触发' : '待完善配置';
        }
        pList.appendChild(
          h(
            'div',
            { class: 'mini-item' },
            h('span', { class: 'mini-dot ' + dotClass }),
            h(
              'div',
              { class: 'mini-main' },
              h('div', { class: 'mini-title' }, p.name, h('span', { class: 'muted small' }, 'v' + p.version), p.enabled ? null : h('span', { class: 'tag warn' }, '已停用')),
              h('div', { class: 'mini-sub', title: sub }, sub)
            )
          )
        );
      });
    }

    // 最近动态
    const lList = $('#overview-logs');
    lList.innerHTML = '';
    const logs = ov.recent_logs || [];
    if (!logs.length) {
      lList.appendChild(h('div', { class: 'empty-hint' }, '暂无日志'));
    } else {
      logs.forEach(function (log) {
        lList.appendChild(
          h(
            'div',
            { class: 'mini-item', title: log.message },
            h('span', { class: 'log-time' }, (log.time || '').slice(11)),
            h('span', { class: 'log-text' }, '[' + log.source + '] ' + log.message)
          )
        );
      });
    }
  }

  function updatePresetStates() {
    const input = $('#interval-input');
    const current = parseInt(input.value, 10);
    document.querySelectorAll('#interval-presets .chip').forEach(function (chip) {
      chip.classList.toggle('active', parseInt(chip.dataset.value, 10) === current);
    });
  }

  function renderIntervalPresets() {
    const container = $('#interval-presets');
    if (!container.childElementCount) {
      INTERVAL_PRESETS.forEach(function (preset) {
        const chip = h('button', { class: 'chip', type: 'button', 'data-value': preset.value }, preset.label);
        chip.addEventListener('click', function () {
          const input = $('#interval-input');
          input.value = String(preset.value);
          state.monitorDirty = true;
          updatePresetStates();
        });
        container.appendChild(chip);
      });
    }
    updatePresetStates();
  }

  function renderProviderList() {
    const ov = state.overview;
    const container = $('#provider-list');
    container.innerHTML = '';
    const selected = new Set((ov.monitor && ov.monitor.providers) || []);
    (ov.providers || []).forEach(function (prov) {
      const item = h(
        'div',
        { class: 'provider-item' + (selected.has(prov.id) ? ' checked' : ''), role: 'checkbox', tabindex: '0', 'data-id': prov.id, 'aria-checked': selected.has(prov.id) ? 'true' : 'false' },
        h('span', { class: 'check' }, selected.has(prov.id) ? '✓' : ''),
        h('span', { class: 'provider-name' }, prov.name),
        h('span', { class: 'provider-id' }, prov.id)
      );
      function toggle() {
        const on = !item.classList.contains('checked');
        item.classList.toggle('checked', on);
        item.setAttribute('aria-checked', on ? 'true' : 'false');
        const check = item.querySelector('.check');
        if (check) check.textContent = on ? '✓' : '';
        state.monitorDirty = true;
      }
      item.addEventListener('click', toggle);
      item.addEventListener('keydown', function (e) {
        if (e.key === ' ' || e.key === 'Enter') {
          e.preventDefault();
          toggle();
        }
      });
      container.appendChild(item);
    });
  }

  function updateCountdown() {
    const ov = state.overview;
    if (!ov) return;
    const mon = ov.monitor || {};
    const el = $('#stat-next-check');
    const sub = $('#stat-next-check-sub');
    if (!mon.running) {
      el.textContent = '未启动';
      sub.textContent = '—';
      return;
    }
    if (!mon.enabled) {
      el.textContent = '已暂停';
      sub.textContent = '恢复监听后继续检测';
      return;
    }
    const next = ov.next_check_at;
    if (!next) {
      el.textContent = '即将检测';
      sub.textContent = '—';
      return;
    }
    const now = Date.now() / 1000 + state.clockOffset;
    const remaining = Math.max(0, Math.ceil(next - now));
    if (remaining <= 0) {
      el.textContent = '检测中…';
    } else if (remaining < 60) {
      el.textContent = remaining + ' 秒后';
    } else {
      el.textContent = Math.floor(remaining / 60) + ' 分 ' + (remaining % 60) + ' 秒后';
    }
    sub.textContent = fmtClock(next) + ' 自动检测';
  }

  async function checkNow() {
    const btn = $('#check-now-btn');
    const restore = withBusy(btn, '检测中');
    try {
      const res = await api('/api/monitor/check', { method: 'POST', body: {} });
      if (res.ok) {
        if (res.changed) {
          toast('检测到公网 IP：' + res.ip + '，已分发给启用的插件', 'success');
        } else {
          toast('公网 IP 未变化：' + res.ip, 'success');
        }
      } else {
        toast('检测失败：' + (res.error || '未知错误'), 'error', 5200);
      }
      await loadOverview(true);
      if (res.changed) {
        setTimeout(function () {
          if (state.authenticated && !state.modalOpen) loadOverview(true);
        }, 2200);
      }
    } catch (e) {
      if (e.status !== 401) toast(e.message, 'error');
    } finally {
      restore();
    }
  }

  async function toggleMonitor() {
    const ov = state.overview;
    if (!ov) return;
    const btn = $('#toggle-monitor-btn');
    const restore = withBusy(btn, '处理中');
    try {
      const next = !ov.monitor.enabled;
      await api('/api/monitor', { method: 'PUT', body: { enabled: next } });
      toast(next ? '已恢复监听' : '已暂停监听', 'success');
      await loadOverview(true);
    } catch (e) {
      if (e.status !== 401) toast(e.message, 'error');
    } finally {
      restore();
    }
  }

  async function saveMonitor() {
    const input = $('#interval-input');
    const interval = parseInt(input.value, 10);
    if (!Number.isFinite(interval) || interval < 10 || interval > 86400) {
      toast('检测间隔需为 10 ~ 86400 之间的整数秒', 'error');
      input.focus();
      return;
    }
    const providers = [];
    document.querySelectorAll('#provider-list .provider-item.checked').forEach(function (item) {
      providers.push(item.dataset.id);
    });
    if (!providers.length) {
      toast('至少保留一个 IP 探测接口', 'error');
      return;
    }
    const btn = $('#save-monitor-btn');
    const restore = withBusy(btn, '保存中');
    try {
      await api('/api/monitor', { method: 'PUT', body: { interval_seconds: interval, providers: providers } });
      state.monitorDirty = false;
      toast('监听设置已保存', 'success');
      await loadOverview(true);
    } catch (e) {
      if (e.status !== 401) toast(e.message, 'error');
    } finally {
      restore();
    }
  }

  // ------------------------------------------------------------------
  // 插件管理
  // ------------------------------------------------------------------
  async function loadPlugins(silent) {
    try {
      const data = await api('/api/plugins');
      state.plugins = data.plugins || [];
      renderPlugins();
      const badge = $('#nav-plugin-count');
      badge.textContent = String(state.plugins.length);
      badge.classList.toggle('hidden', state.plugins.length === 0);
    } catch (e) {
      if (!silent && e.status !== 401) toast(e.message, 'error');
    }
  }

  function permissionTags(manifest) {
    const tags = [];
    const perms = manifest.permissions || {};
    const net = perms.network || [];
    if (net.length) {
      tags.push(h('span', { class: 'tag net' }, '网络: ' + net.join(', ')));
    } else {
      tags.push(h('span', { class: 'tag' }, '无网络权限'));
    }
    tags.push(h('span', { class: 'tag storage' }, perms.storage ? '独立数据目录' : '只读数据'));
    (manifest.events || []).forEach(function (ev) {
      tags.push(h('span', { class: 'tag event' }, EVENT_LABELS[ev] || ev));
    });
    tags.push(h('span', { class: 'tag' }, '超时 ' + manifest.timeout_seconds + 's'));
    return tags;
  }

  function triggerLabel(trigger) {
    return TRIGGER_LABELS[trigger] || trigger || '—';
  }

  function renderPlugins() {
    const container = $('#plugins-list');
    const plugins = state.plugins;
    const enabledCount = plugins.filter(function (p) {
      return p.enabled;
    }).length;
    $('#plugins-summary').textContent = plugins.length ? '共 ' + plugins.length + ' 个插件，' + enabledCount + ' 个启用，' + (plugins.length - enabledCount) + ' 个停用' : '尚未安装任何插件';
    container.innerHTML = '';
    if (!plugins.length) {
      container.appendChild(
        h(
          'div',
          { class: 'card' },
          h('div', { class: 'empty-hint' }, h('p', {}, '还没有安装插件。'), h('p', { class: 'muted small' }, '前往插件市场安装「阿里云安全组防火墙」或 Server酱、钉钉、飞书等通知插件，也可上传自定义 ZIP 插件包。'), h('button', { class: 'btn primary', type: 'button', 'data-goto': 'store' }, '前往插件市场'))
        )
      );
      return;
    }
    plugins.forEach(function (plugin, index) {
      const avatarClasses = ['', 'purple', 'amber'][index % 3];
      const name = plugin.name || plugin.id;
      const initial = name.trim().charAt(0).toUpperCase() || 'P';

      const switchInput = h('input', { type: 'checkbox', 'aria-label': '启用或停用 ' + name });
      switchInput.checked = !!plugin.enabled;
      switchInput.addEventListener('change', function () {
        togglePlugin(plugin, switchInput);
      });

      const tags = permissionTags(plugin);
      if (!plugin.configured) {
        tags.unshift(h('span', { class: 'tag warn' }, '待完善配置'));
      }

      const last = plugin.last_run;
      let lastRunNode;
      if (last) {
        lastRunNode = h(
          'div',
          { class: 'plugin-last-run' },
          h('span', { class: 'mini-dot ' + (last.ok ? 'ok' : 'fail') }),
          h(
            'div',
            { class: 'run-text' },
            h('div', {}, (last.ok ? '上次运行成功：' : '上次运行失败：') + (last.message || last.error || '')),
            h('div', { class: 'run-meta' }, fmtTime(last.ts) + ' · ' + triggerLabel(last.trigger) + ' · IP ' + (last.ip || '—') + ' · ' + (last.duration_ms || 0) + ' ms')
          )
        );
      } else {
        lastRunNode = h('div', { class: 'plugin-last-run' }, h('span', { class: 'mini-dot off' }), h('div', { class: 'run-text' }, '尚未运行过', h('div', { class: 'run-meta' }, '安装插件后会自动触发一次，之后在 IP 变化时自动执行')));
      }

      const runBtn = h('button', { class: 'btn primary small', type: 'button' }, '立即运行');
      runBtn.addEventListener('click', function () {
        runPluginNow(plugin, runBtn);
      });
      const cfgBtn = h('button', { class: 'btn ghost small', type: 'button' }, '配置');
      cfgBtn.addEventListener('click', function () {
        openConfigModal(plugin);
      });
      const runsBtn = h('button', { class: 'btn ghost small', type: 'button' }, '运行记录');
      runsBtn.addEventListener('click', function () {
        openRunsModal(plugin);
      });
      const delBtn = h('button', { class: 'btn danger small', type: 'button' }, '卸载');
      delBtn.addEventListener('click', function () {
        confirmUninstall(plugin);
      });

      const card = h(
        'div',
        { class: 'card plugin-card' + (plugin.enabled ? '' : ' disabled') },
        h(
          'div',
          { class: 'plugin-head' },
          h('div', { class: 'plugin-avatar ' + avatarClasses }, initial),
          h(
            'div',
            { class: 'plugin-title' },
            h('h3', {}, name, h('span', { class: 'plugin-version' }, 'v' + plugin.version), plugin.author ? h('span', { class: 'plugin-version' }, 'by ' + plugin.author) : null),
            h('p', { class: 'plugin-desc' }, plugin.description || '暂无描述')
          ),
          h('label', { class: 'switch', title: plugin.enabled ? '点击停用' : '点击启用' }, switchInput, h('span', { class: 'slider' }))
        ),
        h('div', { class: 'plugin-tags' }, tags),
        lastRunNode,
        h('div', { class: 'plugin-actions' }, cfgBtn, runBtn, runsBtn, h('span', { class: 'spacer' }), delBtn)
      );
      container.appendChild(card);
    });
  }

  async function togglePlugin(plugin, input) {
    input.disabled = true;
    try {
      await api('/api/plugins/' + encodeURIComponent(plugin.id) + (input.checked ? '/enable' : '/disable'), { method: 'POST', body: {} });
      toast('插件已' + (input.checked ? '启用' : '停用'), 'success');
      await Promise.all([loadPlugins(true), loadOverview(true)]);
    } catch (e) {
      input.checked = !input.checked;
      if (e.status !== 401) toast(e.message, 'error');
    } finally {
      input.disabled = false;
    }
  }

  // 配置表单
  function buildConfigForm(schema, config, options) {
    const opts = options || {};
    const current = config || {};
    const fields = {};
    const container = h('div', { class: 'config-form' });
    schema.forEach(function (field) {
      const key = field.key;
      const domId = 'cfg-' + key;
      const saved = current[key];
      let input;
      let wrap;

      if (field.type === 'select') {
        input = h('select', { class: 'input', id: domId });
        (field.options || []).forEach(function (opt) {
          const option = h('option', { value: opt }, opt);
          if (String(saved !== undefined && saved !== null && saved !== '' ? saved : field.default !== undefined ? field.default : (field.options || [])[0]) === opt) {
            option.selected = true;
          }
          input.appendChild(option);
        });
      } else if (field.type === 'bool') {
        const checked = saved !== undefined ? !!saved : !!field.default;
        input = h('input', { type: 'checkbox', id: domId });
        input.checked = checked;
        wrap = h('label', { class: 'checkbox-row', for: domId }, input, h('span', {}, field.label));
      } else if (field.type === 'number') {
        input = h('input', { class: 'input', type: 'number', id: domId, placeholder: field.placeholder || '' });
        if (field.min !== undefined) input.min = String(field.min);
        if (field.max !== undefined) input.max = String(field.max);
        const val = saved !== undefined && saved !== null && saved !== '' ? saved : field.default;
        input.value = val !== undefined && val !== null ? String(val) : '';
      } else if (field.type === 'secret') {
        input = h('input', { class: 'input', type: 'password', id: domId, autocomplete: 'new-password' });
        const isSaved = saved === SECRET_KEEP;
        input.placeholder = isSaved ? '已保存，留空保持不变' : field.placeholder || '请输入密钥';
        input.value = '';
      } else {
        input = h('input', { class: 'input', type: 'text', id: domId, placeholder: field.placeholder || '', autocomplete: 'off' });
        const val = saved !== undefined && saved !== null ? saved : field.default;
        input.value = val !== undefined && val !== null ? String(val) : '';
      }

      let helpText = field.help || '';
      if (field.type === 'secret' && saved === SECRET_KEEP) {
        helpText = (helpText ? helpText + ' ' : '') + '密钥仅保存在本机（配置文件权限 0600，仅属主可读），不会回显；留空表示保持不变。';
      }

      if (wrap) {
        container.appendChild(h('div', { class: 'field' }, wrap, helpText ? h('p', { class: 'help' }, helpText) : null));
      } else {
        container.appendChild(
          h(
            'div',
            { class: 'field' },
            h('label', { for: domId }, field.label, field.required ? h('span', { class: 'req' }, '*') : null),
            input,
            helpText ? h('p', { class: 'help' }, helpText) : null
          )
        );
      }
      fields[key] = { field: field, input: input, saved: saved };
    });

    function collect() {
      const values = {};
      schema.forEach(function (field) {
        const entry = fields[field.key];
        const input = entry.input;
        if (field.type === 'bool') {
          values[field.key] = !!input.checked;
        } else if (field.type === 'number') {
          values[field.key] = input.value === '' ? '' : Number(input.value);
        } else if (field.type === 'secret') {
          const raw = input.value;
          if (raw === '' && entry.saved === SECRET_KEEP) {
            values[field.key] = SECRET_KEEP;
          } else {
            values[field.key] = raw;
          }
        } else {
          values[field.key] = input.value;
        }
      });
      return values;
    }

    function validateRequired() {
      const missing = [];
      schema.forEach(function (field) {
        if (!field.required) return;
        if (field.type === 'secret') {
          const entry = fields[field.key];
          const raw = entry.input.value;
          if (raw === '' && entry.saved !== SECRET_KEEP) missing.push(field.label);
        } else if (field.type === 'bool') {
          return;
        } else {
          const val = fields[field.key].input.value;
          if (String(val || '').trim() === '') missing.push(field.label);
        }
      });
      return missing;
    }

    return { container: container, collect: collect, validateRequired: validateRequired };
  }

  function openConfigModal(plugin) {
    const form = buildConfigForm(plugin.config_schema || [], plugin.config || {}, {});
    const errorBox = h('div', { class: 'alert danger modal-error hidden' });

    function showError(msg) {
      errorBox.textContent = msg;
      errorBox.classList.remove('hidden');
    }

    async function save(runAfter) {
      const missing = form.validateRequired();
      if (missing.length) {
        showError('请填写必填项：' + missing.join('、'));
        return;
      }
      const values = form.collect();
      saveBtn.disabled = true;
      saveRunBtn.disabled = true;
      try {
        const res = await api('/api/plugins/' + encodeURIComponent(plugin.id) + '/config', { method: 'PUT', body: { config: values } });
        toast('配置已保存', 'success');
        modal.close();
        await refreshAfterPluginChange();
        if (runAfter) {
          await runPluginWithModal(res.plugin);
        }
      } catch (e) {
        if (e.status !== 401) showError(e.message);
        saveBtn.disabled = false;
        saveRunBtn.disabled = false;
      }
    }

    const saveBtn = h('button', { class: 'btn ghost', type: 'button' }, '保存配置');
    saveBtn.addEventListener('click', function () {
      save(false);
    });
    const saveRunBtn = h('button', { class: 'btn primary', type: 'button' }, '保存并运行');
    saveRunBtn.addEventListener('click', function () {
      save(true);
    });
    const cancelBtn = h('button', { class: 'btn ghost', type: 'button' }, '取消');
    cancelBtn.addEventListener('click', function () {
      modal.close();
    });

    const body = h(
      'div',
      {},
      errorBox,
      plugin.description ? h('p', { class: 'muted', style: null }, plugin.description) : null,
      form.container
    );
    const modal = openModal({
      title: '配置 · ' + plugin.name,
      body: body,
      footer: [cancelBtn, saveBtn, saveRunBtn],
      wide: true,
    });
  }

  // 运行结果渲染
  function renderRunDetail(run) {
    const wrap = h('div', {});
    const ok = !!run.ok;
    wrap.appendChild(
      h(
        'div',
        { class: 'run-summary ' + (ok ? 'ok' : 'fail') },
        h('span', { class: 'mini-dot ' + (ok ? 'ok' : 'fail') }),
        h(
          'div',
          {},
          h('div', { class: 'run-title' }, ok ? '执行成功' : '执行失败'),
          h('div', { class: 'run-desc' }, run.message || run.error || (ok ? '执行完成' : '执行失败'))
        )
      )
    );
    if (!ok && run.error && run.error !== run.message) {
      wrap.appendChild(h('div', { class: 'alert danger' }, '错误信息：' + run.error));
    }

    const meta = h('div', { class: 'run-meta-grid' });
    function metaItem(label, value) {
      meta.appendChild(h('div', {}, h('span', {}, label), h('span', {}, value === null || value === undefined || value === '' ? '—' : String(value))));
    }
    metaItem('触发方式', triggerLabel(run.trigger));
    metaItem('执行时间', run.time || fmtTime(run.ts));
    metaItem('公网 IP', (run.ip || '—') + (run.changed ? '（已变化）' : ''));
    metaItem('事件', run.event || '—');
    metaItem('耗时', (run.duration_ms !== undefined && run.duration_ms !== null ? run.duration_ms + ' ms' : '—'));
    metaItem('运行 ID', run.id || '—');
    wrap.appendChild(meta);

    const logs = Array.isArray(run.logs) ? run.logs : [];
    if (logs.length) {
      wrap.appendChild(h('div', { class: 'run-section-title' }, '插件日志'));
      wrap.appendChild(h('div', { class: 'run-log-list' }, logs.map(function (line) {
        return h('div', {}, line);
      })));
    } else if (run.output && String(run.output).trim()) {
      wrap.appendChild(h('div', { class: 'run-section-title' }, '标准输出'));
      wrap.appendChild(h('pre', { class: 'run-pre' }, String(run.output).trim()));
    }
    if (run.data && typeof run.data === 'object') {
      wrap.appendChild(h('div', { class: 'run-section-title' }, '返回数据'));
      let pretty = '';
      try {
        pretty = JSON.stringify(run.data, null, 2);
      } catch (e) {
        pretty = String(run.data);
      }
      wrap.appendChild(h('pre', { class: 'run-pre' }, shortText(pretty, 4000)));
    }
    return wrap;
  }

  function openRunResultModal(pluginName, run) {
    const closeBtn = h('button', { class: 'btn primary', type: 'button' }, '关闭');
    const modal = openModal({
      title: '运行结果 · ' + pluginName,
      body: renderRunDetail(run),
      footer: [closeBtn],
      wide: true,
    });
    closeBtn.addEventListener('click', function () {
      modal.close();
    });
    return modal;
  }

  async function runPluginWithModal(plugin) {
    const body = h(
      'div',
      {},
      h(
        'div',
        { class: 'run-summary' },
        h('span', { class: 'spin' }),
        h(
          'div',
          {},
          h('div', { class: 'run-title' }, '正在执行插件…'),
          h('div', { class: 'run-desc' }, '插件在独立沙箱子进程中运行，最长等待 ' + plugin.timeout_seconds + ' 秒')
        )
      )
    );
    const modal = openModal({
      title: '运行插件 · ' + plugin.name,
      body: body,
      footer: [],
      wide: true,
    });
    try {
      const res = await api('/api/plugins/' + encodeURIComponent(plugin.id) + '/run', { method: 'POST', body: {} });
      modal.bodyEl.innerHTML = '';
      modal.bodyEl.appendChild(renderRunDetail(res.run));
      const closeBtn = h('button', { class: 'btn primary', type: 'button' }, '关闭');
      closeBtn.addEventListener('click', function () {
        modal.close();
      });
      modal.footEl.appendChild(closeBtn);
      await refreshAfterPluginChange();
      return res.run;
    } catch (e) {
      modal.bodyEl.innerHTML = '';
      modal.bodyEl.appendChild(h('div', { class: 'alert danger' }, e.message));
      const closeBtn = h('button', { class: 'btn primary', type: 'button' }, '关闭');
      closeBtn.addEventListener('click', function () {
        modal.close();
      });
      modal.footEl.appendChild(closeBtn);
      return null;
    }
  }

  async function runPluginNow(plugin) {
    await runPluginWithModal(plugin);
  }

  async function openRunsModal(plugin) {
    const body = h('div', {}, h('div', { class: 'empty-hint' }, h('span', { class: 'spin' }), ' 正在加载运行记录…'));
    const closeBtn = h('button', { class: 'btn ghost', type: 'button' }, '关闭');
    const modal = openModal({
      title: '运行记录 · ' + plugin.name,
      body: body,
      footer: [closeBtn],
      wide: true,
    });
    closeBtn.addEventListener('click', function () {
      modal.close();
    });
    try {
      const res = await api('/api/plugins/' + encodeURIComponent(plugin.id) + '/runs?limit=15');
      const runs = res.runs || [];
      body.innerHTML = '';
      if (!runs.length) {
        body.appendChild(h('div', { class: 'empty-hint' }, '暂无运行记录'));
        return;
      }
      runs.forEach(function (run) {
        const item = h('div', { class: 'run-history-item' });
        item.appendChild(
          h(
            'div',
            { class: 'run-history-head' },
            h('span', { class: 'status-badge ' + (run.ok ? 'success' : 'danger') }, run.ok ? '成功' : '失败'),
            h('span', {}, run.time || fmtTime(run.ts)),
            h('span', {}, triggerLabel(run.trigger)),
            h('span', {}, 'IP ' + (run.ip || '—')),
            h('span', {}, (run.duration_ms || 0) + ' ms')
          )
        );
        item.appendChild(h('div', { class: 'run-history-msg' }, run.message || run.error || ''));
        const logs = Array.isArray(run.logs) ? run.logs : [];
        const hasExtra = logs.length || (run.output && run.output.trim()) || (run.data && typeof run.data === 'object');
        if (hasExtra) {
          const details = h('details', {}, h('summary', { class: 'muted small' }, '查看详情'));
          if (logs.length) {
            details.appendChild(h('div', { class: 'run-log-list' }, logs.map(function (line) {
              return h('div', {}, line);
            })));
          } else if (run.output && run.output.trim()) {
            details.appendChild(h('pre', { class: 'run-pre' }, String(run.output).trim()));
          }
          if (run.data && typeof run.data === 'object') {
            let pretty = '';
            try {
              pretty = JSON.stringify(run.data, null, 2);
            } catch (e) {
              pretty = String(run.data);
            }
            details.appendChild(h('pre', { class: 'run-pre' }, shortText(pretty, 3000)));
          }
          item.appendChild(details);
        }
        body.appendChild(item);
      });
    } catch (e) {
      body.innerHTML = '';
      body.appendChild(h('div', { class: 'alert danger' }, e.message));
    }
  }

  function confirmUninstall(plugin) {
    const cancelBtn = h('button', { class: 'btn ghost', type: 'button' }, '取消');
    const okBtn = h('button', { class: 'btn danger', type: 'button' }, '确认卸载');
    const errorBox = h('div', { class: 'alert danger modal-error hidden' });
    const body = h(
      'div',
      {},
      errorBox,
      h(
        'p',
        { class: 'confirm-text' },
        '确定要卸载插件「' + plugin.name + '」吗？' +
          '将删除插件文件、配置（含已保存的密钥）、插件数据目录与运行记录。此操作不可恢复，如需再次使用需重新安装并配置。'
      )
    );
    const modal = openModal({ title: '卸载插件', body: body, footer: [cancelBtn, okBtn] });
    cancelBtn.addEventListener('click', function () {
      modal.close();
    });
    okBtn.addEventListener('click', async function () {
      const restore = withBusy(okBtn, '卸载中');
      try {
        await api('/api/plugins/' + encodeURIComponent(plugin.id), { method: 'DELETE' });
        toast('插件已卸载', 'success');
        modal.close();
        await refreshAfterPluginChange();
      } catch (e) {
        restore();
        if (e.status !== 401) {
          errorBox.textContent = e.message;
          errorBox.classList.remove('hidden');
        }
      }
    });
  }

  // ------------------------------------------------------------------
  // 插件市场 / 上传
  // ------------------------------------------------------------------
  async function loadStore(silent) {
    try {
      const data = await api('/api/store');
      state.store = data.store || [];
      state.storeMarket = data.market || null;
      renderStore();
      renderStoreSync();
    } catch (e) {
      if (!silent && e.status !== 401) toast(e.message, 'error');
    }
  }

  function renderStoreSync() {
    const info = $('#store-sync-info');
    const btn = $('#refresh-store-btn');
    if (!info) return;
    const m = state.storeMarket;
    if (!m) {
      info.textContent = '插件市场会自动从 GitHub 同步新插件';
      if (btn) btn.disabled = false;
      return;
    }
    if (btn) btn.disabled = !m.enabled || !!m.syncing;
    if (!m.enabled) {
      info.textContent = '自动同步已禁用（仅显示本地内置插件）';
      return;
    }
    if (m.syncing) {
      info.textContent = '正在从 GitHub 同步插件市场...';
      return;
    }
    const last = m.last_sync_at ? fmtTime(m.last_sync_at) : '';
    if (m.last_error) {
      info.textContent = (last ? '最近同步（' + last + '）失败：' : '同步失败：') + shortText(m.last_error, 120);
      return;
    }
    if (last) {
      const res = m.last_result || {};
      const added = (res.added || []).length;
      const updated = (res.updated || []).length;
      let extra = '';
      if (added) extra += ' · 新增 ' + added + ' 个';
      if (updated) extra += ' · 更新 ' + updated + ' 个';
      info.textContent = '插件市场已自动从 GitHub 同步（' + last + '）' + extra;
    } else {
      info.textContent = '插件市场会自动从 GitHub 同步新插件';
    }
  }

  function renderStore() {
    const container = $('#store-list');
    container.innerHTML = '';
    if (!state.store.length) {
      container.appendChild(h('div', { class: 'card' }, h('div', { class: 'empty-hint' }, '插件市场为空')));
      return;
    }
    state.store.forEach(function (item, index) {
      const m = item.manifest;
      const avatarClasses = ['', 'purple', 'amber'][index % 3];
      const initial = (m.name || m.id).trim().charAt(0).toUpperCase() || 'P';
      const installBtn = h('button', { class: 'btn primary small', type: 'button' }, '安装插件');
      if (item.installed) {
        installBtn.disabled = true;
        installBtn.textContent = '已安装';
      } else {
        installBtn.addEventListener('click', function () {
          openInstallModal(item);
        });
      }
      const actions = [installBtn];
      if (item.installed) {
        actions.push(h('button', { class: 'btn ghost small', type: 'button', 'data-goto': 'plugins' }, '前往管理'));
      }
      container.appendChild(
        h(
          'div',
          { class: 'card plugin-card store-card' },
          h(
            'div',
            { class: 'plugin-head' },
            h('div', { class: 'plugin-avatar ' + avatarClasses }, initial),
            h(
              'div',
              { class: 'plugin-title' },
              h('h3', {}, m.name, h('span', { class: 'plugin-version' }, 'v' + m.version), m.author ? h('span', { class: 'plugin-version' }, 'by ' + m.author) : null, item.source === 'github' ? h('span', { class: 'plugin-version' }, 'GitHub 同步') : null),
              h('p', { class: 'plugin-desc' }, m.description || '暂无描述')
            )
          ),
          h('div', { class: 'plugin-tags' }, permissionTags(m)),
          h('div', { class: 'plugin-actions' }, actions)
        )
      );
    });
  }

  function openInstallModal(item) {
    const m = item.manifest;
    const defaults = {};
    (m.config_schema || []).forEach(function (field) {
      if (field.default !== undefined) defaults[field.key] = field.default;
      else if (field.type === 'select') defaults[field.key] = (field.options || [])[0];
      else if (field.type === 'bool') defaults[field.key] = false;
      else defaults[field.key] = '';
    });
    const form = buildConfigForm(m.config_schema || [], defaults, {});
    const errorBox = h('div', { class: 'alert danger modal-error hidden' });
    const note = h('div', { class: 'alert success' }, '安装完成后将立即自动触发一次运行' + (m.config_schema && m.config_schema.length ? '，请确认以下配置正确。' : '。'));

    const cancelBtn = h('button', { class: 'btn ghost', type: 'button' }, '取消');
    const okBtn = h('button', { class: 'btn primary', type: 'button' }, '安装并自动运行');
    const body = h(
      'div',
      {},
      errorBox,
      note,
      h('p', { class: 'muted small' }, m.description || ''),
      form.container
    );
    const modal = openModal({
      title: '安装插件 · ' + m.name,
      body: body,
      footer: [cancelBtn, okBtn],
      wide: true,
    });
    cancelBtn.addEventListener('click', function () {
      modal.close();
    });
    okBtn.addEventListener('click', async function () {
      const missing = form.validateRequired();
      if (missing.length) {
        errorBox.textContent = '请填写必填项：' + missing.join('、');
        errorBox.classList.remove('hidden');
        return;
      }
      errorBox.classList.add('hidden');
      const restore = withBusy(okBtn, '安装并执行中');
      try {
        const res = await api('/api/plugins/install', {
          method: 'POST',
          body: { store_id: item.store_id, config: form.collect() },
        });
        toast('插件「' + res.plugin.name + '」已安装', 'success');
        modal.close();
        await refreshAfterPluginChange();
        if (res.run) openRunResultModal(res.plugin.name, res.run);
      } catch (e) {
        restore();
        if (e.status !== 401) {
          errorBox.textContent = e.message;
          errorBox.classList.remove('hidden');
        }
      }
    });
  }

  function setUploadFile(file) {
    const info = $('#upload-file-info');
    const actions = $('#upload-actions');
    state.uploadFile = null;
    if (!file) {
      info.classList.add('hidden');
      info.textContent = '';
      actions.classList.add('hidden');
      return;
    }
    if (!/\.zip$/i.test(file.name)) {
      toast('仅支持上传 .zip 格式的插件包', 'error');
      return;
    }
    if (file.size <= 0) {
      toast('文件为空', 'error');
      return;
    }
    if (file.size > 3 * 1024 * 1024) {
      toast('ZIP 插件包不能超过 3MB', 'error');
      return;
    }
    state.uploadFile = file;
    info.textContent = file.name + ' · ' + Math.max(1, Math.round(file.size / 1024)) + ' KB';
    info.classList.remove('hidden');
    actions.classList.remove('hidden');
  }

  function clearUpload() {
    state.uploadFile = null;
    const input = $('#zip-file-input');
    if (input) input.value = '';
    setUploadFile(null);
  }

  function readFileBase64(file) {
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onload = function () {
        const result = String(reader.result || '');
        const idx = result.indexOf(',');
        resolve(idx >= 0 ? result.slice(idx + 1) : result);
      };
      reader.onerror = function () {
        reject(new Error('读取文件失败'));
      };
      reader.readAsDataURL(file);
    });
  }

  async function uploadAndInstall() {
    if (!state.uploadFile) {
      toast('请先选择 ZIP 插件包', 'error');
      return;
    }
    const btn = $('#upload-install-btn');
    const restore = withBusy(btn, '上传安装并执行中');
    try {
      const base64 = await readFileBase64(state.uploadFile);
      const res = await api('/api/plugins/install', {
        method: 'POST',
        body: { zip_filename: state.uploadFile.name, zip_base64: base64, config: {} },
      });
      toast('插件「' + res.plugin.name + '」已安装', 'success');
      clearUpload();
      await refreshAfterPluginChange();
      if (res.run) openRunResultModal(res.plugin.name, res.run);
    } catch (e) {
      if (e.status !== 401) toast(e.message, 'error', 5200);
    } finally {
      restore();
    }
  }

  // ------------------------------------------------------------------
  // 日志
  // ------------------------------------------------------------------
  async function loadLogs(silent) {
    const level = $('#log-level-filter').value;
    const source = $('#log-source-filter').value;
    const params = new URLSearchParams();
    params.set('limit', '200');
    if (level) params.set('level', level);
    if (source) params.set('source', source);
    try {
      const data = await api('/api/logs?' + params.toString());
      state.logs = data.logs || [];
      renderLogs();
    } catch (e) {
      if (!silent && e.status !== 401) toast(e.message, 'error');
    }
  }

  function renderLogs() {
    const container = $('#logs-list');
    container.innerHTML = '';
    const logs = state.logs;
    $('#logs-count').textContent = '共 ' + logs.length + ' 条日志';
    if (!logs.length) {
      container.appendChild(h('div', { class: 'empty-hint' }, '暂无符合筛选条件的日志'));
      return;
    }
    logs.forEach(function (log) {
      const lvl = log.level || 'info';
      container.appendChild(
        h(
          'div',
          { class: 'log-row' },
          h('span', { class: 'log-ts' }, log.time || fmtTime(log.ts)),
          h('span', { class: 'log-level ' + lvl }, LEVEL_LABELS[lvl] || lvl),
          h('span', { class: 'log-source' }, log.source || '-'),
          h('span', { class: 'log-message' }, log.message || '')
        )
      );
    });
  }

  // ------------------------------------------------------------------
  // 模态框
  // ------------------------------------------------------------------
  function openModal(options) {
    closeModal();
    const root = $('#modal-root');
    state.modalOpen = true;
    const closeBtn = h('button', { class: 'modal-close', type: 'button', 'aria-label': '关闭' }, '×');
    const modal = h(
      'div',
      { class: 'modal' + (options.wide ? ' wide' : '') },
      h('div', { class: 'modal-head' }, h('h3', {}, options.title || ''), closeBtn),
      h('div', { class: 'modal-body' }, options.body || ''),
      h('div', { class: 'modal-foot' }, options.footer || [])
    );
    root.innerHTML = '';
    root.appendChild(modal);
    root.classList.remove('hidden');
    function onKey(e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        close();
      }
    }
    let backdropPressed = false;
    function close() {
      if (!state.modalOpen) return;
      state.modalOpen = false;
      state.closeModalFn = null;
      backdropPressed = false;
      root.classList.add('hidden');
      root.innerHTML = '';
      root.onpointerdown = null;
      root.onpointerup = null;
      root.onclick = null;
      document.removeEventListener('keydown', onKey);
      if (typeof options.onClose === 'function') options.onClose();
    }
    closeBtn.addEventListener('click', close);
    root.onpointerdown = function (e) {
      backdropPressed = e.target === root;
    };
    root.onpointerup = function (e) {
      if (e.target !== root) backdropPressed = false;
    };
    root.onclick = function (e) {
      // 仅当按下与松开都发生在遮罩背景上时才关闭，避免在弹窗内拖选文字/滑出边界时误关闭
      const closeByBackdrop = backdropPressed && e.target === root;
      backdropPressed = false;
      if (closeByBackdrop) close();
    };
    document.addEventListener('keydown', onKey);
    state.closeModalFn = close;
    return {
      close: close,
      bodyEl: modal.querySelector('.modal-body'),
      footEl: modal.querySelector('.modal-foot'),
    };
  }

  function closeModal() {
    if (state.closeModalFn) {
      const fn = state.closeModalFn;
      state.closeModalFn = null;
      fn();
    } else {
      state.modalOpen = false;
      const root = $('#modal-root');
      if (root) {
        root.classList.add('hidden');
        root.innerHTML = '';
      }
    }
  }

  // ------------------------------------------------------------------
  // 刷新辅助
  // ------------------------------------------------------------------
  async function refreshAfterPluginChange() {
    const jobs = [loadOverview(true)];
    if (state.page === 'plugins') jobs.push(loadPlugins(true));
    if (state.page === 'store') jobs.push(loadStore(true));
    await Promise.all(jobs);
  }

  // ------------------------------------------------------------------
  // 事件绑定 / 初始化
  // ------------------------------------------------------------------
  function bindStaticEvents() {
    // 登录
    $('#login-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      const input = $('#login-password');
      const password = input.value;
      if (!password) return;
      const btn = $('#login-submit');
      const err = $('#login-error');
      err.classList.add('hidden');
      const restore = withBusy(btn, '登录中');
      try {
        const res = await api('/api/login', { method: 'POST', body: { password: password } });
        state.csrf = res.csrf_token;
        state.authenticated = true;
        input.value = '';
        showApp();
      } catch (ex) {
        err.textContent = ex.message;
        err.classList.remove('hidden');
      } finally {
        restore();
      }
    });

    $('#toggle-password').addEventListener('click', function () {
      const input = $('#login-password');
      input.type = input.type === 'password' ? 'text' : 'password';
      input.focus();
    });

    // 导航
    document.querySelectorAll('.nav-item').forEach(function (btn) {
      btn.addEventListener('click', function () {
        switchPage(btn.dataset.page);
      });
    });
    document.addEventListener('click', function (e) {
      const target = e.target.closest ? e.target.closest('[data-goto]') : null;
      if (target) {
        if (state.modalOpen) closeModal();
        switchPage(target.dataset.goto);
      }
    });

    $('#logout-btn').addEventListener('click', async function () {
      try {
        await api('/api/logout', { method: 'POST', body: {} });
      } catch (e) {
        /* 即使会话已失效也回到登录页 */
      }
      showLogin();
    });

    // 概览操作
    $('#copy-ip-btn').addEventListener('click', async function () {
      const ip = state.overview && state.overview.ip;
      if (!ip) return;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(ip);
        } else {
          const ta = document.createElement('textarea');
          ta.value = ip;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          ta.remove();
        }
        toast('已复制公网 IP：' + ip, 'success');
      } catch (e) {
        toast('复制失败，请手动选择复制', 'error');
      }
    });
    $('#check-now-btn').addEventListener('click', checkNow);
    $('#toggle-monitor-btn').addEventListener('click', toggleMonitor);
    $('#save-monitor-btn').addEventListener('click', saveMonitor);
    $('#interval-input').addEventListener('input', function () {
      state.monitorDirty = true;
      updatePresetStates();
    });

    // 插件页
    $('#refresh-plugins-btn').addEventListener('click', function () {
      loadPlugins(false);
    });

    // 插件市场手动刷新
    $('#refresh-store-btn').addEventListener('click', async function () {
      const btn = this;
      const restore = withBusy(btn, '同步中');
      try {
        const res = await api('/api/store/sync', { method: 'POST', body: {} });
        state.store = res.store || [];
        state.storeMarket = res.market || null;
        renderStore();
        const result = res.result || {};
        const added = (result.added || []).length;
        const updated = (result.updated || []).length;
        toast(
          '插件市场同步完成' + (added ? '，新增 ' + added + ' 个插件' : updated ? '，更新 ' + updated + ' 个插件' : '，已是最新'),
          'success'
        );
      } catch (e) {
        if (e.status !== 401) toast(e.message, 'error', 5200);
      } finally {
        restore();
        renderStoreSync();
      }
    });

    // 日志页
    $('#log-level-filter').addEventListener('change', function () {
      loadLogs(false);
    });
    $('#log-source-filter').addEventListener('change', function () {
      loadLogs(false);
    });
    $('#refresh-logs-btn').addEventListener('click', function () {
      loadLogs(false);
    });

    // 上传
    const fileInput = $('#zip-file-input');
    $('#choose-zip-btn').addEventListener('click', function () {
      fileInput.click();
    });
    fileInput.addEventListener('change', function () {
      if (fileInput.files && fileInput.files[0]) setUploadFile(fileInput.files[0]);
    });
    const drop = $('#upload-drop');
    ['dragenter', 'dragover'].forEach(function (ev) {
      drop.addEventListener(ev, function (e) {
        e.preventDefault();
        e.stopPropagation();
        drop.classList.add('dragover');
      });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      drop.addEventListener(ev, function (e) {
        e.preventDefault();
        e.stopPropagation();
        drop.classList.remove('dragover');
      });
    });
    drop.addEventListener('drop', function (e) {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) setUploadFile(files[0]);
    });
    $('#upload-clear-btn').addEventListener('click', clearUpload);
    $('#upload-install-btn').addEventListener('click', uploadAndInstall);
  }

  async function init() {
    bindStaticEvents();
    try {
      const sess = await api('/api/session');
      if (sess.authenticated) {
        state.csrf = sess.csrf_token;
        state.authenticated = true;
        showApp();
      } else {
        showLogin();
      }
    } catch (e) {
      showLogin(e && e.message ? e.message : '');
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
