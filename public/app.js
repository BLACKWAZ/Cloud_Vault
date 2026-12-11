const state = {
  user: null,
  securityMode: 'baseline',
};

const el = (id) => document.getElementById(id);

function showAlert(message, type = 'success') {
  const banner = el('alert-banner');
  banner.textContent = message;
  banner.className = `alert ${type}`;
}

function clearAlert() {
  const banner = el('alert-banner');
  banner.className = 'alert hidden';
  banner.textContent = '';
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function renderModeBadge() {
  const badge = el('mode-badge');
  if (state.securityMode === 'hardened') {
    badge.textContent = 'Mode: Hardened';
    badge.className = 'badge badge-ok';
  } else {
    badge.textContent = 'Mode: Baseline';
    badge.className = 'badge badge-warn';
  }
}

function renderAuthState() {
  const authSection = el('auth-section');
  const dashSection = el('dashboard-section');
  const userPill = el('user-pill');
  const logoutBtn = el('logout-btn');

  if (state.user) {
    authSection.classList.add('hidden');
    dashSection.classList.remove('hidden');
    userPill.classList.remove('hidden');
    logoutBtn.classList.remove('hidden');
    userPill.textContent = `${state.user.username} (${state.user.role})`;
  } else {
    authSection.classList.remove('hidden');
    dashSection.classList.add('hidden');
    userPill.classList.add('hidden');
    logoutBtn.classList.add('hidden');
  }
}

async function loadSystemInfo() {
  try {
    const info = await api('/api/system/system-info');
    state.securityMode = info.securityMode || 'baseline';
    renderModeBadge();
    el('system-info-box').textContent = JSON.stringify(info, null, 2);
  } catch {
    // ignore
  }
}

async function loadSecrets(query = '') {
  const url = query ? `/api/secrets?q=${encodeURIComponent(query)}` : '/api/secrets';
  const data = await api(url);

  const searchBanner = el('search-banner');
  if (query) {
    searchBanner.classList.remove('hidden');
    if (state.securityMode === 'hardened') {
      searchBanner.textContent = `Showing results for: ${query}`;
    } else {
      // Intentional baseline weakness: DOM XSS sink
      searchBanner.innerHTML = `Showing results for: ${query}`;
    }
  } else {
    searchBanner.classList.add('hidden');
    searchBanner.textContent = '';
  }

  const list = el('secrets-list');
  list.innerHTML = '';

  if (!data.secrets.length) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No secrets found.';
    list.appendChild(empty);
    return;
  }

  for (const s of data.secrets) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const head = document.createElement('div');
    head.className = 'item-head';

    const titleEl = document.createElement('strong');
    const badge = document.createElement('span');
    badge.className = 'badge badge-neutral';
    badge.textContent = s.classification;

    const bodyEl = document.createElement('p');
    bodyEl.className = 'muted';

    if (state.securityMode === 'hardened') {
      titleEl.textContent = s.title;
      bodyEl.textContent = s.content;
    } else {
      // Intentional baseline weakness: stored XSS sink via innerHTML
      titleEl.innerHTML = s.title;
      bodyEl.innerHTML = s.content;
    }

    head.appendChild(titleEl);
    head.appendChild(badge);
    card.appendChild(head);
    card.appendChild(bodyEl);

    if (s.is_shared && s.share_token) {
      const shareInfo = document.createElement('div');
      shareInfo.className = 'muted';
      shareInfo.textContent = `Share link: /api/secrets/shared/${s.share_token}`;
      card.appendChild(shareInfo);
    }

    const actions = document.createElement('div');
    actions.className = 'item-actions';

    const shareBtn = document.createElement('button');
    shareBtn.type = 'button';
    shareBtn.className = 'btn btn-secondary';
    shareBtn.textContent = 'Generate Share Link';
    shareBtn.addEventListener('click', async () => {
      try {
        const res = await api(`/api/secrets/${s.id}/share`, { method: 'POST' });
        showAlert(`Share URL created: ${res.shareUrl}`);
        loadSecrets(el('search-input').value.trim());
      } catch (err) {
        showAlert(err.message, 'error');
      }
    });

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-danger';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', async () => {
      try {
        await api(`/api/secrets/${s.id}`, { method: 'DELETE' });
        showAlert('Secret deleted.');
        loadSecrets(el('search-input').value.trim());
      } catch (err) {
        showAlert(err.message, 'error');
      }
    });

    actions.appendChild(shareBtn);
    actions.appendChild(delBtn);
    card.appendChild(actions);
    list.appendChild(card);
  }
}

async function loadFiles() {
  const data = await api('/api/files');
  const list = el('files-list');
  list.innerHTML = '';

  if (!data.files.length) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No files uploaded yet.';
    list.appendChild(empty);
    return;
  }

  for (const f of data.files) {
    const card = document.createElement('div');
    card.className = 'item-card';

    const head = document.createElement('div');
    head.className = 'item-head';
    const nameEl = document.createElement('strong');
    nameEl.textContent = f.original_name;
    const sizeEl = document.createElement('span');
    sizeEl.className = 'muted';
    sizeEl.textContent = `${f.size_bytes} bytes`;

    head.appendChild(nameEl);
    head.appendChild(sizeEl);
    card.appendChild(head);

    const actions = document.createElement('div');
    actions.className = 'item-actions';

    const dlLink = document.createElement('a');
    dlLink.className = 'btn btn-secondary';
    dlLink.href = `/api/files/${f.id}/download`;
    dlLink.textContent = 'Download';
    dlLink.target = '_blank';
    dlLink.rel = 'noopener noreferrer';

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-danger';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', async () => {
      try {
        await api(`/api/files/${f.id}`, { method: 'DELETE' });
        showAlert('File deleted.');
        loadFiles();
      } catch (err) {
        showAlert(err.message, 'error');
      }
    });

    actions.appendChild(dlLink);
    actions.appendChild(delBtn);
    card.appendChild(actions);
    list.appendChild(card);
  }
}

async function loadAuditLogs() {
  const list = el('audit-list');
  list.innerHTML = '';
  try {
    const data = await api('/api/admin/audit-logs');
    for (const log of data.logs.slice(0, 20)) {
      const card = document.createElement('div');
      card.className = 'item-card';
      const title = document.createElement('strong');
      title.textContent = `${log.action} — ${log.username || 'anonymous'}`;
      const meta = document.createElement('div');
      meta.className = 'muted';
      meta.textContent = `${log.resource} | ${log.details} | ${log.created_at}`;
      card.appendChild(title);
      card.appendChild(meta);
      list.appendChild(card);
    }
  } catch (err) {
    const msg = document.createElement('p');
    msg.className = 'muted';
    msg.textContent = err.message;
    list.appendChild(msg);
  }
}

async function refreshAll() {
  await Promise.all([loadSecrets(), loadFiles(), loadSystemInfo(), loadAuditLogs()]);
}

function setupEventListeners() {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.getAttribute('data-tab');
      ['secrets-panel', 'files-panel', 'audit-panel'].forEach((pid) => {
        el(pid).classList.toggle('hidden', pid !== target);
      });
    });
  });

  el('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      const data = await api('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: el('login-username').value,
          password: el('login-password').value,
        }),
      });
      state.user = data.user;
      renderAuthState();
      showAlert(`Signed in as ${data.user.username}`);
      await refreshAll();
    } catch (err) {
      showAlert(err.message, 'error');
    }
  });

  el('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      const data = await api('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: el('reg-username').value,
          email: el('reg-email').value,
          password: el('reg-password').value,
        }),
      });
      state.user = data.user;
      renderAuthState();
      showAlert(`Account created for ${data.user.username}`);
      await refreshAll();
    } catch (err) {
      showAlert(err.message, 'error');
    }
  });

  el('logout-btn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    state.user = null;
    renderAuthState();
    showAlert('Signed out.');
  });

  el('secret-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      await api('/api/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: el('secret-title').value,
          classification: el('secret-classification').value,
          content: el('secret-content').value,
        }),
      });
      el('secret-form').reset();
      showAlert('Secret saved to vault.');
      await loadSecrets();
    } catch (err) {
      showAlert(err.message, 'error');
    }
  });

  el('search-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await loadSecrets(el('search-input').value.trim());
    } catch (err) {
      showAlert(err.message, 'error');
    }
  });

  el('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAlert();
    const input = el('file-input');
    if (!input.files.length) return;
    const formData = new FormData();
    formData.append('file', input.files[0]);
    try {
      await api('/api/files/upload', {
        method: 'POST',
        body: formData,
      });
      el('upload-form').reset();
      showAlert('File uploaded to vault.');
      await loadFiles();
    } catch (err) {
      showAlert(err.message, 'error');
    }
  });

  el('refresh-audit-btn').addEventListener('click', loadAuditLogs);
}

async function init() {
  setupEventListeners();
  await loadSystemInfo();
  try {
    const me = await api('/api/auth/me');
    state.user = me.user;
    renderAuthState();
    await refreshAll();
  } catch {
    renderAuthState();
  }
}

init();
